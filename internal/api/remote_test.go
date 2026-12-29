package api

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/netguard"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/remotex"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// fakeVNC answers with greeting and keeps what it receives, echoing it.
type fakeVNC struct {
	ln       net.Listener
	greeting string
	// challenge makes the server ask for a password first.
	challenge bool

	mu  sync.Mutex
	got []byte
	n   int
}

func newFakeVNC(t *testing.T, greeting string) *fakeVNC {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f := &fakeVNC{ln: ln, greeting: greeting}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.n++
			f.mu.Unlock()
			go func() {
				defer func() { _ = c.Close() }()
				if _, err := io.WriteString(c, f.greeting); err != nil {
					return
				}
				b := make([]byte, 4096)
				if f.challenge && !authenticate(c) {
					return
				}
				for {
					n, err := c.Read(b)
					if n > 0 {
						f.mu.Lock()
						f.got = append(f.got, b[:n]...)
						f.mu.Unlock()
						_, _ = c.Write(b[:n])
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return f
}

func (f *fakeVNC) received() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return string(f.got)
}

// Every name resolves to a test address, and every dial reaches the fake.
func (f *fakeVNC) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("198.51.100.20")}, nil
}

func (f *fakeVNC) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, f.ln.Addr().String())
}

type sealState struct {
	mu     sync.Mutex
	sealed bool
}

func (s *sealState) Status(context.Context) (vault.Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sealed {
		return vault.Status{State: vault.StateSealed}, nil
	}
	return vault.Status{State: vault.StateUnsealed}, nil
}

type lazyRemote struct{ *remotex.Service }

type remoteRig struct {
	terminalHarness
	f        *fakeVNC
	seal     *sealState
	vnc, rdp inventory.Endpoint
}

func newRemoteRig(t *testing.T, greeting string) remoteRig {
	t.Helper()
	f, seal := newFakeVNC(t, greeting), &sealState{}
	// The service needs the harness's inventory and rbac, so it is filled
	// in once those exist.
	lazy := &lazyRemote{}
	th := newTerminalHarnessWith(t, func(cfg *Config) { cfg.Remote = lazy })
	lazy.Service = remotex.New(remotex.Config{TLS: tlslegacy.ShownCertificate, DB: th.db.DB, Inventory: th.inv, Authz: th.rbac, Vault: seal, Audit: audit.New(th.db.DB),
		Creds: credential.NewForTests(th.db.DB, audit.New(th.db.DB), th.vault, th.rbac),
		Guard: netguard.Guard{Resolver: f, Dialer: f, Own: func() ([]netip.Prefix, error) { return nil, nil }}})
	r := remoteRig{terminalHarness: th, f: f, seal: seal}
	var err error
	if r.vnc, err = th.inv.CreateEndpoint(t.Context(), "u-root", th.a.ID, th.host.ID,
		inventory.NewEndpoint{Kind: "vnc", Address: "screen.test"}); err != nil {
		t.Fatal(err)
	}
	if r.rdp, err = th.inv.CreateEndpoint(t.Context(), "u-root", th.a.ID, th.host.ID, inventory.NewEndpoint{Kind: "rdp",
		Address: "desk.test", Remote: inventory.Remote{Username: "admin"}}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r remoteRig) route(ep, what string) string {
	return "/api/workspaces/" + r.a.ID + "/hosts/" + r.host.ID + "/endpoints/" + ep + "/" + what
}

// screen opens the VNC relay as cookie's user.
func (r remoteRig) screen(t *testing.T, cookie, ep, query string) (*websocket.Conn, int) {
	t.Helper()
	o := r.opts(cookie)
	o.path = r.route(ep, "vnc") + query
	c, status, err := r.dial(t, o)
	if c == nil && status == 0 {
		t.Fatal(err)
	}
	return c, status
}

func wsRead(t *testing.T, c *websocket.Conn) (websocket.MessageType, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	kind, b, err := c.Read(ctx)
	if err != nil {
		return 0, "closed: " + err.Error()
	}
	return kind, string(b)
}

func wsWrite(t *testing.T, c *websocket.Conn, s string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := c.Write(ctx, websocket.MessageBinary, []byte(s)); err != nil {
		t.Fatal(err)
	}
}

const rfb = "RFB 003.008\n"

func (r remoteRig) handshake(t *testing.T, c *websocket.Conn) {
	t.Helper()
	if _, m := wsRead(t, c); !strings.Contains(m, `"type":"connected"`) || !strings.Contains(m, `"path":"direct"`) ||
		!strings.Contains(m, `"encrypted":false`) {
		t.Fatalf("first message %q", m)
	}
	if _, m := wsRead(t, c); m != rfb {
		t.Fatalf("version %q", m)
	}
}

func TestVNCRelay(t *testing.T) {
	t.Parallel()
	r := newRemoteRig(t, rfb)
	c, _ := r.screen(t, r.ops, r.vnc.ID, "")
	r.handshake(t, c)
	wsWrite(t, c, rfb)
	wsWrite(t, c, "security")
	var echoed string
	for !strings.HasSuffix(echoed, "security") {
		_, m := wsRead(t, c)
		if strings.HasPrefix(m, "closed:") {
			t.Fatal(m)
		}
		echoed += m
	}
	// Losing connect ends it.
	if err := r.rbac.SetMembership(t.Context(), "u-root", "u-ops", r.a.ID, rbac.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if _, m := wsRead(t, c); !strings.Contains(m, "access_revoked") {
		t.Errorf("not ended: %q", m)
	}
	waitUntil(t, "end event", func() bool { return len(r.events(t, remotex.ActionVNC)) == 2 })
	if c, status := r.screen(t, r.ops, r.vnc.ID, ""); c != nil || status != http.StatusForbidden {
		t.Errorf("viewer: %d", status)
	}
}

// Nothing reaches the target unless both sides speak RFB (T119).
func TestVNCOnlyVNC(t *testing.T) {
	t.Parallel()
	r := newRemoteRig(t, "220 smtp.example ESMTP\r\n")
	c, _ := r.screen(t, r.ops, r.vnc.ID, "")
	if _, m := wsRead(t, c); !strings.Contains(m, `"code":"not_vnc"`) {
		t.Errorf("answer %q", m)
	}
	if got := r.f.received(); got != "" {
		t.Errorf("the target received %q", got)
	}

	r = newRemoteRig(t, rfb)
	c, _ = r.screen(t, r.ops, r.vnc.ID, "")
	r.handshake(t, c)
	wsWrite(t, c, "EHLO attacker\r\n")
	wsRead(t, c)
	if got := r.f.received(); got != "" {
		t.Errorf("the target received %q", got)
	}
}

func TestVNCRefusals(t *testing.T) {
	t.Parallel()
	r := newRemoteRig(t, rfb)
	refused := func(what, ep, query, code string) {
		t.Helper()
		c, status := r.screen(t, r.ops, ep, query)
		if c == nil {
			t.Fatalf("%s: upgrade refused %d", what, status)
		}
		if _, m := wsRead(t, c); !strings.Contains(m, `"code":"`+code+`"`) {
			t.Errorf("%s: %q", what, m)
		}
	}
	refused("an RDP endpoint", r.rdp.ID, "", "not_found")
	refused("the SSH endpoint", r.ep.ID, "", "not_found")
	for _, q := range []string{"?confirm=yes", "?host=x", "?confirm=prod&confirm=prod"} {
		if c, status := r.screen(t, r.ops, r.vnc.ID, q); c != nil || status != http.StatusBadRequest {
			t.Errorf("%q: %d", q, status)
		}
	}
	if err := r.inv.SetHostSettings(t.Context(), "u-root", r.a.ID, r.host.ID, org.Settings{Environment: new("prod")}); err != nil {
		t.Fatal(err)
	}
	refused("prod unconfirmed", r.vnc.ID, "", "prod_unconfirmed")
	r.seal.mu.Lock()
	r.seal.sealed = true
	r.seal.mu.Unlock()
	refused("sealed", r.vnc.ID, "?confirm=prod", "sealed")
	if r.f.n != 0 {
		t.Error("the target was dialled")
	}
	if len(r.events(t, remotex.ActionVNC)) < 4 {
		t.Error("refusals were not audited")
	}
}

func TestRDPFileRoute(t *testing.T) {
	t.Parallel()
	r := newRemoteRig(t, rfb)
	rec := r.do(t, req{method: "GET", path: r.route(r.rdp.ID, "rdp-file"), cookie: r.ops})
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-rdp" ||
		!strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("download: %d %v", rec.Code, rec.Header())
	}
	text := strings.ReplaceAll(rec.Body.String(), "\x00", "")
	for _, want := range []string{"full address:s:desk.test:3389", "username:s:admin", "redirectdrives:i:0"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in %q", want, text)
		}
	}
	if len(r.events(t, remotex.ActionRDPDownload)) != 1 {
		t.Error("not audited")
	}
	// A VNC endpoint is no RDP one, and a tunnelled one has no file.
	if rec := r.do(t, req{method: "GET", path: r.route(r.vnc.ID, "rdp-file"), cookie: r.ops}); rec.Code != http.StatusNotFound {
		t.Errorf("vnc endpoint: %d", rec.Code)
	}
	via := inventory.ViaSSH
	if _, err := r.inv.UpdateEndpoint(t.Context(), "u-root", r.a.ID, r.host.ID, r.rdp.ID,
		inventory.EndpointUpdate{Via: &via}); err != nil {
		t.Fatal(err)
	}
	if rec := r.do(t, req{method: "GET", path: r.route(r.rdp.ID, "rdp-file"), cookie: r.ops}); rec.Code != http.StatusConflict {
		t.Errorf("tunnelled: %d %s", rec.Code, rec.Body)
	}
	// The desktop's launch route is not on a server.
	if rec := r.do(t, req{method: "POST", path: r.route(r.rdp.ID, "rdp-launch"), cookie: r.ops, body: "{}"}); rec.Code == http.StatusOK {
		t.Errorf("launch on a server: %d", rec.Code)
	}
}

// authenticate is a VNC server asking for a password: it accepts any 16-byte
// answer to its challenge.
func authenticate(c net.Conn) bool {
	version := make([]byte, 12)
	choice := make([]byte, 1)
	answer := make([]byte, 16)
	if _, err := io.ReadFull(c, version); err != nil {
		return false
	}
	_, _ = c.Write([]byte{1, 2})
	if _, err := io.ReadFull(c, choice); err != nil {
		return false
	}
	_, _ = c.Write([]byte("0123456789abcdef"))
	if _, err := io.ReadFull(c, answer); err != nil {
		return false
	}
	_, err := c.Write([]byte{0, 0, 0, 0})
	return err == nil
}

// A stored password answers the server only where allowed, and nothing of it
// or of the server's handshake reaches the viewer (T138, T139).
func TestVNCStoredPassword(t *testing.T) {
	t.Parallel()
	r := newRemoteRig(t, rfb)
	r.f.challenge = true
	refused := func(code string) {
		t.Helper()
		c, _ := r.screen(t, r.ops, r.vnc.ID, "?password=stored")
		if _, m := wsRead(t, c); !strings.Contains(m, `"code":"`+code+`"`) {
			t.Fatalf("want %s, got %q", code, m)
		}
	}
	refused("no_stored_password")
	p, err := credential.NewForTests(r.db.DB, audit.New(r.db.DB), r.vault, r.rbac).CreateProfile(t.Context(), "u-root", r.a.ID, credential.NewProfile{Name: "screen", Kind: credential.KindVNC,
		SecretType: credential.SecretPassword, Secret: []byte("s3cretpw")})
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	// Only who manages credentials assigns one (T45).
	if _, err := r.inv.UpdateEndpoint(t.Context(), "u-ops", r.a.ID, r.host.ID, r.vnc.ID,
		inventory.EndpointUpdate{Credential: &p.ID}); err == nil {
		t.Fatal("an operator assigned a password")
	}
	if _, err := r.inv.UpdateEndpoint(t.Context(), "u-root", r.a.ID, r.host.ID, r.vnc.ID,
		inventory.EndpointUpdate{Credential: &p.ID}); err != nil {
		t.Fatal(err)
	}
	// A direct connection cannot prove who answers.
	refused("unverified_path")
	if got := r.f.received(); got != "" {
		t.Fatalf("the target received %q", got)
	}
	if _, err := r.inv.UpdateEndpoint(t.Context(), "u-root", r.a.ID, r.host.ID, r.vnc.ID,
		inventory.EndpointUpdate{CredentialUnverified: &yes}); err != nil {
		t.Fatal(err)
	}
	c, _ := r.screen(t, r.ops, r.vnc.ID, "?password=stored")
	var seen string
	read := func() string {
		_, m := wsRead(t, c)
		seen += m
		return m
	}
	if m := read(); !strings.Contains(m, `"type":"connected"`) {
		t.Fatalf("first message %q", m)
	}
	if m := read(); m != rfb {
		t.Fatalf("version %q", m)
	}
	wsWrite(t, c, rfb)
	if m := read(); m != "\x01\x01" {
		t.Fatalf("security types %q", m)
	}
	wsWrite(t, c, "\x01")
	if m := read(); m != "\x00\x00\x00\x00" {
		t.Fatalf("result %q", m)
	}
	wsWrite(t, c, "init")
	if m := read(); m != "init" {
		t.Fatalf("echo %q", m)
	}
	if strings.Contains(seen, "s3cretpw") || strings.Contains(seen, "0123456789abcdef") {
		t.Fatalf("the viewer saw %q", seen)
	}
	// A new address takes the assignment with it.
	other := "other.test"
	e, err := r.inv.UpdateEndpoint(t.Context(), "u-ops", r.a.ID, r.host.ID, r.vnc.ID, inventory.EndpointUpdate{Address: &other})
	if err != nil || e.Credential != "" || e.CredentialUnverified {
		t.Fatalf("after a move: %+v %v", e.Remote, err)
	}
}

// Consent to send a password on an unverified path is for that path: an
// operator who sets a jump host afterwards, or changes what is assigned, gets
// nothing (T138).
func TestVNCStoredPasswordConsentIsBound(t *testing.T) {
	t.Parallel()
	r := newRemoteRig(t, rfb)
	r.f.challenge = true
	store := credential.NewForTests(r.db.DB, audit.New(r.db.DB), r.vault, r.rbac)
	profile := func(ws, name string, k credential.Kind, user string) string {
		t.Helper()
		p, err := store.CreateProfile(t.Context(), "u-root", ws, credential.NewProfile{Name: name, Kind: k,
			Username: user, SecretType: credential.SecretPassword, Secret: []byte("s3cretpw")})
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	vnc := profile(r.a.ID, "screen", credential.KindVNC, "")
	update := func(actor string, u inventory.EndpointUpdate) (inventory.Endpoint, error) {
		return r.inv.UpdateEndpoint(t.Context(), actor, r.a.ID, r.host.ID, r.vnc.ID, u)
	}
	yes := true
	for name, id := range map[string]string{
		"an ssh profile":      profile(r.a.ID, "shell", credential.KindSSH, "admin"),
		"a bmc profile":       profile(r.a.ID, "bmc", credential.KindBMC, "admin"),
		"another workspace's": profile(r.b.ID, "theirs", credential.KindVNC, ""),
	} {
		if _, err := update("u-root", inventory.EndpointUpdate{Credential: &id}); err == nil {
			t.Errorf("%s was assigned", name)
		}
	}
	if _, err := update("u-root", inventory.EndpointUpdate{Credential: &vnc, CredentialUnverified: &yes}); err != nil {
		t.Fatal(err)
	}
	no := false
	if _, err := update("u-ops", inventory.EndpointUpdate{CredentialUnverified: &no}); err == nil {
		t.Error("an operator changed the consent")
	}
	other := "elsewhere.test"
	if _, err := update("u-ops", inventory.EndpointUpdate{Address: &other, Credential: &vnc}); err == nil {
		t.Error("an operator kept the password on a new address")
	}

	jump, err := r.inv.CreateHost(t.Context(), "u-root", r.a.ID, inventory.NewHost{Name: "jump"})
	if err != nil {
		t.Fatal(err)
	}
	_, have, err := r.inv.HostSettings(t.Context(), r.a.ID, r.host.ID)
	if err != nil {
		t.Fatal(err)
	}
	own := org.Settings{SSHCredentialProfile: have.SSHCredentialProfile.Value, JumpHost: &jump.ID}
	if err := r.inv.SetHostSettings(t.Context(), "u-ops", r.a.ID, r.host.ID, own); err != nil {
		t.Fatal(err)
	}
	c, _ := r.screen(t, r.ops, r.vnc.ID, "?password=stored")
	if _, m := wsRead(t, c); !strings.Contains(m, `"code":"unverified_path"`) {
		t.Fatalf("through a jump host set since: %q", m)
	}
	if got := r.f.received(); got != "" {
		t.Fatalf("the target received %q", got)
	}

	// Assigning another password, or moving the endpoint, does not carry the
	// old consent along.
	again := profile(r.a.ID, "screen2", credential.KindVNC, "")
	for name, u := range map[string]inventory.EndpointUpdate{
		"another profile": {Credential: &again},
		"another address": {Address: &other, Credential: &again},
	} {
		e, err := update("u-root", u)
		if err != nil || e.CredentialUnverified || e.CredentialPath != "jump:"+jump.ID {
			t.Errorf("%s: %+v %v", name, e.Remote, err)
		}
	}
	if e, err := update("u-root", inventory.EndpointUpdate{CredentialUnverified: &yes}); err != nil || !e.CredentialUnverified {
		t.Fatalf("consenting anew: %+v %v", e.Remote, err)
	}

	cp, err := r.inv.DuplicateHost(t.Context(), "u-root", r.a.ID, r.host.ID)
	if err != nil {
		t.Fatal(err)
	}
	eps, err := r.inv.Endpoints(t.Context(), r.a.ID, cp.Host.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range eps {
		if e.Credential != "" || e.CredentialUnverified || e.CredentialPath != "" {
			t.Errorf("the copy kept %+v", e.Remote)
		}
	}

	r.seal.mu.Lock()
	r.seal.sealed = true
	r.seal.mu.Unlock()
	c, _ = r.screen(t, r.ops, r.vnc.ID, "?password=stored")
	if c != nil {
		if _, m := wsRead(t, c); !strings.Contains(m, "sealed") {
			t.Fatalf("with a sealed vault: %q", m)
		}
	}
	if got := r.f.received(); got != "" {
		t.Fatalf("the target received %q", got)
	}
}
