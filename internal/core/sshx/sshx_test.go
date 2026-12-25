package sshx

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/id"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

// fakeNet stands in for DNS and TCP: names map to addresses, and addresses
// to in-process servers reached over net.Pipe. Nothing touches the network.
type fakeNet struct {
	mu      sync.Mutex
	names   map[string][]netip.Addr
	servers map[string]func(net.Conn)
	dials   []string
	conns   []*resetConn
}

func (n *fakeNet) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	a, ok := n.names[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return a, nil
}

func (n *fakeNet) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.dials = append(n.dials, address)
	h, ok := n.servers[address]
	if !ok {
		return nil, errors.New("connection refused")
	}
	client, server := net.Pipe()
	go h(server)
	c := &resetConn{Conn: client}
	n.conns = append(n.conns, c)
	return c, nil
}

// reset fails every connection dialed so far the way a lost one fails,
// rather than the peer closing it.
func (n *fakeNet) reset() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, c := range n.conns {
		c.broken.Store(true)
		_ = c.Close()
	}
}

type resetConn struct {
	net.Conn
	broken atomic.Bool
}

func (c *resetConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil && c.broken.Load() {
		err = syscall.ECONNRESET
	}
	return n, err
}

func (n *fakeNet) serve(addr string, h func(net.Conn)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.servers[addr] = h
}

func (n *fakeNet) dialCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.dials)
}

// sshServer answers the SSH handshake with the given host keys and accepts
// no authentication.
func sshServer(keys ...ssh.Signer) func(net.Conn) {
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		return nil, errors.New("no")
	}}
	for _, k := range keys {
		cfg.AddHostKey(k)
	}
	return func(raw net.Conn) {
		c := newAsyncConn(raw)
		defer func() { _ = c.Close() }()
		sc, _, _, err := ssh.NewServerConn(c, cfg)
		if err == nil {
			_ = sc.Close()
		}
	}
}

// asyncConn queues writes, so that both ends of a net.Pipe can send their
// version line at once, as SSH does, without blocking each other.
type asyncConn struct {
	net.Conn
	ch   chan []byte
	done chan struct{}
	once sync.Once
}

func newAsyncConn(c net.Conn) *asyncConn {
	a := &asyncConn{Conn: c, ch: make(chan []byte, 256), done: make(chan struct{})}
	go func() {
		for {
			select {
			case b := <-a.ch:
				if _, err := a.Conn.Write(b); err != nil {
					return
				}
			case <-a.done:
				return
			}
		}
	}()
	return a
}

func (a *asyncConn) Write(b []byte) (int, error) {
	select {
	case a.ch <- bytes.Clone(b):
		return len(b), nil
	case <-a.done:
		return 0, net.ErrClosed
	}
}

func (a *asyncConn) Close() error {
	a.once.Do(func() { close(a.done) })
	return a.Conn.Close()
}

func edKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer(t, k)
}

func ecKey(t *testing.T) ssh.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer(t, k)
}

func rsaKey(t *testing.T, bits int) ssh.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return signer(t, k)
}

func signer(t *testing.T, k any) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type env struct {
	s      *Service
	org    *org.Service
	inv    *inventory.Service
	creds  *credential.Service
	cc     *countingCreds
	rbac   *rbac.Service
	vault  *vault.Service
	db     *store.DB
	net    *fakeNet
	ws     string
	folder string
	host   inventory.Host
	ep     inventory.Endpoint
	admin  string
	oper   string
	viewer string
}

// allowAll lets every user assign profiles in org and inventory; their own
// tests cover assignment (T45).
type allowAll struct{}

func (allowAll) Authorize(context.Context, string, rbac.Permission, string) error { return nil }

const epAddr = "198.51.100.10"

func newEnv(t *testing.T) *env {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	v := vault.New(db.DB)
	if err := v.Initialize(t.Context(), vault.InitOptions{Key: bytes.Repeat([]byte{7}, 32)}); err != nil {
		t.Fatalf("vault: %v", err)
	}
	log := audit.New(db.DB)
	authz := rbac.New(db.DB, log)
	e := &env{org: org.New(db.DB, log, allowAll{}), inv: inventory.New(db.DB, log, allowAll{}),
		creds: credential.NewForTests(db.DB, log, v, authz), rbac: authz, vault: v, db: db,
		net: &fakeNet{names: map[string][]netip.Addr{}, servers: map[string]func(net.Conn){}}}
	e.cc = &countingCreds{Service: e.creds}
	e.s = New(Config{DB: db.DB, Audit: log, Authz: authz, Inventory: e.inv, Credentials: e.cc, Vault: v,
		Resolver: e.net, Dialer: e.net, Now: func() time.Time { return time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC) }})
	e.ws = e.workspace(t, "w1")
	e.admin, e.oper, e.viewer = e.member(t, e.ws, rbac.RoleAdmin), e.member(t, e.ws, rbac.RoleOperator),
		e.member(t, e.ws, rbac.RoleViewer)
	f, err := e.org.CreateFolder(t.Context(), "actor", e.ws, org.NewFolder{Name: "DC1"})
	if err != nil {
		t.Fatal(err)
	}
	e.folder = f.ID
	e.host, e.ep = e.mkHost(t, e.ws, "db-01", epAddr)
	return e
}

func (e *env) workspace(t *testing.T, name string) string {
	t.Helper()
	w, err := e.org.CreateWorkspace(t.Context(), "actor", name, "")
	if err != nil {
		t.Fatal(err)
	}
	return w.ID
}

func (e *env) member(t *testing.T, ws string, role rbac.Role) string {
	t.Helper()
	u := "u-" + id.New()
	if _, err := e.db.ExecContext(t.Context(), `INSERT INTO users (id, username) VALUES (?, ?)`, u, u); err != nil {
		t.Fatal(err)
	}
	if err := e.rbac.SetMembership(t.Context(), "actor", u, ws, role); err != nil {
		t.Fatal(err)
	}
	return u
}

func (e *env) mkHost(t *testing.T, ws, name, addr string) (inventory.Host, inventory.Endpoint) {
	t.Helper()
	folder := e.folder
	if ws != e.ws {
		folder = ""
	}
	h, err := e.inv.CreateHost(t.Context(), "actor", ws, inventory.NewHost{FolderID: folder, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	ep, err := e.inv.CreateEndpoint(t.Context(), "actor", ws, h.ID, inventory.NewEndpoint{Kind: "ssh", Address: addr})
	if err != nil {
		t.Fatal(err)
	}
	return h, ep
}

func (e *env) scan(t *testing.T, actor string) (ScanResult, error) {
	t.Helper()
	return e.s.ScanHostKey(t.Context(), actor, e.ws, e.host.ID, e.ep.ID)
}

// pin makes key the endpoint's confirmed pin through a scan and an admin's
// confirmation.
func (e *env) pin(t *testing.T, key ssh.Signer) {
	t.Helper()
	e.net.serve(net.JoinHostPort(e.ep.Address, fmt.Sprint(e.ep.Port)), sshServer(key))
	res, err := e.scan(t, e.oper)
	if !errors.Is(err, ErrHostKeyUnconfirmed) && !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("scan before pin: %v", err)
	}
	if err := e.s.ConfirmHostKey(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, res.Fingerprint); err != nil {
		t.Fatalf("confirm: %v", err)
	}
}

type event struct {
	action, result string
	details        map[string]any
	raw            string
}

func (e *env) wantEvent(t *testing.T, action, result string) event {
	t.Helper()
	var ev event
	if err := e.db.QueryRowContext(t.Context(), `SELECT action, result, details FROM audit_events
		ORDER BY seq DESC LIMIT 1`).Scan(&ev.action, &ev.result, &ev.raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(ev.raw), &ev.details); err != nil {
		t.Fatal(err)
	}
	if ev.action != action || ev.result != result {
		t.Fatalf("event %s/%s %s, want %s/%s", ev.action, ev.result, ev.raw, action, result)
	}
	return ev
}

func (e *env) rows(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM ssh_host_keys`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *env) view(t *testing.T) HostKeyView {
	t.Helper()
	v, err := e.s.HostKey(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestFirstPin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	key := edKey(t)
	fp := ssh.FingerprintSHA256(key.PublicKey())
	e.net.serve(epAddr+":22", sshServer(key))
	p, err := e.creds.CreateProfile(t.Context(), e.admin, e.ws, credential.NewProfile{Name: "DC1 root",
		Kind: credential.KindSSH, SecretType: credential.SecretPassword, Username: "root", Secret: []byte("s3cret")})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.org.SetFolderSettings(t.Context(), "actor", e.ws, e.folder,
		org.Settings{SSHCredentialProfile: &p.ID, SSHUser: new("ops")}); err != nil {
		t.Fatal(err)
	}

	// An operator's first scan stores the key as pending and is refused.
	res, err := e.scan(t, e.oper)
	if !errors.Is(err, ErrHostKeyUnconfirmed) || res.Fingerprint != fp || res.Pinned {
		t.Fatalf("first scan: %+v, %v", res, err)
	}
	ev := e.wantEvent(t, ActionHostKeyScan, "failure")
	if ev.details["fingerprint"] != fp || ev.details["error"] != ErrHostKeyUnconfirmed.Error() ||
		ev.details["dialed"] != epAddr+":22" {
		t.Errorf("scan event: %s", ev.raw)
	}

	// The admin sees the pending key and the credential that would go there (T45).
	v := e.view(t)
	if v.Pinned != nil || v.Pending == nil || v.Pending.Fingerprint != fp || v.Pending.By != e.oper ||
		v.Pending.Type != ssh.KeyAlgoED25519 {
		t.Fatalf("view: %+v", v)
	}
	if v.SSHProfile == nil || *v.SSHProfile != (ProfileRef{ID: p.ID, Name: "DC1 root", Username: "root"}) ||
		v.SSHUser != "ops" || v.Address != epAddr || v.Port != 22 {
		t.Errorf("view settings: %+v", v)
	}

	// An operator cannot confirm.
	err = e.s.ConfirmHostKey(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID, fp)
	if !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("operator confirm: %v", err)
	}
	e.wantEvent(t, ActionHostKeyConfirm, "failure")

	// An admin must name the fingerprint shown.
	err = e.s.ConfirmHostKey(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, "SHA256:other")
	if !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("stale confirm: %v", err)
	}
	if err := e.s.ConfirmHostKey(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, fp); err != nil {
		t.Fatal(err)
	}
	ev = e.wantEvent(t, ActionHostKeyConfirm, "success")
	if ev.details["fingerprint"] != fp || ev.details["ssh_credential_profile"] != p.ID ||
		ev.details["observed_by"] != e.oper {
		t.Errorf("confirm event: %s", ev.raw)
	}
	if v := e.view(t); v.Pinned == nil || v.Pinned.Fingerprint != fp || v.Pinned.By != e.admin || v.Pending != nil {
		t.Fatalf("view after confirm: %+v", v)
	}
	if err := e.s.ConfirmHostKey(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, fp); !errors.Is(err, ErrNoPendingKey) {
		t.Fatalf("confirm twice: %v", err)
	}

	// Now the key matches.
	res, err = e.scan(t, e.oper)
	if err != nil || !res.Pinned || res.Fingerprint != fp {
		t.Fatalf("scan after pin: %+v, %v", res, err)
	}
	e.wantEvent(t, ActionHostKeyScan, "success")
}

func TestChangedKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	oldKey, newKey := edKey(t), edKey(t)
	e.pin(t, oldKey)
	e.net.serve(epAddr+":22", sshServer(newKey))
	_, err := e.scan(t, e.oper)
	if !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("scan: %v", err)
	}
	ev := e.wantEvent(t, ActionHostKeyScan, "failure")
	oldFP, newFP := ssh.FingerprintSHA256(oldKey.PublicKey()), ssh.FingerprintSHA256(newKey.PublicKey())
	if ev.details["pinned_fingerprint"] != oldFP || ev.details["fingerprint"] != newFP {
		t.Errorf("event: %s", ev.raw)
	}
	v := e.view(t)
	if v.Pinned == nil || v.Pinned.Fingerprint != oldFP || v.Pending == nil || v.Pending.Fingerprint != newFP {
		t.Fatalf("view: %+v", v)
	}
	// The pin stays until an admin replaces it.
	if _, err := e.scan(t, e.oper); !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("second scan: %v", err)
	}
	if err := e.s.ConfirmHostKey(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, newFP); err != nil {
		t.Fatal(err)
	}
	if ev := e.wantEvent(t, ActionHostKeyConfirm, "success"); ev.details["previous_fingerprint"] != oldFP {
		t.Errorf("confirm event: %s", ev.raw)
	}
	if res, err := e.scan(t, e.oper); err != nil || !res.Pinned {
		t.Fatalf("scan after replace: %v", err)
	}
}

func TestKeyTypes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		key  func(*testing.T) ssh.Signer
		want error
	}{
		{"ed25519", edKey, ErrHostKeyUnconfirmed},
		{"ecdsa", ecKey, ErrHostKeyUnconfirmed},
		{"rsa2048", func(t *testing.T) ssh.Signer { return rsaKey(t, 2048) }, ErrHostKeyUnconfirmed},
		{"rsa1024", func(t *testing.T) ssh.Signer { return rsaKey(t, 1024) }, ErrHostKeyType},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.net.serve(epAddr+":22", sshServer(c.key(t)))
			if _, err := e.scan(t, e.oper); !errors.Is(err, c.want) {
				t.Fatalf("scan: %v, want %v", err, c.want)
			}
			if want := map[bool]int{true: 1, false: 0}[errors.Is(c.want, ErrHostKeyUnconfirmed)]; e.rows(t) != want {
				t.Errorf("rows = %d, want %d", e.rows(t), want)
			}
		})
	}
}

// A server with several keys presents the pinned one.
func TestSeveralHostKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ed, ec := edKey(t), ecKey(t)
	e.pin(t, ec)
	e.net.serve(epAddr+":22", sshServer(ed, ec))
	if res, err := e.scan(t, e.oper); err != nil || res.KeyType != ssh.KeyAlgoECDSA256 {
		t.Fatalf("scan: %+v, %v", res, err)
	}
}

func TestAddressChangeClearsPin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.pin(t, edKey(t))
	ep, err := e.inv.UpdateEndpoint(t.Context(), "actor", e.ws, e.host.ID, e.ep.ID,
		inventory.EndpointUpdate{Port: new(2222)})
	if err != nil {
		t.Fatal(err)
	}
	e.ep = ep
	if e.rows(t) != 0 {
		t.Fatal("pin kept after port change")
	}
	e.pin(t, edKey(t))
	if _, err := e.inv.UpdateEndpoint(t.Context(), "actor", e.ws, e.host.ID, e.ep.ID,
		inventory.EndpointUpdate{Driver: new("")}); err != nil {
		t.Fatal(err)
	}
	if e.rows(t) != 1 {
		t.Fatal("pin removed by an unrelated change")
	}
	if _, err := e.inv.UpdateEndpoint(t.Context(), "actor", e.ws, e.host.ID, e.ep.ID,
		inventory.EndpointUpdate{Address: new("198.51.100.11")}); err != nil {
		t.Fatal(err)
	}
	if e.rows(t) != 0 {
		t.Fatal("pin kept after address change")
	}
}

func TestSealedVaultNeverDials(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.net.serve(epAddr+":22", sshServer(edKey(t)))
	e.vault.Seal()
	if _, err := e.scan(t, e.oper); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("scan: %v", err)
	}
	if e.net.dialCount() != 0 {
		t.Fatal("dialed while sealed")
	}
	if ev := e.wantEvent(t, ActionHostKeyScan, "failure"); ev.details["error"] != vault.ErrSealed.Error() {
		t.Errorf("event: %s", ev.raw)
	}
}

func TestResolvedAddresses(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		addrs []string
		want  error
	}{
		{"loopback", []string{"127.0.0.1"}, ErrDeniedAddress},
		{"metadata", []string{"169.254.169.254"}, ErrDeniedAddress},
		{"mapped loopback", []string{"::ffff:127.0.0.1"}, ErrDeniedAddress},
		{"one of several", []string{"198.51.100.20", "127.0.0.1"}, ErrDeniedAddress},
		{"unknown name", nil, ErrUnreachable},
		{"allowed", []string{"198.51.100.20"}, ErrHostKeyUnconfirmed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			h, ep := e.mkHost(t, e.ws, "named", "db.example.net")
			if c.addrs != nil {
				for _, a := range c.addrs {
					e.net.names["db.example.net"] = append(e.net.names["db.example.net"], netip.MustParseAddr(a))
				}
			}
			e.net.serve("198.51.100.20:22", sshServer(edKey(t)))
			_, err := e.s.ScanHostKey(t.Context(), e.oper, e.ws, h.ID, ep.ID)
			if !errors.Is(err, c.want) {
				t.Fatalf("scan: %v, want %v", err, c.want)
			}
			if !errors.Is(c.want, ErrHostKeyUnconfirmed) && e.net.dialCount() != 0 {
				t.Errorf("dialed %v", e.net.dials)
			}
		})
	}
}

func TestUnreachable(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if _, err := e.scan(t, e.oper); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("scan: %v", err)
	}
	e.wantEvent(t, ActionHostKeyScan, "failure")
}

func TestHandshakeBounds(t *testing.T) {
	t.Parallel()
	cases := map[string]func(net.Conn){
		// Accepts and says nothing.
		"silent": func(c net.Conn) { _, _ = io.Copy(io.Discard, c); _ = c.Close() },
		// Sends an endless version line.
		"endless banner": func(c net.Conn) {
			defer func() { _ = c.Close() }()
			junk := bytes.Repeat([]byte("x"), 4096)
			for {
				if _, err := c.Write(junk); err != nil {
					return
				}
			}
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			// The caller gives up while the server is at it, however long the
			// way there took.
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var gaveUp atomic.Int64
			e.net.serve(epAddr+":22", func(c net.Conn) {
				time.AfterFunc(300*time.Millisecond, func() {
					gaveUp.Store(time.Now().UnixNano())
					cancel()
				})
				h(c)
			})
			_, err := e.s.ScanHostKey(ctx, e.oper, e.ws, e.host.ID, e.ep.ID)
			if !errors.Is(err, ErrHandshake) {
				t.Fatalf("scan: %v", err)
			}
			if at := gaveUp.Load(); at > 0 && time.Since(time.Unix(0, at)) > 5*time.Second {
				t.Errorf("took %v", time.Since(time.Unix(0, at)))
			}
		})
	}
}

func TestAuthorization(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.net.serve(epAddr+":22", sshServer(edKey(t)))
	if _, err := e.scan(t, e.viewer); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer scan: %v", err)
	}
	e.wantEvent(t, ActionHostKeyScan, "failure")
	if e.net.dialCount() != 0 {
		t.Fatal("dialed for a viewer")
	}
	if _, err := e.s.HostKey(t.Context(), e.viewer, e.ws, e.host.ID, e.ep.ID); err != nil {
		t.Fatalf("viewer view: %v", err)
	}
	if err := e.s.ResetHostKey(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("operator reset: %v", err)
	}
	e.wantEvent(t, ActionHostKeyReset, "failure")
}

func TestReset(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	key := edKey(t)
	e.pin(t, key)
	if err := e.s.ResetHostKey(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID); err != nil {
		t.Fatal(err)
	}
	ev := e.wantEvent(t, ActionHostKeyReset, "success")
	if ev.details["pinned_fingerprint"] != ssh.FingerprintSHA256(key.PublicKey()) || e.rows(t) != 0 {
		t.Errorf("event %s, rows %d", ev.raw, e.rows(t))
	}
	if _, err := e.scan(t, e.oper); !errors.Is(err, ErrHostKeyUnconfirmed) {
		t.Fatalf("scan after reset: %v", err)
	}
}

func TestOtherWorkspace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.net.serve(epAddr+":22", sshServer(edKey(t)))
	ws2 := e.workspace(t, "w2")
	admin2 := e.member(t, ws2, rbac.RoleAdmin)
	h2, ep2 := e.mkHost(t, ws2, "other", "198.51.100.30")
	bmc, err := e.inv.CreateEndpoint(t.Context(), "actor", e.ws, e.host.ID,
		inventory.NewEndpoint{Kind: "bmc", Address: "198.51.100.40"})
	if err != nil {
		t.Fatal(err)
	}
	e.pin(t, edKey(t))

	cases := []struct {
		name                string
		actor, ws, host, ep string
		want                error
	}{
		{"non-member", admin2, e.ws, e.host.ID, e.ep.ID, rbac.ErrNotMember},
		{"host of w1 through w2", admin2, ws2, e.host.ID, e.ep.ID, ErrNotFound},
		{"endpoint of w1 under a host of w2", admin2, ws2, h2.ID, e.ep.ID, ErrNotFound},
		{"endpoint of w2 under a host of w1", e.admin, e.ws, e.host.ID, ep2.ID, ErrNotFound},
		{"BMC endpoint", e.admin, e.ws, e.host.ID, bmc.ID, ErrNotFound},
	}
	for _, c := range cases {
		if _, err := e.s.ScanHostKey(t.Context(), c.actor, c.ws, c.host, c.ep); !errors.Is(err, c.want) {
			t.Errorf("%s: scan %v, want %v", c.name, err, c.want)
		}
		if _, err := e.s.HostKey(t.Context(), c.actor, c.ws, c.host, c.ep); !errors.Is(err, c.want) {
			t.Errorf("%s: view %v, want %v", c.name, err, c.want)
		}
		if err := e.s.ConfirmHostKey(t.Context(), c.actor, c.ws, c.host, c.ep, "x"); !errors.Is(err, c.want) {
			t.Errorf("%s: confirm %v, want %v", c.name, err, c.want)
		}
		if err := e.s.ResetHostKey(t.Context(), c.actor, c.ws, c.host, c.ep); !errors.Is(err, c.want) {
			t.Errorf("%s: reset %v, want %v", c.name, err, c.want)
		}
	}
	if e.rows(t) != 1 {
		t.Fatal("another workspace's admin changed the pin")
	}
}

func TestCleanBanner(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"Welcome\r\n":                            "Welcome\n",
		"a\x1b[31mred\x07\tb":                    "a[31mred\tb",
		"ok" + string(rune(0x202e)) + "evil\xff": "okevil",
		strings.Repeat("é", 4096):                strings.Repeat("é", MaxBannerBytes/2),
	}
	for in, want := range cases {
		if got := cleanBanner(in); got != want {
			t.Errorf("cleanBanner(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSchemaRefusesHalfSlots(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, err := e.db.ExecContext(t.Context(), `INSERT INTO ssh_host_keys (endpoint_id, pinned_type) VALUES (?, 'ssh-ed25519')`, e.ep.ID)
	if err == nil {
		t.Fatal("half a pin was stored")
	}
}

func TestErrorsCarryNoServerText(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.net.serve(epAddr+":22", func(c net.Conn) {
		defer func() { _ = c.Close() }()
		_, _ = fmt.Fprint(c, "SSH-2.0-evil secret-banner\r\n")
		_, _ = io.Copy(io.Discard, c)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	_, err := e.s.ScanHostKey(ctx, e.oper, e.ws, e.host.ID, e.ep.ID)
	if err == nil || strings.Contains(err.Error(), "secret-banner") || strings.Contains(err.Error(), "evil") {
		t.Fatalf("error %v", err)
	}
}

// A key seen before the endpoint's address changed belongs to the old
// device and is not stored for the new one.
func TestEndpointChangedDuringScan(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	dialed, release := make(chan struct{}), make(chan struct{})
	srv := sshServer(edKey(t))
	e.net.serve(epAddr+":22", func(c net.Conn) {
		close(dialed)
		<-release
		srv(c)
	})
	errc := make(chan error, 1)
	go func() {
		_, err := e.s.ScanHostKey(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID)
		errc <- err
	}()
	<-dialed
	if _, err := e.inv.UpdateEndpoint(t.Context(), "actor", e.ws, e.host.ID, e.ep.ID,
		inventory.EndpointUpdate{Address: new("198.51.100.11")}); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-errc; !errors.Is(err, ErrEndpointChanged) {
		t.Fatalf("scan: %v", err)
	}
	if e.rows(t) != 0 {
		t.Fatal("old device's key stored for the new address")
	}
	e.wantEvent(t, ActionHostKeyScan, "failure")
}

// A server that no longer offers a key of the pinned type shows a changed
// key, not a broken host.
func TestPinnedTypeGone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.pin(t, edKey(t))
	ec := ecKey(t)
	e.net.serve(epAddr+":22", sshServer(ec))
	res, err := e.scan(t, e.oper)
	if !errors.Is(err, ErrHostKeyChanged) || res.KeyType != ssh.KeyAlgoECDSA256 {
		t.Fatalf("scan: %+v, %v", res, err)
	}
	if v := e.view(t); v.Pending == nil || v.Pending.Fingerprint != ssh.FingerprintSHA256(ec.PublicKey()) {
		t.Fatalf("view: %+v", v)
	}
}
