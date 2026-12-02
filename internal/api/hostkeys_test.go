package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

// keyServer is an SSH server on a loopback listener. The sshx dialer below
// sends every connection to it, whatever the endpoint's address, so nothing
// leaves the machine and the address checks still see the stored address.
type keyServer struct {
	ln  net.Listener
	key ssh.Signer
}

func newKeyServer(t *testing.T) *keyServer {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ks := &keyServer{ln: ln, key: sg}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
					return nil, errors.New("denied")
				}}
				cfg.AddHostKey(sg)
				_, _, _, _ = ssh.NewServerConn(c, cfg)
			}()
		}
	}()
	return ks
}

func (ks *keyServer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, ks.ln.Addr().String())
}

// hostKeyHarness serves the host key routes with the real sshx service.
// Workspace A holds host db-01 with one SSH endpoint and a jump host.
type hostKeyHarness struct {
	credentialHarness
	inv        *inventory.Service
	server     *keyServer
	host, jump inventory.Host
	ep         inventory.Endpoint
	base       string
}

func newHostKeyHarness(t *testing.T) hostKeyHarness {
	t.Helper()
	ks := newKeyServer(t)
	var inv *inventory.Service
	ch := newCredentialHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service, v *vault.Service) {
		inv = inventory.New(db.DB, log, authz)
		cfg.Inventory = inv
		cfg.Members = authz
		cfg.HostKeys = sshx.New(sshx.Config{DB: db.DB, Audit: log, Authz: authz, Inventory: inv,
			Credentials: cfg.Credentials.(sshx.Credentials), Vault: v, Dialer: ks})
	})
	hh := hostKeyHarness{credentialHarness: ch, inv: inv, server: ks}
	var err error
	if hh.host, err = inv.CreateHost(t.Context(), "u-root", ch.a.ID, inventory.NewHost{Name: "db-01"}); err != nil {
		t.Fatal(err)
	}
	if hh.ep, err = inv.CreateEndpoint(t.Context(), "u-root", ch.a.ID, hh.host.ID,
		inventory.NewEndpoint{Kind: "ssh", Address: "198.51.100.10"}); err != nil {
		t.Fatal(err)
	}
	if hh.jump, err = inv.CreateHost(t.Context(), "u-root", ch.a.ID, inventory.NewHost{Name: "jump-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err = inv.CreateEndpoint(t.Context(), "u-root", ch.a.ID, hh.jump.ID,
		inventory.NewEndpoint{Kind: "ssh", Address: "198.51.100.20"}); err != nil {
		t.Fatal(err)
	}
	hh.base = "/api/workspaces/" + ch.a.ID + "/hosts/" + hh.host.ID + "/endpoints/" + hh.ep.ID + "/host-key"
	return hh
}

func (hh hostKeyHarness) state(t *testing.T, cookie string) (hostKeyJSON, string) {
	t.Helper()
	rec := hh.do(t, req{method: "GET", path: hh.base, cookie: cookie})
	if rec.Code != http.StatusOK {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	return decodeInto[hostKeyJSON](t, rec.Body.Bytes()), rec.Body.String()
}

func (hh hostKeyHarness) lastEvent(t *testing.T) (action, result, details string) {
	t.Helper()
	if err := hh.db.QueryRowContext(t.Context(), `SELECT action, result, details FROM audit_events
		ORDER BY seq DESC LIMIT 1`).Scan(&action, &result, &details); err != nil {
		t.Fatal(err)
	}
	return action, result, details
}

// TestHostKeyAcceptance: an operator fetches a new endpoint's key and sees
// it waiting, but cannot confirm or reset it; an admin sees the resolved
// profile, SSH user and jump chain, and confirms exactly the key shown.
func TestHostKeyAcceptance(t *testing.T) {
	t.Parallel()
	hh := newHostKeyHarness(t)
	fp := ssh.FingerprintSHA256(hh.server.key.PublicKey())

	if v, _ := hh.state(t, hh.viewer); v.State != "none" || v.Pinned != nil || v.Pending != nil || v.Address != "198.51.100.10" || v.Port != 22 {
		t.Fatalf("initial %+v", v)
	}
	if rec := hh.do(t, req{method: "POST", path: hh.base + "/scan", cookie: hh.viewer}); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer fetch: %d %s", rec.Code, rec.Body)
	}
	rec := hh.do(t, req{method: "POST", path: hh.base + "/scan", cookie: hh.ops})
	if rec.Code != http.StatusOK {
		t.Fatalf("fetch: %d %s", rec.Code, rec.Body)
	}
	if s := decodeInto[scanJSON](t, rec.Body.Bytes()); s.State != "pending" || s.Fingerprint != fp || s.KeyType != ssh.KeyAlgoED25519 {
		t.Fatalf("fetch %+v", s)
	}
	if a, r, _ := hh.lastEvent(t); a != sshx.ActionHostKeyScan || r != "failure" {
		t.Fatalf("event %s/%s", a, r)
	}

	// The admin's view carries what goes to the device once pinned (T45).
	p := hh.mkProfile(t, hh.root, hh.a.ID, `{"name":"DC1 root","kind":"ssh","username":"root","secret":"pw-1"}`)
	if err := hh.inv.SetHostSettings(t.Context(), "u-root", hh.a.ID, hh.host.ID,
		org.Settings{SSHCredentialProfile: &p.ID, SSHUser: new("ops"), JumpHost: &hh.jump.ID}); err != nil {
		t.Fatal(err)
	}
	v, body := hh.state(t, hh.ops)
	if v.State != "pending" || v.Pending == nil || v.Pending.Fingerprint != fp || v.Pending.By != "u-ops" ||
		v.Pending.ByName != nil || strings.Contains(body, "pw-1") {
		t.Fatalf("operator view %s", body)
	}
	v, body = hh.state(t, hh.root)
	if v.Pending == nil || v.Pending.ByName == nil || *v.Pending.ByName != "u-ops" || v.SSHProfile == nil ||
		v.SSHProfile.Name != "DC1 root" || v.SSHProfile.Username != "root" || v.SSHUser != "ops" ||
		len(v.JumpChain) != 1 || v.JumpChain[0] != (hostRefJSON{hh.jump.ID, "jump-1"}) || v.JumpChainRefused ||
		strings.Contains(body, "pw-1") {
		t.Fatalf("admin view %s", body)
	}

	// Operators get neither confirm nor reset; the refusal is audited.
	for _, r := range []req{{method: "POST", path: hh.base + "/confirm", body: `{"fingerprint":"` + fp + `"}`},
		{method: "DELETE", path: hh.base}} {
		r.cookie = hh.ops
		if rec := hh.do(t, r); rec.Code != http.StatusForbidden {
			t.Fatalf("operator %s: %d %s", r.method, rec.Code, rec.Body)
		}
		if a, res, d := hh.lastEvent(t); a != ActionAccessDenied || res != "denied" || !strings.Contains(d, "trust_host_keys") {
			t.Fatalf("event %s/%s %s", a, res, d)
		}
	}

	// The key was fetched directly, but the host now uses a jump host: it
	// cannot be confirmed until the chain matches again (T44, T45).
	if !v.ChainChanged {
		t.Fatalf("chain changed not shown: %s", body)
	}
	rec = hh.do(t, req{method: "POST", path: hh.base + "/confirm", cookie: hh.root, body: `{"fingerprint":"` + fp + `"}`})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "other jump hosts") {
		t.Fatalf("confirm with another chain: %d %s", rec.Code, rec.Body)
	}
	if err := hh.inv.SetHostSettings(t.Context(), "u-root", hh.a.ID, hh.host.ID,
		org.Settings{SSHCredentialProfile: &p.ID, SSHUser: new("ops")}); err != nil {
		t.Fatal(err)
	}
	if v, _ := hh.state(t, hh.root); v.ChainChanged || len(v.JumpChain) != 0 {
		t.Fatalf("view after restoring the chain %+v", v)
	}

	// A fingerprint other than the waiting one pins nothing.
	rec = hh.do(t, req{method: "POST", path: hh.base + "/confirm", cookie: hh.root, body: `{"fingerprint":"SHA256:other"}`})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "changed since") {
		t.Fatalf("stale confirm: %d %s", rec.Code, rec.Body)
	}
	if a, r, _ := hh.lastEvent(t); a != sshx.ActionHostKeyConfirm || r != "failure" {
		t.Fatalf("event %s/%s", a, r)
	}
	rec = hh.do(t, req{method: "POST", path: hh.base + "/confirm", cookie: hh.root, body: `{"fingerprint":"` + fp + `"}`})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
	}
	if a, r, d := hh.lastEvent(t); a != sshx.ActionHostKeyConfirm || r != "success" || !strings.Contains(d, p.ID) {
		t.Fatalf("event %s/%s %s", a, r, d)
	}
	if v, _ := hh.state(t, hh.viewer); v.State != "pinned" || v.Pinned == nil || v.Pinned.Fingerprint != fp || v.Pending != nil {
		t.Fatalf("after confirm %+v", v)
	}
	rec = hh.do(t, req{method: "POST", path: hh.base + "/confirm", cookie: hh.root, body: `{"fingerprint":"` + fp + `"}`})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "No host key is waiting") {
		t.Fatalf("second confirm: %d %s", rec.Code, rec.Body)
	}

	if rec := hh.do(t, req{method: "DELETE", path: hh.base, cookie: hh.root}); rec.Code != http.StatusNoContent {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body)
	}
	if a, r, d := hh.lastEvent(t); a != sshx.ActionHostKeyReset || r != "success" || !strings.Contains(d, fp) {
		t.Fatalf("event %s/%s %s", a, r, d)
	}
	if v, _ := hh.state(t, hh.viewer); v.State != "none" {
		t.Fatalf("after reset %+v", v)
	}
}

// The fetch through an unconfirmed jump host stores that host's key and
// answers 409 without the target's state.
func TestHostKeyFetchJumpHostUnconfirmed(t *testing.T) {
	t.Parallel()
	hh := newHostKeyHarness(t)
	p := hh.mkProfile(t, hh.root, hh.a.ID, `{"name":"jump","kind":"ssh","username":"jump","secret":"pw-1"}`)
	if err := hh.inv.SetHostSettings(t.Context(), "u-root", hh.a.ID, hh.host.ID, org.Settings{JumpHost: &hh.jump.ID}); err != nil {
		t.Fatal(err)
	}
	if err := hh.inv.SetHostSettings(t.Context(), "u-root", hh.a.ID, hh.jump.ID, org.Settings{SSHCredentialProfile: &p.ID}); err != nil {
		t.Fatal(err)
	}
	rec := hh.do(t, req{method: "POST", path: hh.base + "/scan", cookie: hh.ops})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "jump host") ||
		strings.Contains(rec.Body.String(), "SHA256") {
		t.Fatalf("fetch: %d %s", rec.Code, rec.Body)
	}
	if v, _ := hh.state(t, hh.ops); v.State != "none" {
		t.Fatalf("target state %+v", v)
	}
}

// Another workspace's members, and paths mixing workspaces, find nothing.
func TestHostKeyOtherWorkspace(t *testing.T) {
	t.Parallel()
	hh := newHostKeyHarness(t)
	other := "/api/workspaces/" + hh.b.ID + "/hosts/" + hh.host.ID + "/endpoints/" + hh.ep.ID + "/host-key"
	jumpEP := "/api/workspaces/" + hh.a.ID + "/hosts/" + hh.jump.ID + "/endpoints/" + hh.ep.ID + "/host-key"
	for _, r := range []req{
		{method: "GET", path: hh.base, cookie: hh.otherTeam},
		{method: "POST", path: hh.base + "/scan", cookie: hh.otherTeam},
		{method: "POST", path: hh.base + "/confirm", cookie: hh.otherTeam, body: `{"fingerprint":"x"}`},
		{method: "DELETE", path: hh.base, cookie: hh.otherTeam},
		{method: "GET", path: other, cookie: hh.otherTeam},
		{method: "POST", path: other + "/scan", cookie: hh.otherTeam},
		{method: "POST", path: other + "/confirm", cookie: hh.otherTeam, body: `{"fingerprint":"x"}`},
		{method: "DELETE", path: other, cookie: hh.otherTeam},
		{method: "GET", path: jumpEP, cookie: hh.root},
		{method: "DELETE", path: jumpEP, cookie: hh.root},
	} {
		if rec := hh.do(t, r); rec.Code != http.StatusNotFound {
			t.Errorf("%s %s: %d %s", r.method, r.path, rec.Code, rec.Body)
		}
	}
}

// Writes need the CSRF token, a JSON body within the cap, and a
// fingerprint.
func TestHostKeyRequestChecks(t *testing.T) {
	t.Parallel()
	hh := newHostKeyHarness(t)
	for _, c := range []struct {
		r    req
		want int
	}{
		{req{method: "POST", path: hh.base + "/confirm", body: `{"fingerprint":"x"}`, csrf: "-"}, http.StatusForbidden},
		{req{method: "DELETE", path: hh.base, csrf: "-"}, http.StatusForbidden},
		{req{method: "POST", path: hh.base + "/scan", csrf: "-"}, http.StatusForbidden},
		{req{method: "POST", path: hh.base + "/confirm", body: `{"fingerprint":"` + strings.Repeat("a", maxBodyBytes) + `"}`},
			http.StatusRequestEntityTooLarge},
		{req{method: "POST", path: hh.base + "/confirm", body: `{}`}, http.StatusBadRequest},
		{req{method: "POST", path: hh.base + "/confirm", body: `{"fingerprint":"x","key":"y"}`}, http.StatusBadRequest},
	} {
		c.r.cookie = hh.root
		if rec := hh.do(t, c.r); rec.Code != c.want {
			t.Errorf("%s %s %.40s: %d %s, want %d", c.r.method, c.r.path, c.r.body, rec.Code, rec.Body, c.want)
		}
	}
}

// fakeKeys blocks scans until released and counts them.
type fakeKeys struct {
	HostKeys
	mu      sync.Mutex
	scans   int
	started chan struct{}
	release chan struct{}
	res     sshx.ScanResult
	err     error
}

func (f *fakeKeys) ScanHostKey(context.Context, string, string, string, string) (sshx.ScanResult, error) {
	f.mu.Lock()
	f.scans++
	f.mu.Unlock()
	if f.started != nil {
		f.started <- struct{}{}
		<-f.release
	}
	if f.err == nil && f.res == (sshx.ScanResult{}) {
		return sshx.ScanResult{}, sshx.ErrUnreachable
	}
	return f.res, f.err
}

// Fetches are limited per user each minute, and to one at a time per
// endpoint.
func TestHostKeyFetchLimits(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	fk := &fakeKeys{}
	oh := newOrgHarnessWith(t, func(cfg *Config, _ *store.DB, _ *audit.Log, _ *rbac.Service) {
		cfg.HostKeys, cfg.Now = fk, clock
	})
	path := func(ep string) string {
		return "/api/workspaces/" + oh.a.ID + "/hosts/h1/endpoints/" + ep + "/host-key/scan"
	}
	for i := range scansPerUser {
		if rec := oh.do(t, req{method: "POST", path: path("e1"), cookie: oh.ops}); rec.Code != http.StatusBadGateway {
			t.Fatalf("fetch %d: %d %s", i, rec.Code, rec.Body)
		}
	}
	rec := oh.do(t, req{method: "POST", path: path("e1"), cookie: oh.ops})
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" || fk.scans != scansPerUser {
		t.Fatalf("over the limit: %d %s, %d scans", rec.Code, rec.Body, fk.scans)
	}
	mu.Lock()
	now = now.Add(scanWindow)
	mu.Unlock()

	fk.started, fk.release = make(chan struct{}, 4), make(chan struct{})
	done := make(chan int)
	go func() {
		done <- oh.do(t, req{method: "POST", path: path("e1"), cookie: oh.ops}).Code
	}()
	<-fk.started
	if rec := oh.do(t, req{method: "POST", path: path("e1"), cookie: oh.ops}); rec.Code != http.StatusTooManyRequests ||
		!strings.Contains(rec.Body.String(), "already running") {
		t.Errorf("second fetch of the endpoint: %d %s", rec.Code, rec.Body)
	}
	close(fk.release)
	if code := <-done; code != http.StatusBadGateway {
		t.Errorf("first fetch: %d", code)
	}
	// The endpoint is free again once the fetch ended.
	if rec := oh.do(t, req{method: "POST", path: path("e1"), cookie: oh.ops}); rec.Code != http.StatusBadGateway {
		t.Errorf("fetch after the first ended: %d %s", rec.Code, rec.Body)
	}
}

// Each scan outcome answers its own status, and a jump host's failure is
// not worded as the target's.
func TestHostKeyFetchOutcomes(t *testing.T) {
	t.Parallel()
	key := sshx.ScanResult{Fingerprint: "SHA256:x", KeyType: "ssh-ed25519"}
	jump := sshx.ScanResult{AtJumpHost: true}
	for _, c := range []struct {
		res        sshx.ScanResult
		err        error
		code       int
		state, msg string
	}{
		{key, sshx.ErrHostKeyChanged, http.StatusOK, "changed", ""},
		{key, nil, http.StatusOK, "pinned", ""},
		{sshx.ScanResult{AtJumpHost: true, Fingerprint: "SHA256:j"}, sshx.ErrHostKeyChanged, http.StatusConflict, "", msgJumpKey},
		{jump, sshx.ErrUnreachable, http.StatusBadGateway, "", msgJumpHop},
		{jump, sshx.ErrHostKeyType, http.StatusBadGateway, "", msgJumpHop},
		{sshx.ScanResult{}, sshx.ErrUnreachable, http.StatusBadGateway, "", msgNoReach},
		{key, fmt.Errorf("%w (%w)", sshx.ErrHostKeyUnconfirmed, sshx.ErrPendingNotStored), http.StatusInternalServerError, "", ""},
		{sshx.ScanResult{}, vault.ErrSealed, http.StatusServiceUnavailable, "", "The vault is sealed."},
		{key, sshx.ErrEndpointChanged, http.StatusConflict, "", msgEPChanged},
		{sshx.ScanResult{}, sshx.ErrChainChanged, http.StatusConflict, "", msgChain},
	} {
		fk := &fakeKeys{res: c.res, err: c.err}
		oh := newOrgHarnessWith(t, func(cfg *Config, _ *store.DB, _ *audit.Log, _ *rbac.Service) { cfg.HostKeys = fk })
		rec := oh.do(t, req{method: "POST", path: "/api/workspaces/" + oh.a.ID + "/hosts/h1/endpoints/e1/host-key/scan", cookie: oh.ops})
		if rec.Code != c.code || c.msg != "" && !strings.Contains(rec.Body.String(), c.msg) ||
			c.state != "" && decodeInto[scanJSON](t, rec.Body.Bytes()).State != c.state {
			t.Errorf("%v: %d %s", c.err, rec.Code, rec.Body)
		}
	}
}
