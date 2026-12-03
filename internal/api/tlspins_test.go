package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

// certServer is a TLS server on a loopback listener standing in for a BMC.
// The pin service's dialer sends every connection to it, whatever the
// endpoint's address, so nothing leaves the machine and the address checks
// still see the stored address. It reads until the client closes.
type certServer struct {
	ln net.Listener
	mu sync.Mutex
	// cfg is the server's configuration; swap it to change the device's
	// key or protocol.
	cfg *tls.Config
	key *ecdsa.PrivateKey
}

func newCertServer(t *testing.T) *certServer {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	cs := &certServer{ln: ln}
	cs.setCert(t, false)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			cs.mu.Lock()
			cfg := cs.cfg
			cs.mu.Unlock()
			go func() {
				tc := tls.Server(c, cfg)
				defer func() { _ = tc.Close() }()
				_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(io.Discard, tc)
			}()
		}
	}()
	return cs
}

// setCert gives the server a new P-256 key; tls10 limits it to TLS 1.0, as
// old firmware. It returns the new certificate's SPKI fingerprint.
func (cs *certServer) setCert(t *testing.T, tls10 bool) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return cs.serveKey(t, k, tls10)
}

// serveKey serves a new certificate for k.
func (cs *certServer) serveKey(t *testing.T, k *ecdsa.PrivateKey, tls10 bool) string {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idrac-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}}}
	if tls10 {
		cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS10, tls.VersionTLS10
	}
	cs.mu.Lock()
	cs.cfg, cs.key = cfg, k
	cs.mu.Unlock()
	return tlslegacy.Fingerprint(leaf)
}

func (cs *certServer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, cs.ln.Addr().String())
}

// tlsPinHarness serves the TLS pin routes with the real pin service.
// Workspace A holds host bmc-01 with one BMC endpoint and one SSH endpoint.
type tlsPinHarness struct {
	credentialHarness
	inv    *inventory.Service
	server *certServer
	host   inventory.Host
	ep     inventory.Endpoint
	ssh    inventory.Endpoint
	base   string
}

func newTLSPinHarness(t *testing.T) tlsPinHarness {
	t.Helper()
	return newTLSPinHarnessWith(t, nil)
}

// newTLSPinHarnessWith is newTLSPinHarness with more configuration, given
// the pin service.
func newTLSPinHarnessWith(t *testing.T, more func(*Config, *tlslegacy.PinService, *audit.Log)) tlsPinHarness {
	t.Helper()
	cs := newCertServer(t)
	var inv *inventory.Service
	ch := newCredentialHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service, v *vault.Service) {
		inv = inventory.New(db.DB, log, authz)
		cfg.Inventory = inv
		cfg.Members = authz
		pins := tlslegacy.NewPinService(tlslegacy.PinConfig{DB: db.DB, Audit: log, Authz: authz, Inventory: inv,
			Credentials: cfg.Credentials.(tlslegacy.Credentials), Vault: v, Dialer: cs})
		cfg.TLSPins = pins
		if more != nil {
			more(cfg, pins, log)
		}
	})
	hh := tlsPinHarness{credentialHarness: ch, inv: inv, server: cs}
	var err error
	if hh.host, err = inv.CreateHost(t.Context(), "u-root", ch.a.ID, inventory.NewHost{Name: "bmc-01"}); err != nil {
		t.Fatal(err)
	}
	if hh.ep, err = inv.CreateEndpoint(t.Context(), "u-root", ch.a.ID, hh.host.ID,
		inventory.NewEndpoint{Kind: "bmc", Address: "198.51.100.30", Driver: "idrac"}); err != nil {
		t.Fatal(err)
	}
	if hh.ssh, err = inv.CreateEndpoint(t.Context(), "u-root", ch.a.ID, hh.host.ID,
		inventory.NewEndpoint{Kind: "ssh", Address: "198.51.100.30"}); err != nil {
		t.Fatal(err)
	}
	hh.base = hh.path(ch.a.ID, hh.host.ID, hh.ep.ID)
	return hh
}

func (hh tlsPinHarness) path(ws, host, ep string) string {
	return "/api/workspaces/" + ws + "/hosts/" + host + "/endpoints/" + ep + "/tls-pin"
}

func (hh tlsPinHarness) state(t *testing.T, cookie string) (tlsPinJSON, string) {
	t.Helper()
	rec := hh.do(t, req{method: "GET", path: hh.base, cookie: cookie})
	if rec.Code != http.StatusOK {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	return decodeInto[tlsPinJSON](t, rec.Body.Bytes()), rec.Body.String()
}

func (hh tlsPinHarness) scan(t *testing.T, cookie string) certScanJSON {
	t.Helper()
	rec := hh.do(t, req{method: "POST", path: hh.base + "/scan", cookie: cookie})
	if rec.Code != http.StatusOK {
		t.Fatalf("fetch: %d %s", rec.Code, rec.Body)
	}
	return decodeInto[certScanJSON](t, rec.Body.Bytes())
}

// confirmBody is a confirm of fingerprint with the pending revision an
// admin is shown.
func (hh tlsPinHarness) confirmBody(t *testing.T, fingerprint string) string {
	t.Helper()
	v, _ := hh.state(t, hh.root)
	rev := ""
	if v.Pending != nil {
		rev = v.Pending.Revision
	}
	return `{"fingerprint":"` + fingerprint + `","revision":"` + rev + `"}`
}

func (hh tlsPinHarness) lastEvent(t *testing.T) (action, result, details string) {
	t.Helper()
	if err := hh.db.QueryRowContext(t.Context(), `SELECT action, result, details FROM audit_events
		ORDER BY seq DESC LIMIT 1`).Scan(&action, &result, &details); err != nil {
		t.Fatal(err)
	}
	return action, result, details
}

// TestTLSPinAcceptance: an operator fetches a new BMC's certificate and sees
// it waiting, but cannot confirm or reset it; an admin sees the resolved
// BMC profile and the TLS version, and confirms exactly the certificate
// shown.
func TestTLSPinAcceptance(t *testing.T) {
	t.Parallel()
	hh := newTLSPinHarness(t)
	fp := hh.server.setCert(t, false)

	if v, _ := hh.state(t, hh.viewer); v.State != "none" || v.Pinned != nil || v.Pending != nil ||
		v.Address != "198.51.100.30" || v.Port != 443 || v.Kind != "bmc" || v.Driver != "idrac" {
		t.Fatalf("initial %+v", v)
	}
	if rec := hh.do(t, req{method: "POST", path: hh.base + "/scan", cookie: hh.viewer}); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer fetch: %d %s", rec.Code, rec.Body)
	}
	if s := hh.scan(t, hh.ops); s.State != "pending" || s.Fingerprint != fp || s.Profile != "modern" || s.Version != "TLS 1.3" {
		t.Fatalf("fetch %+v", s)
	}
	if a, r, _ := hh.lastEvent(t); a != tlslegacy.ActionPinScan || r != "failure" {
		t.Fatalf("event %s/%s", a, r)
	}

	// The admin's view carries the credential that goes to the device once
	// pinned (T45), and never its secret.
	p := hh.mkProfile(t, hh.root, hh.a.ID, `{"name":"DC1 iDRAC","kind":"bmc","username":"root","secret":"pw-1"}`)
	if err := hh.inv.SetHostSettings(t.Context(), "u-root", hh.a.ID, hh.host.ID,
		org.Settings{BMCCredentialProfile: &p.ID}); err != nil {
		t.Fatal(err)
	}
	v, body := hh.state(t, hh.ops)
	if v.State != "pending" || v.Pending == nil || v.Pending.Fingerprint != fp || v.Pending.By != "u-ops" ||
		v.Pending.ByName != nil || strings.Contains(body, "pw-1") || strings.Contains(body, "byName") {
		t.Fatalf("operator view %s", body)
	}
	v, body = hh.state(t, hh.root)
	pe := v.Pending
	if pe == nil || pe.ByName == nil || *pe.ByName != "u-ops" || v.BMCProfile == nil || v.BMCProfile.ID != p.ID ||
		v.BMCProfile.Name != "DC1 iDRAC" || v.BMCProfile.Username != "root" || strings.Contains(body, "pw-1") {
		t.Fatalf("admin view %s", body)
	}
	if pe.Profile != "modern" || pe.Version != "TLS 1.3" || pe.Suite == "" || pe.KeyType != "ECDSA P-256" ||
		pe.Subject != "CN=idrac-test" || len(pe.CertSHA256) != 95 || pe.NotAfter.IsZero() {
		t.Fatalf("certificate details %+v", pe)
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

	// A fingerprint other than the waiting one pins nothing.
	rec := hh.do(t, req{method: "POST", path: hh.base + "/confirm", cookie: hh.root, body: hh.confirmBody(t, "SHA256:other")})
	if rec.Code != http.StatusConflict || rec.Body.String() == "" || !strings.Contains(rec.Body.String(), "changed since") {
		t.Fatalf("stale confirm: %d %s", rec.Code, rec.Body)
	}
	if a, r, _ := hh.lastEvent(t); a != tlslegacy.ActionPinConfirm || r != "failure" {
		t.Fatalf("event %s/%s", a, r)
	}
	rec = hh.do(t, req{method: "POST", path: hh.base + "/confirm", cookie: hh.root, body: hh.confirmBody(t, fp)})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
	}
	if a, r, d := hh.lastEvent(t); a != tlslegacy.ActionPinConfirm || r != "success" || !strings.Contains(d, p.ID) {
		t.Fatalf("event %s/%s %s", a, r, d)
	}
	if v, _ := hh.state(t, hh.viewer); v.State != "pinned" || v.Pinned == nil || v.Pinned.Fingerprint != fp || v.Pending != nil {
		t.Fatalf("after confirm %+v", v)
	}
	rec = hh.do(t, req{method: "POST", path: hh.base + "/confirm", cookie: hh.root, body: `{"fingerprint":"` + fp + `","revision":"r"}`})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "No certificate is waiting") {
		t.Fatalf("second confirm: %d %s", rec.Code, rec.Body)
	}
	if s := hh.scan(t, hh.ops); s.State != "pinned" || s.Fingerprint != fp {
		t.Fatalf("fetch after confirm %+v", s)
	}

	if rec := hh.do(t, req{method: "DELETE", path: hh.base, cookie: hh.root}); rec.Code != http.StatusNoContent {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body)
	}
	if a, r, d := hh.lastEvent(t); a != tlslegacy.ActionPinReset || r != "success" || !strings.Contains(d, fp) {
		t.Fatalf("event %s/%s %s", a, r, d)
	}
	if v, _ := hh.state(t, hh.viewer); v.State != "none" {
		t.Fatalf("after reset %+v", v)
	}
}

// A new key next to a pin is "changed" and shows both; a TLS 1.0-only
// device is fetched with the legacy profile, which the view names.
func TestTLSPinChangedAndLegacy(t *testing.T) {
	t.Parallel()
	hh := newTLSPinHarness(t)
	old := hh.server.setCert(t, false)
	hh.scan(t, hh.ops)
	if rec := hh.do(t, req{method: "POST", path: hh.base + "/confirm", cookie: hh.root,
		body: hh.confirmBody(t, old)}); rec.Code != http.StatusNoContent {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
	}
	// A modern pin never falls back: the legacy-only device is refused
	// without storing anything.
	hh.server.setCert(t, true)
	if rec := hh.do(t, req{method: "POST", path: hh.base + "/scan", cookie: hh.ops}); rec.Code != http.StatusBadGateway ||
		!strings.Contains(rec.Body.String(), msgCertHandshake) {
		t.Fatalf("legacy device behind a modern pin: %d %s", rec.Code, rec.Body)
	}
	if v, _ := hh.state(t, hh.root); v.State != "pinned" {
		t.Fatalf("after the refused fetch %+v", v)
	}

	fresh := hh.server.setCert(t, false)
	if s := hh.scan(t, hh.ops); s.State != "changed" || s.Fingerprint != fresh {
		t.Fatalf("changed fetch %+v", s)
	}
	v, _ := hh.state(t, hh.root)
	if v.State != "changed" || v.Pinned == nil || v.Pinned.Fingerprint != old || v.Pending == nil || v.Pending.Fingerprint != fresh {
		t.Fatalf("changed view %+v", v)
	}

	if rec := hh.do(t, req{method: "DELETE", path: hh.base, cookie: hh.root}); rec.Code != http.StatusNoContent {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body)
	}
	legacy := hh.server.setCert(t, true)
	if s := hh.scan(t, hh.ops); s.State != "pending" || s.Fingerprint != legacy || s.Profile != "legacy" || s.Version != "TLS 1.0" {
		t.Fatalf("legacy fetch %+v", s)
	}
	if v, _ := hh.state(t, hh.root); v.Pending == nil || v.Pending.Profile != "legacy" || v.Pending.Version != "TLS 1.0" {
		t.Fatalf("legacy view %+v", v)
	}
}

// A certificate observed again with the same key over legacy TLS is not
// the one the admin was shown: confirming the shown revision pins nothing
// (T29). The sealed vault refuses fetches before any dial.
func TestTLSPinStaleRevisionAndSealed(t *testing.T) {
	t.Parallel()
	hh := newTLSPinHarness(t)
	fp := hh.server.setCert(t, false)
	hh.scan(t, hh.ops)
	shown := hh.confirmBody(t, fp)
	if got := hh.server.serveKey(t, hh.server.key, true); got != fp {
		t.Fatalf("same key, other fingerprint: %s", got)
	}
	if s := hh.scan(t, hh.ops); s.State != "pending" || s.Profile != "legacy" {
		t.Fatalf("legacy fetch %+v", s)
	}
	rec := hh.do(t, req{method: "POST", path: hh.base + "/confirm", cookie: hh.root, body: shown})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "changed since") {
		t.Fatalf("confirm with the shown revision: %d %s", rec.Code, rec.Body)
	}
	if v, _ := hh.state(t, hh.root); v.State != "pending" || v.Pinned != nil || v.Pending.Profile != "legacy" {
		t.Fatalf("after the refused confirm %+v", v)
	}

	hh.vault.Seal()
	rec = hh.do(t, req{method: "POST", path: hh.base + "/scan", cookie: hh.ops})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("sealed fetch: %d %s", rec.Code, rec.Body)
	}
}

// Subjects and issuers chosen by the device cannot pose as other facts in
// the dialog: invisible and line-breaking characters are shown escaped,
// and long names are cut.
func TestShownName(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"CN=idrac, O=Dell Inc.":           "CN=idrac, O=Dell Inc.",
		"CN=a\nKey fingerprint: SHA256:x": `CN=a\u{a}Key fingerprint: SHA256:x`,
		"CN=\u202egnp.exe":                `CN=\u{202e}gnp.exe`,
		"CN=a\u200bb\u00a0c":              `CN=a\u{200b}b\u{a0}c`,
		strings.Repeat("é", 300):          strings.Repeat("é", maxShownName) + "…",
	} {
		if got := shownName(in); got != want {
			t.Errorf("shownName(%q) = %q, want %q", in, got, want)
		}
	}
}

// Another workspace's members, paths mixing workspaces or hosts, and SSH
// endpoints find nothing.
func TestTLSPinOtherWorkspace(t *testing.T) {
	t.Parallel()
	hh := newTLSPinHarness(t)
	other := hh.path(hh.b.ID, hh.host.ID, hh.ep.ID)
	sshEP := hh.path(hh.a.ID, hh.host.ID, hh.ssh.ID)
	stranger, err := hh.inv.CreateHost(t.Context(), "u-root", hh.a.ID, inventory.NewHost{Name: "other"})
	if err != nil {
		t.Fatal(err)
	}
	wrongHost := hh.path(hh.a.ID, stranger.ID, hh.ep.ID)
	confirm := `{"fingerprint":"x","revision":"r"}`
	for _, r := range []req{
		{method: "GET", path: hh.base, cookie: hh.otherTeam},
		{method: "POST", path: hh.base + "/scan", cookie: hh.otherTeam},
		{method: "POST", path: hh.base + "/confirm", cookie: hh.otherTeam, body: confirm},
		{method: "DELETE", path: hh.base, cookie: hh.otherTeam},
		{method: "GET", path: other, cookie: hh.otherTeam},
		{method: "POST", path: other + "/scan", cookie: hh.otherTeam},
		{method: "POST", path: other + "/confirm", cookie: hh.otherTeam, body: confirm},
		{method: "DELETE", path: other, cookie: hh.otherTeam},
		{method: "GET", path: wrongHost, cookie: hh.root},
		{method: "POST", path: wrongHost + "/scan", cookie: hh.root},
		{method: "POST", path: wrongHost + "/confirm", cookie: hh.root, body: confirm},
		{method: "DELETE", path: wrongHost, cookie: hh.root},
		{method: "GET", path: sshEP, cookie: hh.root},
		{method: "POST", path: sshEP + "/scan", cookie: hh.root},
		{method: "POST", path: sshEP + "/confirm", cookie: hh.root, body: confirm},
		{method: "DELETE", path: sshEP, cookie: hh.root},
	} {
		if rec := hh.do(t, r); rec.Code != http.StatusNotFound {
			t.Errorf("%s %s: %d %s", r.method, r.path, rec.Code, rec.Body)
		}
	}
}

// Writes need the CSRF token, a JSON body within the cap, and a
// fingerprint.
func TestTLSPinRequestChecks(t *testing.T) {
	t.Parallel()
	hh := newTLSPinHarness(t)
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
		{req{method: "POST", path: hh.base + "/confirm", body: `{"fingerprint":"x"}`}, http.StatusBadRequest},
		{req{method: "POST", path: hh.base + "/confirm", body: `{"fingerprint":"x","revision":"r","cert":"y"}`}, http.StatusBadRequest},
	} {
		c.r.cookie = hh.root
		if rec := hh.do(t, c.r); rec.Code != c.want {
			t.Errorf("%s %s %.40s: %d %s, want %d", c.r.method, c.r.path, c.r.body, rec.Code, rec.Body, c.want)
		}
	}
}

// fakePins blocks scans until released and counts them.
type fakePins struct {
	TLSPins
	mu      sync.Mutex
	scans   int
	started chan struct{}
	release chan struct{}
	res     tlslegacy.ScanResult
	err     error
}

func (f *fakePins) ScanCertificate(context.Context, string, string, string, string) (tlslegacy.ScanResult, error) {
	f.mu.Lock()
	f.scans++
	f.mu.Unlock()
	if f.started != nil {
		f.started <- struct{}{}
		<-f.release
	}
	if f.err == nil && f.res == (tlslegacy.ScanResult{}) {
		return tlslegacy.ScanResult{}, tlslegacy.ErrUnreachable
	}
	return f.res, f.err
}

// Fetches are limited per user each minute, and to one at a time per
// endpoint.
func TestTLSPinFetchLimits(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	fp := &fakePins{}
	oh := newOrgHarnessWith(t, func(cfg *Config, _ *store.DB, _ *audit.Log, _ *rbac.Service) {
		cfg.TLSPins, cfg.Now = fp, clock
	})
	path := "/api/workspaces/" + oh.a.ID + "/hosts/h1/endpoints/e1/tls-pin/scan"
	for i := range scansPerUser {
		if rec := oh.do(t, req{method: "POST", path: path, cookie: oh.ops}); rec.Code != http.StatusBadGateway {
			t.Fatalf("fetch %d: %d %s", i, rec.Code, rec.Body)
		}
	}
	rec := oh.do(t, req{method: "POST", path: path, cookie: oh.ops})
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" || fp.scans != scansPerUser {
		t.Fatalf("over the limit: %d %s, %d scans", rec.Code, rec.Body, fp.scans)
	}
	mu.Lock()
	now = now.Add(scanWindow)
	mu.Unlock()

	fp.started, fp.release = make(chan struct{}, 4), make(chan struct{})
	done := make(chan int)
	go func() {
		done <- oh.do(t, req{method: "POST", path: path, cookie: oh.ops}).Code
	}()
	<-fp.started
	if rec := oh.do(t, req{method: "POST", path: path, cookie: oh.ops}); rec.Code != http.StatusTooManyRequests ||
		rec.Header().Get("Retry-After") == "" || !strings.Contains(rec.Body.String(), "already running") {
		t.Errorf("second fetch of the endpoint: %d %s", rec.Code, rec.Body)
	}
	close(fp.release)
	if code := <-done; code != http.StatusBadGateway {
		t.Errorf("first fetch: %d", code)
	}
	if rec := oh.do(t, req{method: "POST", path: path, cookie: oh.ops}); rec.Code != http.StatusBadGateway {
		t.Errorf("fetch after the first ended: %d %s", rec.Code, rec.Body)
	}
}

// Each scan outcome answers its own status and a constant message.
func TestTLSPinFetchOutcomes(t *testing.T) {
	t.Parallel()
	cert := tlslegacy.ScanResult{Fingerprint: "SHA256:x", Profile: tlslegacy.Legacy, Version: "TLS 1.0", Suite: "TLS_RSA_WITH_AES_128_CBC_SHA"}
	for _, c := range []struct {
		res        tlslegacy.ScanResult
		err        error
		code       int
		state, msg string
	}{
		{cert, nil, http.StatusOK, "pinned", ""},
		{cert, tlslegacy.ErrPinUnconfirmed, http.StatusOK, "pending", ""},
		{cert, tlslegacy.ErrPinChanged, http.StatusOK, "changed", ""},
		{tlslegacy.ScanResult{}, tlslegacy.ErrPinUnconfirmed, http.StatusBadGateway, "", msgCertNotProven},
		{cert, fmt.Errorf("%w (%w)", tlslegacy.ErrPinUnconfirmed, tlslegacy.ErrPendingNotStored), http.StatusInternalServerError, "", ""},
		{tlslegacy.ScanResult{}, vault.ErrSealed, http.StatusServiceUnavailable, "", "The vault is sealed."},
		{tlslegacy.ScanResult{}, tlslegacy.ErrDeniedAddress, http.StatusConflict, "", msgDenied},
		{tlslegacy.ScanResult{}, tlslegacy.ErrEndpointChanged, http.StatusConflict, "", msgCertEPChanged},
		{tlslegacy.ScanResult{}, tlslegacy.ErrKeyType, http.StatusConflict, "", msgCertKeyType},
		{tlslegacy.ScanResult{}, tlslegacy.ErrCertificate, http.StatusBadGateway, "", msgCertInvalid},
		{tlslegacy.ScanResult{}, tlslegacy.ErrHandshake, http.StatusBadGateway, "", msgCertHandshake},
		{tlslegacy.ScanResult{}, tlslegacy.ErrTimeout, http.StatusBadGateway, "", msgCertTimeout},
		{tlslegacy.ScanResult{}, tlslegacy.ErrUnreachable, http.StatusBadGateway, "", msgCertUnreachable},
		{tlslegacy.ScanResult{}, tlslegacy.ErrNotFound, http.StatusNotFound, "", msgNoHost},
		{tlslegacy.ScanResult{}, fmt.Errorf("%w: device said <script>", tlslegacy.ErrHandshake), http.StatusBadGateway, "", msgCertHandshake},
	} {
		fp := &fakePins{res: c.res, err: c.err}
		oh := newOrgHarnessWith(t, func(cfg *Config, _ *store.DB, _ *audit.Log, _ *rbac.Service) { cfg.TLSPins = fp })
		rec := oh.do(t, req{method: "POST", path: "/api/workspaces/" + oh.a.ID + "/hosts/h1/endpoints/e1/tls-pin/scan", cookie: oh.ops})
		if rec.Code != c.code || c.msg != "" && !strings.Contains(rec.Body.String(), c.msg) ||
			strings.Contains(rec.Body.String(), "<script>") ||
			c.state != "" && decodeInto[certScanJSON](t, rec.Body.Bytes()).State != c.state {
			t.Errorf("%v: %d %s", c.err, rec.Code, rec.Body)
		}
	}
}
