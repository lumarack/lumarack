package tlslegacy

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	return client, nil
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

// tlsServer answers one TLS handshake per connection and counts the
// application bytes it receives afterwards.
type tlsServer struct{ read atomic.Int64 }

func (s *tlsServer) handler(cfg *tls.Config) func(net.Conn) {
	return func(c net.Conn) {
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		srv := tls.Server(c, cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if srv.HandshakeContext(ctx) != nil {
			return
		}
		n, _ := io.Copy(io.Discard, srv)
		s.read.Add(n)
	}
}

// httpServer is an HTTPS server standing in for a BMC; it counts requests.
type httpServer struct {
	l        *pipeListener
	requests atomic.Int32
}

func newHTTPServer(t *testing.T, cfg *tls.Config) *httpServer {
	t.Helper()
	h := &httpServer{l: newPipeListener()}
	release := make(chan struct{})
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.requests.Add(1)
			_, _ = io.WriteString(w, "ok")
			if r.URL.Path == "/stall" {
				// A long stream, such as a console, that stays busy.
				w.(http.Flusher).Flush()
				<-release
			}
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() { _ = srv.Serve(tls.NewListener(h.l, cfg)) }()
	t.Cleanup(func() { close(release); _ = srv.Close(); _ = h.l.Close() })
	return h
}

func (h *httpServer) handler(c net.Conn) {
	select {
	case h.l.ch <- c:
	case <-h.l.done:
		_ = c.Close()
	}
}

// getOK requests the endpoint's /ok and reads the whole response.
func getOK(t *testing.T, c *http.Client) error {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+bmcAddr+"/ok", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

type pinEnv struct {
	s      *PinService
	org    *org.Service
	inv    *inventory.Service
	creds  *credential.Service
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

const bmcAddr = "198.51.100.10"

func newPinEnv(t *testing.T) *pinEnv {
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
	lg := audit.New(db.DB)
	authz := rbac.New(db.DB, lg)
	e := &pinEnv{org: org.New(db.DB, lg, allowAll{}), inv: inventory.New(db.DB, lg, allowAll{}),
		creds: credential.NewForTests(db.DB, lg, v, authz), rbac: authz, vault: v, db: db,
		net: &fakeNet{names: map[string][]netip.Addr{}, servers: map[string]func(net.Conn){}}}
	e.s = NewPinService(PinConfig{DB: db.DB, Audit: lg, Authz: authz, Inventory: e.inv, Credentials: e.creds,
		Vault: v, Resolver: e.net, Dialer: e.net, HandshakeTimeout: 2 * time.Second,
		Now: func() time.Time { return time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC) }})
	e.ws = e.workspace(t, "w1")
	e.admin, e.oper, e.viewer = e.member(t, e.ws, rbac.RoleAdmin), e.member(t, e.ws, rbac.RoleOperator),
		e.member(t, e.ws, rbac.RoleViewer)
	f, err := e.org.CreateFolder(t.Context(), "actor", e.ws, org.NewFolder{Name: "DC1"})
	if err != nil {
		t.Fatal(err)
	}
	e.folder = f.ID
	e.host, e.ep = e.mkHost(t, e.ws, "bmc-01", "bmc", bmcAddr)
	return e
}

func (e *pinEnv) workspace(t *testing.T, name string) string {
	t.Helper()
	w, err := e.org.CreateWorkspace(t.Context(), "actor", name, "")
	if err != nil {
		t.Fatal(err)
	}
	return w.ID
}

func (e *pinEnv) member(t *testing.T, ws string, role rbac.Role) string {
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

func (e *pinEnv) mkHost(t *testing.T, ws, name, kind, addr string) (inventory.Host, inventory.Endpoint) {
	t.Helper()
	folder := e.folder
	if ws != e.ws {
		folder = ""
	}
	h, err := e.inv.CreateHost(t.Context(), "actor", ws, inventory.NewHost{FolderID: folder, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	ep, err := e.inv.CreateEndpoint(t.Context(), "actor", ws, h.ID, inventory.NewEndpoint{Kind: kind, Address: addr})
	if err != nil {
		t.Fatal(err)
	}
	return h, ep
}

// serve answers the endpoint's address with a TLS server of kind.
func (e *pinEnv) serve(cert tls.Certificate, kind string) *tlsServer {
	s := &tlsServer{}
	e.net.serve(bmcAddr+":443", s.handler(serverConfig(cert, kind)))
	return s
}

func (e *pinEnv) scan(t *testing.T, actor string) (ScanResult, error) {
	t.Helper()
	return e.s.ScanCertificate(t.Context(), actor, e.ws, e.host.ID, e.ep.ID)
}

// pin makes the served certificate the endpoint's confirmed pin through an
// operator's scan and an admin's confirmation.
func (e *pinEnv) pin(t *testing.T) ScanResult {
	t.Helper()
	res, err := e.scan(t, e.oper)
	if !errors.Is(err, ErrPinUnconfirmed) && !errors.Is(err, ErrPinChanged) {
		t.Fatalf("scan before pin: %v", err)
	}
	if err := e.s.ConfirmPin(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, res.Fingerprint, e.revision(t)); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	return res
}

func (e *pinEnv) dial(t *testing.T, actor string) (*Conn, error) {
	t.Helper()
	d, err := e.s.Dialer(t.Context(), actor, e.ws, e.host.ID, e.ep.ID)
	if err != nil {
		return nil, err
	}
	c, err := d(t.Context())
	if c != nil {
		t.Cleanup(func() { _ = c.Close() })
	}
	return c, err
}

type pinEvent struct {
	action, result string
	details        map[string]any
	raw            string
}

func (e *pinEnv) wantEvent(t *testing.T, action, result string) pinEvent {
	t.Helper()
	var ev pinEvent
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

func (e *pinEnv) events(t *testing.T, action string) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE action = ?`, action).
		Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *pinEnv) rows(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM tls_pins`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *pinEnv) view(t *testing.T) PinView {
	t.Helper()
	v, err := e.s.Pin(t.Context(), e.viewer, e.ws, e.host.ID, e.ep.ID)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// revision is the pending certificate's revision as an admin is shown it,
// or "" without one.
func (e *pinEnv) revision(t *testing.T) string {
	t.Helper()
	if v := e.view(t); v.Pending != nil {
		return v.Pending.Revision
	}
	return ""
}

func TestFirstPin(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	cert := selfSigned(t, ecKey(t, elliptic.P256()), 1)
	fp := Fingerprint(cert.Leaf)
	e.serve(cert, "tls12")
	p, err := e.creds.CreateProfile(t.Context(), e.admin, e.ws, credential.NewProfile{Name: "DC1 iDRAC",
		Kind: credential.KindBMC, SecretType: credential.SecretPassword, Username: "root", Secret: []byte("calvin")})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.org.SetFolderSettings(t.Context(), "actor", e.ws, e.folder,
		org.Settings{BMCCredentialProfile: &p.ID}); err != nil {
		t.Fatal(err)
	}

	// An operator's first scan stores the certificate as pending and is refused.
	res, err := e.scan(t, e.oper)
	if !errors.Is(err, ErrPinUnconfirmed) || res.Fingerprint != fp || res.Pinned || res.Profile != Modern ||
		res.Version != "TLS 1.2" {
		t.Fatalf("first scan: %+v, %v", res, err)
	}
	ev := e.wantEvent(t, ActionPinScan, "failure")
	if ev.details["fingerprint"] != fp || ev.details["error"] != ErrPinUnconfirmed.Error() ||
		ev.details["dialed"] != bmcAddr+":443" || ev.details["profile"] != "modern" || ev.details["version"] != "TLS 1.2" ||
		ev.details["address"] != bmcAddr || ev.details["pinned_fingerprint"] != nil {
		t.Errorf("scan event: %s", ev.raw)
	}
	// Nor does a dial pass.
	if _, err := e.dial(t, e.oper); !errors.Is(err, ErrPinUnconfirmed) {
		t.Fatalf("dial before pin: %v", err)
	}

	// The admin sees the pending certificate and the credential that would go there (T45).
	v := e.view(t)
	if v.Pinned != nil || v.Pending == nil || v.Pending.Fingerprint != fp || v.Pending.By != e.oper ||
		v.Pending.Profile != Modern || v.Pending.Version != "TLS 1.2" || v.Pending.Suite == "" ||
		v.Pending.KeyType != "ECDSA P-256" || v.Pending.Subject == "" || v.Pending.CertSHA256 == "" {
		t.Fatalf("view: %+v", v)
	}
	if v.BMCProfile == nil || *v.BMCProfile != (ProfileRef{ID: p.ID, Name: "DC1 iDRAC", Username: "root"}) ||
		v.Address != bmcAddr || v.Port != 443 || v.Kind != "bmc" {
		t.Errorf("view settings: %+v", v)
	}

	// Admins only, and with the fingerprint shown.
	if err := e.s.ConfirmPin(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID, fp, e.revision(t)); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("operator confirm: %v", err)
	}
	e.wantEvent(t, ActionPinConfirm, "failure")
	if err := e.s.ConfirmPin(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, "SHA256:other", e.revision(t)); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("stale confirm: %v", err)
	}
	if err := e.s.ConfirmPin(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, fp, e.revision(t)); err != nil {
		t.Fatal(err)
	}
	ev = e.wantEvent(t, ActionPinConfirm, "success")
	if ev.details["fingerprint"] != fp || ev.details["bmc_credential_profile"] != p.ID ||
		ev.details["observed_by"] != e.oper || ev.details["profile"] != "modern" || ev.details["suite"] == "" ||
		ev.details["previous_fingerprint"] != nil {
		t.Errorf("confirm event: %s", ev.raw)
	}
	if v := e.view(t); v.Pinned == nil || v.Pinned.Fingerprint != fp || v.Pinned.By != e.admin || v.Pending != nil ||
		v.Pinned.Version != "TLS 1.2" {
		t.Fatalf("view after confirm: %+v", v)
	}
	if err := e.s.ConfirmPin(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, fp, e.revision(t)); !errors.Is(err, ErrNoPending) {
		t.Fatalf("confirm twice: %v", err)
	}

	// Now the key matches; successful dials are not audited here.
	res, err = e.scan(t, e.oper)
	if err != nil || !res.Pinned || res.Fingerprint != fp {
		t.Fatalf("scan after pin: %+v, %v", res, err)
	}
	e.wantEvent(t, ActionPinScan, "success")
	scans := e.events(t, ActionPinScan)
	c, err := e.dial(t, e.oper)
	if err != nil || c.Fingerprint() != fp {
		t.Fatalf("dial after pin: %v", err)
	}
	if e.events(t, ActionPinScan) != scans {
		t.Error("successful dial audited")
	}
}

// Admins are not exempt: their first scan is refused too.
func TestAdminFirstScan(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	e.serve(selfSigned(t, edKey(t), 1), "tls13")
	if _, err := e.scan(t, e.admin); !errors.Is(err, ErrPinUnconfirmed) {
		t.Fatalf("scan: %v", err)
	}
	if _, err := e.dial(t, e.admin); !errors.Is(err, ErrPinUnconfirmed) {
		t.Fatalf("dial: %v", err)
	}
}

func TestChangedKey(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	oldCert, newCert := selfSigned(t, ecKey(t, elliptic.P256()), 1), selfSigned(t, ecKey(t, elliptic.P256()), 2)
	e.serve(oldCert, "tls12")
	e.pin(t)
	srv := e.serve(newCert, "tls12")
	oldFP, newFP := Fingerprint(oldCert.Leaf), Fingerprint(newCert.Leaf)
	if _, err := e.scan(t, e.oper); !errors.Is(err, ErrPinChanged) {
		t.Fatalf("scan: %v", err)
	}
	ev := e.wantEvent(t, ActionPinScan, "failure")
	if ev.details["pinned_fingerprint"] != oldFP || ev.details["fingerprint"] != newFP {
		t.Errorf("event: %s", ev.raw)
	}
	// A dial is refused the same way, stores the certificate and writes nothing to the peer.
	if _, err := e.dial(t, e.oper); !errors.Is(err, ErrPinChanged) {
		t.Fatalf("dial: %v", err)
	}
	ev = e.wantEvent(t, ActionPinScan, "failure")
	if ev.details["pinned_fingerprint"] != oldFP || ev.details["fingerprint"] != newFP || ev.details["dial"] != true {
		t.Errorf("dial event: %s", ev.raw)
	}
	if srv.read.Load() != 0 {
		t.Error("bytes written to a changed certificate")
	}
	v := e.view(t)
	if v.Pinned == nil || v.Pinned.Fingerprint != oldFP || v.Pending == nil || v.Pending.Fingerprint != newFP {
		t.Fatalf("view: %+v", v)
	}
	if err := e.s.ConfirmPin(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, newFP, e.revision(t)); err != nil {
		t.Fatal(err)
	}
	if ev := e.wantEvent(t, ActionPinConfirm, "success"); ev.details["previous_fingerprint"] != oldFP {
		t.Errorf("confirm event: %s", ev.raw)
	}
	if _, err := e.dial(t, e.oper); err != nil {
		t.Fatalf("dial after confirm: %v", err)
	}
}

// A certificate re-issued for the same key is the same device.
func TestReissuedCertificate(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	key := ecKey(t, elliptic.P384())
	e.serve(selfSigned(t, key, 1), "tls13")
	e.pin(t)
	e.serve(selfSigned(t, key, 2), "tls13")
	if res, err := e.scan(t, e.oper); err != nil || !res.Pinned {
		t.Fatalf("scan: %+v, %v", res, err)
	}
	if _, err := e.dial(t, e.oper); err != nil {
		t.Fatalf("dial: %v", err)
	}
}

// A TLS 1.0-only card is scanned with legacy after modern fails, and its
// pin keeps the legacy profile.
func TestLegacyFallback(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"tls10", "rsakex12"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			e := newPinEnv(t)
			a, _, _ := rsaKeys(t)
			e.serve(selfSigned(t, a, 1), kind)
			res := e.pin(t)
			if res.Profile != Legacy {
				t.Fatalf("scan: %+v", res)
			}
			ev := e.wantEvent(t, ActionPinConfirm, "success")
			if ev.details["profile"] != "legacy" {
				t.Errorf("confirm event: %s", ev.raw)
			}
			if v := e.view(t); v.Pinned == nil || v.Pinned.Profile != Legacy {
				t.Fatalf("view: %+v", v)
			}
			if _, err := e.dial(t, e.oper); err != nil {
				t.Fatalf("dial: %v", err)
			}
		})
	}
	t.Run("scan event", func(t *testing.T) {
		t.Parallel()
		e := newPinEnv(t)
		a, _, _ := rsaKeys(t)
		e.serve(selfSigned(t, a, 1), "tls10")
		if _, err := e.scan(t, e.oper); !errors.Is(err, ErrPinUnconfirmed) {
			t.Fatalf("scan: %v", err)
		}
		ev := e.wantEvent(t, ActionPinScan, "failure")
		if ev.details["profile"] != "legacy" || ev.details["fallback"] != true || ev.details["version"] != "TLS 1.0" {
			t.Errorf("event: %s", ev.raw)
		}
		if e.net.dialCount() != 2 {
			t.Errorf("dials %v", e.net.dials)
		}
	})
}

// A modern pin never falls back, so a forced downgrade fails (T29).
func TestModernPinNeverDowngraded(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	a, _, _ := rsaKeys(t)
	e.serve(selfSigned(t, a, 1), "tls12")
	e.pin(t)
	srv := e.serve(selfSigned(t, a, 1), "tls10")
	if _, err := e.scan(t, e.oper); !errors.Is(err, ErrHandshake) {
		t.Fatalf("scan: %v", err)
	}
	if ev := e.wantEvent(t, ActionPinScan, "failure"); ev.details["profile"] != "modern" || ev.details["fallback"] != nil {
		t.Errorf("event: %s", ev.raw)
	}
	if _, err := e.dial(t, e.oper); !errors.Is(err, ErrHandshake) {
		t.Fatalf("dial: %v", err)
	}
	if v := e.view(t); v.Pinned == nil || v.Pinned.Profile != Modern || v.Pending != nil {
		t.Fatalf("view: %+v", v)
	}
	if srv.read.Load() != 0 {
		t.Error("bytes written")
	}
}

// A pinned connection pool is dropped on reset, so the next request checks
// the pin again.
func TestClient(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	cert := selfSigned(t, ecKey(t, elliptic.P256()), 1)
	h := newHTTPServer(t, serverConfig(cert, "tls12"))
	e.net.serve(bmcAddr+":443", h.handler)
	e.pin(t)
	dials := e.net.dialCount()
	c, err := e.s.Client(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID, ClientConfig{})
	if err != nil {
		t.Fatal(err)
	}
	get := func(c *http.Client) error { return getOK(t, c) }
	if err := get(c); err != nil {
		t.Fatal(err)
	}
	// Another user's client shares the endpoint's pool.
	c2, err := e.s.Client(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, ClientConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := get(c2); err != nil {
		t.Fatal(err)
	}
	if e.net.dialCount() != dials+1 {
		t.Fatalf("dials %v", e.net.dials)
	}
	if err := e.s.ResetPin(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID); err != nil {
		t.Fatal(err)
	}
	if ev := e.wantEvent(t, ActionPinReset, "success"); ev.details["pinned_fingerprint"] != Fingerprint(cert.Leaf) {
		t.Errorf("reset event: %s", ev.raw)
	}
	if e.rows(t) != 0 {
		t.Fatal("pin kept after reset")
	}
	if err := get(c); !errors.Is(err, ErrPinUnconfirmed) {
		t.Fatalf("request after reset: %v", err)
	}
	if h.requests.Load() != 2 {
		t.Errorf("requests %d", h.requests.Load())
	}
	// The request was refused before any dial.
	if e.net.dialCount() != dials+1 {
		t.Errorf("dials %v", e.net.dials)
	}
	// A viewer gets no client.
	if _, err := e.s.Client(t.Context(), e.viewer, e.ws, e.host.ID, e.ep.ID, ClientConfig{}); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer client: %v", err)
	}
}

// Every dial checks the actor again: a removed member's dialer stops.
func TestDialerChecksEachDial(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	e.serve(selfSigned(t, edKey(t), 1), "tls13")
	e.pin(t)
	d, err := e.s.Dialer(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.rbac.SetMembership(t.Context(), "actor", e.oper, e.ws, rbac.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if _, err := d(t.Context()); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("dial: %v", err)
	}
	if _, err := e.s.Dialer(t.Context(), e.viewer, e.ws, e.host.ID, e.ep.ID); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer dialer: %v", err)
	}
}

func TestCrossWorkspace(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	e.serve(selfSigned(t, edKey(t), 1), "tls13")
	res := e.pin(t)
	other := e.workspace(t, "w2")
	otherAdmin := e.member(t, other, rbac.RoleAdmin)
	oh, oep := e.mkHost(t, other, "bmc-02", "bmc", "198.51.100.30")
	_, ownEP := e.mkHost(t, e.ws, "bmc-03", "bmc", "198.51.100.31")
	ctx := t.Context()
	cases := map[string][3]string{
		"other workspace's host":     {other, e.host.ID, e.ep.ID},
		"own host, other endpoint":   {e.ws, e.host.ID, ownEP.ID},
		"own host, foreign endpoint": {e.ws, e.host.ID, oep.ID},
	}
	for name, c := range cases {
		actor := e.admin
		if c[0] == other {
			actor = otherAdmin
		}
		if _, err := e.s.ScanCertificate(ctx, actor, c[0], c[1], c[2]); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s scan: %v", name, err)
		}
		if _, err := e.s.Pin(ctx, actor, c[0], c[1], c[2]); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s view: %v", name, err)
		}
		if err := e.s.ConfirmPin(ctx, actor, c[0], c[1], c[2], res.Fingerprint, "x"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s confirm: %v", name, err)
		}
		if err := e.s.ResetPin(ctx, actor, c[0], c[1], c[2]); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s reset: %v", name, err)
		}
		if _, err := e.s.Dialer(ctx, actor, c[0], c[1], c[2]); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s dialer: %v", name, err)
		}
		if _, err := e.s.Client(ctx, actor, c[0], c[1], c[2], ClientConfig{}); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s client: %v", name, err)
		}
	}
	// A member of another workspace cannot use this one's IDs either.
	if _, err := e.s.ScanCertificate(ctx, otherAdmin, e.ws, e.host.ID, e.ep.ID); !errors.Is(err, rbac.ErrNotMember) {
		t.Errorf("non-member scan: %v", err)
	}
	if _, err := e.s.Pin(ctx, e.admin, e.ws, oh.ID, oep.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("foreign host view: %v", err)
	}
	if v := e.view(t); v.Pinned == nil || v.Pinned.Fingerprint != res.Fingerprint {
		t.Fatalf("pin changed: %+v", v)
	}
}

func TestSSHEndpointRefused(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	h, ep := e.mkHost(t, e.ws, "db-01", "ssh", bmcAddr)
	e.serve(selfSigned(t, edKey(t), 1), "tls13")
	if _, err := e.s.ScanCertificate(t.Context(), e.oper, e.ws, h.ID, ep.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("scan: %v", err)
	}
	if _, err := e.s.Dialer(t.Context(), e.oper, e.ws, h.ID, ep.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("dialer: %v", err)
	}
	if e.net.dialCount() != 0 {
		t.Fatal("dialed an SSH endpoint")
	}
}

func TestHTTPSEndpoint(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	h, ep := e.mkHost(t, e.ws, "web-01", "https", "198.51.100.40")
	e.net.serve("198.51.100.40:443", (&tlsServer{}).handler(serverConfig(selfSigned(t, edKey(t), 1), "tls13")))
	if _, err := e.s.ScanCertificate(t.Context(), e.oper, e.ws, h.ID, ep.ID); !errors.Is(err, ErrPinUnconfirmed) {
		t.Fatalf("scan: %v", err)
	}
}

func TestAddressChangeClearsPin(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	e.serve(selfSigned(t, edKey(t), 1), "tls13")
	e.pin(t)
	if _, err := e.inv.UpdateEndpoint(t.Context(), "actor", e.ws, e.host.ID, e.ep.ID,
		inventory.EndpointUpdate{Driver: new("idrac")}); err != nil {
		t.Fatal(err)
	}
	if e.rows(t) != 1 {
		t.Fatal("pin removed by an unrelated change")
	}
	ep, err := e.inv.UpdateEndpoint(t.Context(), "actor", e.ws, e.host.ID, e.ep.ID,
		inventory.EndpointUpdate{Port: new(8443)})
	if err != nil {
		t.Fatal(err)
	}
	if e.rows(t) != 0 {
		t.Fatal("pin kept after port change")
	}
	e.ep = ep
	e.net.serve(bmcAddr+":8443", (&tlsServer{}).handler(serverConfig(selfSigned(t, edKey(t), 1), "tls13")))
	e.pin(t)
	if _, err := e.inv.UpdateEndpoint(t.Context(), "actor", e.ws, e.host.ID, e.ep.ID,
		inventory.EndpointUpdate{Address: new("198.51.100.11")}); err != nil {
		t.Fatal(err)
	}
	if e.rows(t) != 0 {
		t.Fatal("pin kept after address change")
	}
}

// A client built for the old address refuses after the address changed.
func TestClientAfterAddressChange(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	cert := selfSigned(t, edKey(t), 1)
	h := newHTTPServer(t, serverConfig(cert, "tls13"))
	e.net.serve(bmcAddr+":443", h.handler)
	e.pin(t)
	c, err := e.s.Client(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID, ClientConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.inv.UpdateEndpoint(t.Context(), "actor", e.ws, e.host.ID, e.ep.ID,
		inventory.EndpointUpdate{Port: new(8443)}); err != nil {
		t.Fatal(err)
	}
	if err := getOK(t, c); !errors.Is(err, ErrEndpointChanged) {
		t.Fatalf("request: %v", err)
	}
	if h.requests.Load() != 0 {
		t.Fatal("request sent")
	}
}

// A certificate seen before the endpoint's address changed belongs to the
// old device and is not stored for the new one.
func TestEndpointChangedDuringScan(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	// The handshake waits while the test changes the endpoint, which under
	// a loaded test run can outlast the usual bound.
	e.s.handshake = time.Minute
	dialed, release := make(chan struct{}), make(chan struct{})
	srv := (&tlsServer{}).handler(serverConfig(selfSigned(t, edKey(t), 1), "tls13"))
	e.net.serve(bmcAddr+":443", func(c net.Conn) {
		close(dialed)
		<-release
		srv(c)
	})
	errc := make(chan error, 1)
	go func() {
		_, err := e.s.ScanCertificate(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID)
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
		t.Fatal("old device's certificate stored for the new address")
	}
	e.wantEvent(t, ActionPinScan, "failure")
}

func TestSealedVaultNeverDials(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	e.serve(selfSigned(t, edKey(t), 1), "tls13")
	e.pin(t)
	dials := e.net.dialCount()
	d, err := e.s.Dialer(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.vault.Seal()
	if _, err := e.scan(t, e.oper); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("scan: %v", err)
	}
	if ev := e.wantEvent(t, ActionPinScan, "failure"); ev.details["error"] != vault.ErrSealed.Error() {
		t.Errorf("event: %s", ev.raw)
	}
	if _, err := d(t.Context()); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("dial: %v", err)
	}
	if e.net.dialCount() != dials {
		t.Fatal("dialed while sealed")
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
		{"allowed", []string{"198.51.100.20"}, ErrPinUnconfirmed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newPinEnv(t)
			h, ep := e.mkHost(t, e.ws, "named", "bmc", "bmc.example.net")
			for _, a := range c.addrs {
				e.net.names["bmc.example.net"] = append(e.net.names["bmc.example.net"], netip.MustParseAddr(a))
			}
			e.net.serve("198.51.100.20:443", (&tlsServer{}).handler(serverConfig(selfSigned(t, edKey(t), 1), "tls13")))
			_, err := e.s.ScanCertificate(t.Context(), e.oper, e.ws, h.ID, ep.ID)
			if !errors.Is(err, c.want) {
				t.Fatalf("scan: %v, want %v", err, c.want)
			}
			if !errors.Is(c.want, ErrPinUnconfirmed) && e.net.dialCount() != 0 {
				t.Errorf("dialed %v", e.net.dials)
			}
		})
	}
}

func TestSilentServer(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	e.net.serve(bmcAddr+":443", func(c net.Conn) {
		go func() { _, _ = io.Copy(io.Discard, c) }()
		<-done
		_ = c.Close()
	})
	if _, err := e.scan(t, e.oper); !errors.Is(err, ErrTimeout) {
		t.Fatalf("scan: %v", err)
	}
	if ev := e.wantEvent(t, ActionPinScan, "failure"); ev.details["error"] != ErrTimeout.Error() {
		t.Errorf("event: %s", ev.raw)
	}
	// A timeout never falls back to legacy.
	if e.net.dialCount() != 1 || e.rows(t) != 0 {
		t.Errorf("dials %v", e.net.dials)
	}
}

func TestUnreachable(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	if _, err := e.scan(t, e.oper); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("scan: %v", err)
	}
	if ev := e.wantEvent(t, ActionPinScan, "failure"); ev.details["error"] != ErrUnreachable.Error() {
		t.Errorf("event: %s", ev.raw)
	}
}

func TestResetPermission(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	e.serve(selfSigned(t, edKey(t), 1), "tls13")
	e.pin(t)
	if err := e.s.ResetPin(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("operator reset: %v", err)
	}
	e.wantEvent(t, ActionPinReset, "failure")
	if e.rows(t) != 1 {
		t.Fatal("pin removed")
	}
	if _, err := e.s.ScanCertificate(t.Context(), e.viewer, e.ws, e.host.ID, e.ep.ID); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer scan: %v", err)
	}
}

// Requests on pooled connections are checked again: a sealed vault, a
// demoted user or a moved endpoint stops them (G9, T14, T44).
func TestClientRechecksPooledRequests(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		change func(t *testing.T, e *pinEnv)
		want   error
	}{
		"sealed": {func(_ *testing.T, e *pinEnv) { e.vault.Seal() }, vault.ErrSealed},
		"demoted": {func(t *testing.T, e *pinEnv) {
			if err := e.rbac.SetMembership(t.Context(), "actor", e.oper, e.ws, rbac.RoleViewer); err != nil {
				t.Fatal(err)
			}
		}, rbac.ErrForbidden},
		"moved": {func(t *testing.T, e *pinEnv) {
			if _, err := e.inv.UpdateEndpoint(t.Context(), "actor", e.ws, e.host.ID, e.ep.ID,
				inventory.EndpointUpdate{Address: new("198.51.100.11")}); err != nil {
				t.Fatal(err)
			}
		}, ErrEndpointChanged},
		"deleted": {func(t *testing.T, e *pinEnv) {
			if _, err := e.db.ExecContext(t.Context(), `DELETE FROM endpoints WHERE id = ?`, e.ep.ID); err != nil {
				t.Fatal(err)
			}
		}, ErrNotFound},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newPinEnv(t)
			h := newHTTPServer(t, serverConfig(selfSigned(t, edKey(t), 1), "tls13"))
			e.net.serve(bmcAddr+":443", h.handler)
			e.pin(t)
			cl, err := e.s.Client(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID, ClientConfig{})
			if err != nil {
				t.Fatal(err)
			}
			if err := getOK(t, cl); err != nil {
				t.Fatal(err)
			}
			c.change(t, e)
			if err := getOK(t, cl); !errors.Is(err, c.want) {
				t.Fatalf("request: %v, want %v", err, c.want)
			}
			if h.requests.Load() != 1 {
				t.Errorf("requests %d", h.requests.Load())
			}
		})
	}
}

// A reset closes busy pooled connections too, such as a long stream.
func TestResetClosesBusyConnection(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	h := newHTTPServer(t, serverConfig(selfSigned(t, edKey(t), 1), "tls13"))
	e.net.serve(bmcAddr+":443", h.handler)
	e.pin(t)
	cl, err := e.s.Client(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID, ClientConfig{})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+bmcAddr+"/stall", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	buf := make([]byte, 2)
	if _, err := io.ReadFull(resp.Body, buf); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ResetPin(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err == nil {
		t.Fatal("stream kept after reset")
	}
	if err := getOK(t, cl); !errors.Is(err, ErrPinUnconfirmed) {
		t.Fatalf("request after reset: %v", err)
	}
	if h.requests.Load() != 1 {
		t.Errorf("requests %d", h.requests.Load())
	}
}

// A pending certificate observed again with the same key over legacy TLS
// is not the record the admin was shown: confirming the shown revision
// pins nothing, so a downgrade cannot slip in behind the dialog (T29).
func TestConfirmStaleRevision(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	key, _, _ := rsaKeys(t)
	e.serve(selfSigned(t, key, 1), "tls13")
	res, err := e.scan(t, e.oper)
	if !errors.Is(err, ErrPinUnconfirmed) || res.Profile != Modern {
		t.Fatalf("modern scan: %+v %v", res, err)
	}
	shown := e.revision(t)
	e.serve(selfSigned(t, key, 1), "tls10")
	if res, err := e.scan(t, e.oper); !errors.Is(err, ErrPinUnconfirmed) || res.Profile != Legacy || res.Fingerprint != e.view(t).Pending.Fingerprint {
		t.Fatalf("legacy scan: %+v %v", res, err)
	}
	if err := e.s.ConfirmPin(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, res.Fingerprint, shown); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("confirm with the shown revision: %v", err)
	}
	if v := e.view(t); v.Pinned != nil || v.Pending == nil || v.Pending.Profile != Legacy || v.Pending.Revision == shown {
		t.Fatalf("view %+v", v)
	}
}

func TestConfirmBadFingerprint(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	e.serve(selfSigned(t, edKey(t), 1), "tls13")
	if _, err := e.scan(t, e.oper); !errors.Is(err, ErrPinUnconfirmed) {
		t.Fatal(err)
	}
	for _, fp := range []string{"", "SHA256:" + string(bytes.Repeat([]byte("A"), 200))} {
		if err := e.s.ConfirmPin(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, fp, e.revision(t)); !errors.Is(err, ErrFingerprintMismatch) {
			t.Fatalf("confirm %q: %v", fp, err)
		}
		if ev := e.wantEvent(t, ActionPinConfirm, "failure"); ev.details["error"] != ErrFingerprintMismatch.Error() {
			t.Errorf("event: %s", ev.raw)
		}
	}
	if v := e.view(t); v.Pinned != nil {
		t.Fatalf("pinned: %+v", v)
	}
}

func TestDialerDeniedAddress(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	h, ep := e.mkHost(t, e.ws, "named", "bmc", "bmc.example.net")
	e.net.names["bmc.example.net"] = []netip.Addr{netip.MustParseAddr("169.254.169.254")}
	d, err := e.s.Dialer(t.Context(), e.oper, e.ws, h.ID, ep.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d(t.Context()); !errors.Is(err, ErrDeniedAddress) {
		t.Fatalf("dial: %v", err)
	}
	if e.net.dialCount() != 0 {
		t.Fatalf("dialed %v", e.net.dials)
	}
}
