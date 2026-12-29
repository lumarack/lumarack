package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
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

// bmcAddr is the test BMC's address; nothing listens on it. The pin
// service's dialer pipes to an in-process HTTPS server instead.
const bmcAddr = "198.51.100.10"

// pipeNet stands in for TCP: a dial to the BMC's address hands one end of
// a net.Pipe to the in-process server, or to refuse when set.
type pipeNet struct {
	mu     sync.Mutex
	ch     chan net.Conn
	done   chan struct{}
	refuse func(net.Conn) // set: answers dials instead of the server
}

// tcpPipe has the address that was dialled, as a real connection does.
type tcpPipe struct{ net.Conn }

func (tcpPipe) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(net.JoinHostPort(bmcAddr, "443")))
}

func (n *pipeNet) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("no DNS in tests")
}

func (n *pipeNet) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	if address != net.JoinHostPort(bmcAddr, "443") {
		return nil, errors.New("connection refused")
	}
	p, s := net.Pipe()
	c := tcpPipe{p}
	n.mu.Lock()
	refuse := n.refuse
	n.mu.Unlock()
	if refuse != nil {
		go refuse(s)
		return c, nil
	}
	select {
	case n.ch <- s:
	case <-n.done:
		return nil, errors.New("closed")
	}
	return c, nil
}

func (n *pipeNet) Accept() (net.Conn, error) {
	select {
	case c := <-n.ch:
		return c, nil
	case <-n.done:
		return nil, net.ErrClosed
	}
}
func (n *pipeNet) Close() error   { return nil }
func (n *pipeNet) Addr() net.Addr { return &net.TCPAddr{} }

// bmcEnv is a proxy over the real pin service and pinned client, with a
// confirmed pin, in front of an in-process BMC whose handler a test sets.
type bmcEnv struct {
	svc   *Service
	pins  *tlslegacy.PinService
	db    *store.DB
	rbac  *rbac.Service
	vault *vault.Service
	net   *pipeNet
	ws    string
	host  inventory.Host
	ep    inventory.Endpoint
	admin string
	oper  string
	app   *fakeApp

	mu      sync.Mutex
	handler http.HandlerFunc
	seen    []*http.Request
}

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bmc.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type allowAll struct{}

func (allowAll) Authorize(context.Context, string, rbac.Permission, string) error { return nil }

func newBMCEnv(t *testing.T) *bmcEnv {
	t.Helper()
	ctx := t.Context()
	db, err := store.Open(ctx, storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	v := vault.New(db.DB)
	if err := v.Initialize(ctx, vault.InitOptions{Key: bytes.Repeat([]byte{7}, 32)}); err != nil {
		t.Fatal(err)
	}
	lg := audit.New(db.DB)
	authz := rbac.New(db.DB, lg)
	og, inv := org.New(db.DB, lg, allowAll{}), inventory.New(db.DB, lg, allowAll{})
	e := &bmcEnv{db: db, rbac: authz, vault: v, net: &pipeNet{ch: make(chan net.Conn), done: make(chan struct{})}}
	e.pins = tlslegacy.NewPinService(tlslegacy.PinConfig{DB: db.DB, Audit: lg, Authz: authz, Inventory: inv,
		Credentials: credential.NewForTests(db.DB, lg, v, authz), Vault: v, Resolver: e.net, Dialer: e.net,
		HandshakeTimeout: 2 * time.Second})

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.seen = append(e.seen, r)
		h := e.handler
		e.mu.Unlock()
		h(w, r)
	}), ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() {
		_ = srv.Serve(tls.NewListener(e.net, &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)},
			MinVersion: tls.VersionTLS12}))
	}()
	t.Cleanup(func() { close(e.net.done); _ = srv.Close() })
	e.handler = func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }

	w, err := og.CreateWorkspace(ctx, "actor", "w1", "")
	if err != nil {
		t.Fatal(err)
	}
	e.ws = w.ID
	e.admin, e.oper = e.member(t, rbac.RoleAdmin), e.member(t, rbac.RoleOperator)
	e.host, err = inv.CreateHost(ctx, "actor", e.ws, inventory.NewHost{Name: "bmc-01"})
	if err != nil {
		t.Fatal(err)
	}
	e.ep, err = inv.CreateEndpoint(ctx, "actor", e.ws, e.host.ID, inventory.NewEndpoint{Kind: "bmc", Address: bmcAddr})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.pins.ScanCertificate(ctx, e.oper, e.ws, e.host.ID, e.ep.ID); !errors.Is(err, tlslegacy.ErrPinUnconfirmed) {
		t.Fatalf("scan: %v", err)
	}
	view, err := e.pins.Pin(ctx, e.admin, e.ws, e.host.ID, e.ep.ID)
	if err != nil || view.Pending == nil {
		t.Fatalf("pin view: %v", err)
	}
	if err := e.pins.ConfirmPin(ctx, e.admin, e.ws, e.host.ID, e.ep.ID, view.Pending.Fingerprint, view.Pending.Revision); err != nil {
		t.Fatal(err)
	}

	e.svc = New(Config{Domain: "bmc.example.com", Scheme: "https", Pins: e.pins, Upstreams: Direct(e.pins),
		Audit: lg, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	t.Cleanup(func() { e.svc.Close(context.Background()) })
	e.app = &fakeApp{user: e.oper}
	return e
}

func (e *bmcEnv) member(t *testing.T, role rbac.Role) string {
	t.Helper()
	u := "u-" + id.New()
	if _, err := e.db.ExecContext(t.Context(), `INSERT INTO users (id, username) VALUES (?, ?)`, u, u); err != nil {
		t.Fatal(err)
	}
	if err := e.rbac.SetMembership(t.Context(), "actor", u, e.ws, role); err != nil {
		t.Fatal(err)
	}
	return u
}

func (e *bmcEnv) serve(h http.HandlerFunc) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.handler = h
}

func (e *bmcEnv) requests() []*http.Request {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]*http.Request(nil), e.seen...)
}

// open redeems a ticket and returns the session and its cookie.
func (e *bmcEnv) open(t *testing.T) (*session, string) {
	t.Helper()
	raw, err := e.svc.Issue(t.Context(), TicketRequest{UserID: e.oper, AppRef: "app-1", WorkspaceID: e.ws,
		HostID: e.host.ID, EndpointID: e.ep.ID, Check: e.app.check})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, raw, nil)
	r.Host = u.Host
	r.Header.Set("Sec-Fetch-Site", "same-site")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	rec := httptest.NewRecorder()
	e.svc.ServeHTTP(rec, r)
	for _, c := range rec.Result().Cookies() {
		if ps := e.svc.sessions.get(c.Value); ps != nil {
			return ps, c.Value
		}
	}
	t.Fatalf("redeem: %d %s", rec.Code, rec.Body)
	return nil, ""
}

// req is a panel request from the proxy origin: same-origin fetch
// metadata, the cookie, and Origin on writes.
func (e *bmcEnv) req(t *testing.T, cookie, method, target string, body io.Reader) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, target, body)
	r.Host = e.ep.ID + ".bmc.example.com"
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if method != http.MethodGet && method != http.MethodHead {
		r.Header.Set("Origin", "https://"+r.Host)
	}
	r.AddCookie(&http.Cookie{Name: CookieName, Value: cookie}) // #nosec G124 -- request side
	return r
}

// do serves r and reports whether the handler aborted the response.
func (e *bmcEnv) do(r *http.Request) (rec *httptest.ResponseRecorder, aborted bool) {
	rec = httptest.NewRecorder()
	return rec, e.serveTo(rec, r)
}

// serveTo serves r into w and reports whether the handler aborted the
// response.
func (e *bmcEnv) serveTo(w http.ResponseWriter, r *http.Request) (aborted bool) {
	defer func() {
		if v := recover(); v != nil {
			if v != http.ErrAbortHandler { //nolint:errorlint // the panic value itself
				panic(v)
			}
			aborted = true
		}
	}()
	e.svc.ServeHTTP(w, r)
	return false
}

// wroteRecorder is a recorder that closes wrote at its first body write,
// once the proxy is streaming the BMC's answer to the browser.
type wroteRecorder struct {
	*httptest.ResponseRecorder
	once  sync.Once
	wrote chan struct{}
}

func (w *wroteRecorder) Write(p []byte) (int, error) {
	n, err := w.ResponseRecorder.Write(p)
	w.once.Do(func() { close(w.wrote) })
	return n, err
}

func (e *bmcEnv) events(t *testing.T, action string) []map[string]any {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT details FROM audit_events WHERE action = ? ORDER BY seq`, action)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var raw string
		var d map[string]any
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

// TestProxyRequestHeaders: the BMC gets the endpoint's Host and URL, never
// the browser's cookies, credentials or forwarding headers (T26, T28).
func TestProxyRequestHeaders(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	_, cookie := e.open(t)
	origin := "https://" + e.ep.ID + ".bmc.example.com"
	r := e.req(t, cookie, http.MethodPost, "/data/login?x=1", strings.NewReader("user=a"))
	r.AddCookie(&http.Cookie{Name: "__Host-lumarack_session", Value: "app-secret"}) // #nosec G124 -- request side
	r.Header.Set("Authorization", "Basic YTpi")
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	r.Header.Set("True-Client-IP", "203.0.113.9")
	r.Header.Set("CF-Connecting-IP", "203.0.113.9")
	r.Header.Set("X-Forwarded-Host", "evil.example")
	r.Header.Set("Forwarded", "for=1.2.3.4")
	r.Header.Set("X-CSRF-Token", "app-csrf")
	r.Header.Set("Connection", "X-Hop")
	r.Header.Set("X-Hop", "1")
	r.Header.Set("Accept-Encoding", "gzip, deflate, br")
	r.Header.Set("Referer", origin+"/start?a=b")
	r.Header.Set("X-Auth-Token", "vendor")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if rec, _ := e.do(r); rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("proxied: %d %s", rec.Code, rec.Body)
	}
	got := e.requests()[0]
	if got.Host != bmcAddr || got.URL.Path != "/data/login" || got.URL.RawQuery != "x=1" || got.Method != http.MethodPost {
		t.Fatalf("target %s %s %s", got.Method, got.Host, got.URL)
	}
	for _, k := range []string{"Cookie", "Authorization", "X-Forwarded-For", "X-Forwarded-Host", "Forwarded",
		"True-Client-Ip", "Cf-Connecting-Ip",
		"X-Csrf-Token", "X-Hop", "Sec-Fetch-Site"} {
		if v := got.Header.Values(k); len(v) > 0 {
			t.Errorf("%s reached the BMC: %q", k, v)
		}
	}
	for k, want := range map[string]string{"Origin": "https://" + bmcAddr, "Referer": "https://" + bmcAddr + "/start?a=b",
		"X-Auth-Token": "vendor", "Accept-Encoding": "gzip"} {
		if v := got.Header.Get(k); v != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}

	// A foreign Referer is dropped; too many header fields are refused.
	r = e.req(t, cookie, http.MethodGet, "/", nil)
	r.Header.Set("Referer", "https://evil.example/")
	if rec, _ := e.do(r); rec.Code != http.StatusOK || e.requests()[1].Header.Get("Referer") != "" {
		t.Fatalf("foreign referer: %d %q", rec.Code, e.requests()[1].Header.Get("Referer"))
	}
	r = e.req(t, cookie, http.MethodGet, "/", nil)
	for i := range maxUpHeaderFields {
		r.Header.Set("X-F"+strings.Repeat("a", i), "1")
	}
	if rec, _ := e.do(r); rec.Code != http.StatusRequestHeaderFieldsTooLarge || len(e.requests()) != 2 {
		t.Fatalf("header fields: %d", rec.Code)
	}
}

// TestProxyResponseHeaders: Set-Cookie stays in the server-side jar, and
// only allowlisted headers reach the browser, with the proxy's own CSP
// (G5, G6, T25, T28).
func TestProxyResponseHeaders(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	ps, cookie := e.open(t)
	e.serve(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/echo" {
			_, _ = io.WriteString(w, r.Header.Get("Cookie")) // #nosec G705 -- test BMC echoing to the proxy
			return
		}
		h := w.Header()
		h.Add("Set-Cookie", "SID=bmc1; Path=/; HttpOnly")
		h.Add("Set-Cookie", "wide=1; Domain=.example.com; Path=/")
		h.Add("Set-Cookie", "__Host-lumarack_session=evil; Path=/; Secure")
		h.Add("Set-Cookie", "__Host-lumarack_bmc=evil; Path=/; Secure")
		h.Add("Set-Cookie", "big="+strings.Repeat("x", maxJarCookieSize)+"; Path=/")
		h.Set("WWW-Authenticate", `Basic realm="bmc"`)
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Allow-Credentials", "true")
		h.Set("Content-Security-Policy", "default-src *")
		h.Set("X-Frame-Options", "ALLOWALL")
		h.Set("Strict-Transport-Security", "max-age=1; includeSubDomains")
		h.Set("X-Auth-Token", "bmc-session")
		h["X_Language"] = []string{"en"}
		h["X_Other"] = []string{"en"}
		h.Set("Content-Type", "text/html")
		h.Set("Etag", `"v1"`)
		w.WriteHeader(http.StatusUnauthorized)
	})
	rec, _ := e.do(e.req(t, cookie, http.MethodGet, "/login", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d", rec.Code)
	}
	h := rec.Header()
	for _, k := range []string{"Set-Cookie", "Www-Authenticate", "Access-Control-Allow-Origin",
		"Access-Control-Allow-Credentials", "Strict-Transport-Security", "X-Auth-Token", "X_Other"} {
		if v := h.Values(k); len(v) > 0 {
			t.Errorf("%s reached the browser: %q", k, v)
		}
	}
	for k, want := range map[string]string{"X_Language": "en", "Content-Security-Policy": proxyCSP, "X-Frame-Options": "SAMEORIGIN",
		"Referrer-Policy": "same-origin", "Cache-Control": "no-store", "Content-Type": "text/html", "Etag": `"v1"`,
		"Cross-Origin-Resource-Policy": "same-origin", "X-Content-Type-Options": "nosniff"} {
		if v := h.Get(k); v != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}
	// The jar sends the BMC's own host-only cookies back, never the
	// wide one or the oversized one.
	rec, _ = e.do(e.req(t, cookie, http.MethodGet, "/echo", nil))
	sent := rec.Body.String()
	if !strings.Contains(sent, "SID=bmc1") || strings.Contains(sent, "wide") || strings.Contains(sent, "big=") ||
		strings.Contains(sent, cookie) {
		t.Fatalf("cookies sent to the BMC: %q", sent)
	}
	// The jar ends with the session.
	e.svc.end(t.Context(), ps, endLogout)
	if ps.up != nil {
		t.Fatal("upstream kept after the end")
	}
}

// TestProxyRedirects: Location and Refresh stay on the endpoint, or the
// response is refused (T26).
func TestProxyRedirects(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	_, cookie := e.open(t)
	origin := "https://" + e.ep.ID + ".bmc.example.com"
	for _, tc := range []struct{ header, value, want string }{
		{"Location", "/start.html?a=1", "/start.html?a=1"},
		{"Location", "index.html", "index.html"},
		{"Location", "https://" + bmcAddr + "/x?y=1", origin + "/x?y=1"},
		{"Location", "http://" + bmcAddr + "/", origin + "/"},
		{"Location", "https://" + bmcAddr + ":443", origin + "/"},
		{"Location", "https://" + bmcAddr + ":8443/", ""},
		{"Location", "http://" + bmcAddr + ":8080/", ""},
		{"Location", "https://evil.example/", ""},
		{"Location", "//evil.example/", ""},
		{"Location", "/\\evil.example", ""},
		{"Location", "///evil.example/", ""},
		{"Location", "////evil.example/", ""},
		{"Refresh", "0; url=///evil.example/", ""},
		{"Location", "javascript:alert(1)", ""},
		{"Location", "https://user@" + bmcAddr + "/", ""},
		{"Location", "ftp://" + bmcAddr + "/", ""},
		{"Refresh", "5; URL=/a", "5; url=/a"},
		{"Refresh", "0", "0"},
		{"Refresh", "0; url=https://evil.example/", ""},
	} {
		e.serve(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(tc.header, tc.value)
			w.WriteHeader(http.StatusFound)
		})
		rec, _ := e.do(e.req(t, cookie, http.MethodGet, "/", nil))
		if tc.want == "" {
			if rec.Code != http.StatusBadGateway || rec.Header().Get(tc.header) != "" ||
				!strings.Contains(rec.Body.String(), msgBMCRedirect) {
				t.Errorf("%s %q: %d %q", tc.header, tc.value, rec.Code, rec.Header().Get(tc.header))
			}
			continue
		}
		if rec.Code != http.StatusFound || rec.Header().Get(tc.header) != tc.want {
			t.Errorf("%s %q: %d %q, want %q", tc.header, tc.value, rec.Code, rec.Header().Get(tc.header), tc.want)
		}
	}
}

// TestProxyBounds: oversized declared and streamed bodies, a slow drip,
// silent headers and an oversized upload (T30).
func TestProxyBounds(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	e.svc.bounds = bounds{upload: 1 << 10, response: 1 << 10, stall: time.Minute, exchange: time.Minute}
	_, cookie := e.open(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	e.serve(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/declared":
			w.Header().Set("Content-Length", "2048")
			_, _ = w.Write(make([]byte, 2048))
		case "/streamed":
			for range 4 {
				_, _ = w.Write(make([]byte, 512))
				w.(http.Flusher).Flush()
			}
		case "/drip":
			_, _ = w.Write([]byte("a"))
			w.(http.Flusher).Flush()
			select {
			case <-release:
			case <-r.Context().Done():
			}
		case "/silent":
			select {
			case <-release:
			case <-r.Context().Done():
			}
		case "/upload":
			_, _ = io.Copy(io.Discard, r.Body)
		}
	})
	if rec, _ := e.do(e.req(t, cookie, http.MethodGet, "/declared", nil)); rec.Code != http.StatusBadGateway ||
		rec.Body.Len() > 1024 {
		t.Errorf("declared: %d", rec.Code)
	}
	if rec, aborted := e.do(e.req(t, cookie, http.MethodGet, "/streamed", nil)); !aborted || rec.Body.Len() > 1024 {
		t.Errorf("streamed: aborted %v, %d bytes", aborted, rec.Body.Len())
	}
	r := e.req(t, cookie, http.MethodPost, "/upload", strings.NewReader(strings.Repeat("x", 2048)))
	if rec, _ := e.do(r); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("declared upload: %d", rec.Code)
	}
	r = e.req(t, cookie, http.MethodPost, "/upload", io.MultiReader(strings.NewReader(strings.Repeat("x", 2048))))
	r.ContentLength = -1
	if rec, _ := e.do(r); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("streamed upload: %d", rec.Code)
	}

	// The sizes above must not depend on the machine's speed; only here is
	// the time without a byte short. Where even the first byte takes longer
	// than that, the answer is a timeout page, and the drip is tried again.
	e.svc.bounds.stall = time.Second
	for try := 1; ; try++ {
		rec, aborted := e.do(e.req(t, cookie, http.MethodGet, "/drip", nil))
		if aborted {
			break
		}
		if rec.Code != http.StatusGatewayTimeout || try == 10 {
			t.Errorf("slow drip not ended: %d", rec.Code)
			break
		}
	}
	if rec, _ := e.do(e.req(t, cookie, http.MethodGet, "/silent", nil)); rec.Code != http.StatusGatewayTimeout {
		t.Errorf("silent headers: %d", rec.Code)
	}
}

// TestProxyPrecheck: requests a panel page on this origin could not have
// sent are refused before the session is looked up, so they neither reach
// the BMC nor keep the session alive (T25, T27, the T4.2a follow-up).
func TestProxyPrecheck(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	ps, cookie := e.open(t)
	sibling := "https://" + epID2 + ".bmc.example.com"
	for name, mod := range map[string]func(r *http.Request){
		"same-site":      func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
		"cross-site":     func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"no metadata":    func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") },
		"two values":     func(r *http.Request) { r.Header.Add("Sec-Fetch-Site", "none") },
		"service worker": func(r *http.Request) { r.Header.Set("Service-Worker", "script") },
		"sibling origin": func(r *http.Request) { r.Method = http.MethodPost; r.Header.Set("Origin", sibling) },
		"no origin":      func(r *http.Request) { r.Method = http.MethodDelete },
		"method":         func(r *http.Request) { r.Method = "PROPFIND" },
		"script by post": func(r *http.Request) {
			r.Method, r.URL.Path = http.MethodPost, shimPath
			r.Header.Set("Origin", "https://"+r.Host)
		},
		"script by head":   func(r *http.Request) { r.Method, r.URL.Path = http.MethodHead, shimPath },
		"script upgrade":   func(r *http.Request) { r.URL.Path = shimPath; r.Header.Set("Upgrade", "websocket") },
		"script same-site": func(r *http.Request) { r.URL.Path = shimPath; r.Header.Set("Sec-Fetch-Site", "same-site") },
		"reserved":         func(r *http.Request) { r.URL.Path = "/.lumarack/x" },
		"absolute form":    func(r *http.Request) { r.RequestURI = "https://evil.example/" },
		"upgrade":          func(r *http.Request) { r.Header.Set("Upgrade", "websocket") },
	} {
		ps.mu.Lock()
		before := ps.requests
		ps.mu.Unlock()
		r := e.req(t, cookie, http.MethodGet, "/", nil)
		mod(r)
		if rec, _ := e.do(r); rec.Code < 400 || rec.Code >= 500 && rec.Code != http.StatusNotImplemented {
			t.Errorf("%s: %d", name, rec.Code)
		}
		ps.mu.Lock()
		after := ps.requests
		ps.mu.Unlock()
		if after != before {
			t.Errorf("%s touched the session", name)
		}
	}
	if n := len(e.requests()); n != 0 {
		t.Fatalf("%d refused requests reached the BMC", n)
	}
	// A typed navigation (none) and a same-origin write pass.
	r := e.req(t, cookie, http.MethodGet, "/", nil)
	r.Header.Set("Sec-Fetch-Site", "none")
	if rec, _ := e.do(r); rec.Code != http.StatusOK {
		t.Fatalf("none: %d", rec.Code)
	}
	if rec, _ := e.do(e.req(t, cookie, http.MethodPut, "/", strings.NewReader("x"))); rec.Code != http.StatusOK {
		t.Fatalf("write: %d", rec.Code)
	}
}

// TestProxyNavigationActivity: only top-level navigations mark the app
// session active (Question 1), and one for an ended app session ends the
// panel.
func TestProxyNavigationActivity(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	ps, cookie := e.open(t)
	_, _ = e.do(e.req(t, cookie, http.MethodGet, "/poll", nil))
	nav := func() *http.Request {
		r := e.req(t, cookie, http.MethodGet, "/", nil)
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		r.Header.Set("Sec-Fetch-Dest", "document")
		return r
	}
	// A page refreshing itself is checked, but is no activity.
	if rec, _ := e.do(nav()); rec.Code != http.StatusOK || e.app.active != 0 {
		t.Fatalf("self navigation: %d, %d active", rec.Code, e.app.active)
	}
	r := nav()
	r.Header.Set("Sec-Fetch-User", "?1")
	_, _ = e.do(r)
	if e.app.active != 1 {
		t.Fatalf("active checks: %d", e.app.active)
	}
	e.app.set(e.oper, ErrSessionEnded)
	if rec, _ := e.do(nav()); rec.Code != http.StatusForbidden || e.svc.sessions.get(cookie) != nil {
		t.Fatalf("ended app session: %d", rec.Code)
	}
	if ev := e.events(t, ActionProxy); ev[len(ev)-1]["reason"] != endSessionEnded || ps.up != nil {
		t.Fatalf("end event %v", ev[len(ev)-1])
	}
}

// TestProxyAccessLost: a reset pin writes bmc.proxy.dial and ends the
// session; a demoted user and a sealed vault are caught by the next
// request (T29, G9).
func TestProxyAccessLost(t *testing.T) {
	t.Parallel()
	t.Run("pin", func(t *testing.T) {
		t.Parallel()
		e := newBMCEnv(t)
		_, cookie := e.open(t)
		if rec, _ := e.do(e.req(t, cookie, http.MethodGet, "/", nil)); rec.Code != http.StatusOK {
			t.Fatal(rec.Code)
		}
		if err := e.pins.ResetPin(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID); err != nil {
			t.Fatal(err)
		}
		if rec, _ := e.do(e.req(t, cookie, http.MethodGet, "/", nil)); rec.Code != http.StatusConflict {
			t.Fatalf("after reset: %d", rec.Code)
		}
		dial := e.events(t, ActionDial)
		if len(dial) != 1 || dial[0]["reason"] != "unpinned" {
			t.Fatalf("dial events %v", dial)
		}
		ev := e.events(t, ActionProxy)
		if last := ev[len(ev)-1]; last["phase"] != "end" || last["reason"] != endPin || last["requests"] != float64(2) {
			t.Fatalf("end event %v", last)
		}
	})
	t.Run("demoted", func(t *testing.T) {
		t.Parallel()
		e := newBMCEnv(t)
		_, cookie := e.open(t)
		if err := e.rbac.SetMembership(t.Context(), "actor", e.oper, e.ws, rbac.RoleViewer); err != nil {
			t.Fatal(err)
		}
		if rec, _ := e.do(e.req(t, cookie, http.MethodGet, "/", nil)); rec.Code != http.StatusForbidden || len(e.requests()) != 0 {
			t.Fatalf("demoted: %d", rec.Code)
		}
		if ev := e.events(t, ActionProxy); ev[len(ev)-1]["reason"] != endForbidden {
			t.Fatalf("end event %v", ev[len(ev)-1])
		}
	})
	t.Run("sealed", func(t *testing.T) {
		t.Parallel()
		e := newBMCEnv(t)
		_, cookie := e.open(t)
		e.vault.Seal()
		if rec, _ := e.do(e.req(t, cookie, http.MethodGet, "/", nil)); rec.Code != http.StatusServiceUnavailable || len(e.requests()) != 0 {
			t.Fatalf("sealed: %d", rec.Code)
		}
		if ev := e.events(t, ActionProxy); ev[len(ev)-1]["reason"] != endSealed {
			t.Fatalf("end event %v", ev[len(ev)-1])
		}
	})
}

// TestProxyDialFailure: a failed handshake on the pinned endpoint is
// audited once a minute as a possible downgrade; the session goes on.
func TestProxyDialFailure(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	ps, cookie := e.open(t)
	e.net.mu.Lock()
	e.net.refuse = func(c net.Conn) { _ = c.Close() }
	e.net.mu.Unlock()
	for range 2 {
		if rec, _ := e.do(e.req(t, cookie, http.MethodGet, "/", nil)); rec.Code != http.StatusBadGateway {
			t.Fatalf("handshake failure: %d", rec.Code)
		}
	}
	dial := e.events(t, ActionDial)
	if len(dial) != 1 || dial[0]["reason"] != "handshake" || dial[0]["possible_downgrade"] != true ||
		dial[0]["session"] != ps.id {
		t.Fatalf("dial events %v", dial)
	}
	if e.svc.sessions.get(cookie) == nil {
		t.Fatal("a handshake failure ended the session")
	}
}

// TestProxyPassThrough: HEAD, Range and 304 answers pass, with their
// headers.
func TestProxyPassThrough(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	_, cookie := e.open(t)
	content := strings.NewReader("0123456789")
	e.serve(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Etag", `"v1"`)
		http.ServeContent(w, r, "f.txt", time.Unix(0, 0), content)
	})
	rec, _ := e.do(e.req(t, cookie, http.MethodHead, "/f.txt", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Length") != "10" || rec.Body.Len() != 0 {
		t.Fatalf("HEAD: %d %q %d", rec.Code, rec.Header().Get("Content-Length"), rec.Body.Len())
	}
	r := e.req(t, cookie, http.MethodGet, "/f.txt", nil)
	r.Header.Set("Range", "bytes=2-4")
	rec, _ = e.do(r)
	if rec.Code != http.StatusPartialContent || rec.Body.String() != "234" || rec.Header().Get("Content-Range") != "bytes 2-4/10" {
		t.Fatalf("Range: %d %q %q", rec.Code, rec.Body, rec.Header().Get("Content-Range"))
	}
	r = e.req(t, cookie, http.MethodGet, "/f.txt", nil)
	r.Header.Set("If-None-Match", `"v1"`)
	if rec, _ = e.do(r); rec.Code != http.StatusNotModified {
		t.Fatalf("304: %d", rec.Code)
	}
}

// TestProxyInflight: requests beyond the session's limit get 429 without
// reaching the BMC.
func TestProxyInflight(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	ps, cookie := e.open(t)
	for range maxInflightSession {
		if !e.svc.sessions.enter(ps) {
			t.Fatal("enter")
		}
	}
	if rec, _ := e.do(e.req(t, cookie, http.MethodGet, "/", nil)); rec.Code != http.StatusTooManyRequests || len(e.requests()) != 0 {
		t.Fatalf("over the limit: %d", rec.Code)
	}
	for range maxInflightSession {
		e.svc.sessions.leave(ps)
	}
	if rec, _ := e.do(e.req(t, cookie, http.MethodGet, "/", nil)); rec.Code != http.StatusOK {
		t.Fatalf("after: %d", rec.Code)
	}
}

func TestJar(t *testing.T) {
	t.Parallel()
	j := NewJar("198.51.100.10")
	own, _ := url.Parse("https://198.51.100.10/app/page")
	other, _ := url.Parse("https://198.51.100.11/")
	j.SetCookies(own, []*http.Cookie{ck("a", "1", "/", "", 0), ck("b", "2", "", "", 0),
		ck("c", "3", "/", "198.51.100.10", 0), ck("d", "4", "", "example.com", 0)})
	j.SetCookies(other, []*http.Cookie{ck("e", "5", "", "", 0)})
	names := func(u *url.URL) string {
		var n []string
		for _, c := range j.Cookies(u) {
			n = append(n, c.Name)
		}
		slices.Sort(n)
		return strings.Join(n, ",")
	}
	root, _ := url.Parse("https://198.51.100.10/")
	if got := names(own); got != "a,b,c" {
		t.Fatalf("own page: %s", got)
	}
	if got := names(root); got != "a,c" {
		t.Fatalf("root (b is scoped to /app): %s", got)
	}
	if j.Cookies(other) != nil {
		t.Fatal("another host")
	}
	// Quotes go back as they came: a card may compare them.
	quoted, err := http.ParseSetCookie(`q="v 1"; Path=/quoted`)
	if err != nil {
		t.Fatal(err)
	}
	j.SetCookies(own, []*http.Cookie{quoted})
	if got := j.Cookies(own.JoinPath("/../../quoted")); !slices.ContainsFunc(got, func(c *http.Cookie) bool { return c.String() == `q="v 1"` }) {
		t.Fatalf("quoted: %v", got)
	}
	quoted.MaxAge = -1
	j.SetCookies(own, []*http.Cookie{quoted})
	j.SetCookies(own, []*http.Cookie{ck("a", "", "/", "", -1)})
	if got := names(root); got != "c" {
		t.Fatalf("deleted: %s", got)
	}
	for i := range 2 * maxJarCookies {
		j.SetCookies(own, []*http.Cookie{ck("n"+strings.Repeat("x", i), "v", "/", "", 0)})
	}
	if len(j.Cookies(own)) != maxJarCookies {
		t.Fatalf("jar not bounded: %d", len(j.Cookies(own)))
	}
}

// A Supermicro deletes cookies with a date that Go does not read. Kept, they
// went to the board as empty ones, in front of the session's.
func TestJarAsABrowser(t *testing.T) {
	t.Parallel()
	at, _ := url.Parse("https://198.51.100.10/redfish/v1/SessionService/Sessions")
	below, _ := url.Parse("https://198.51.100.10/redfish/v1/SessionService/Sessions/7")
	for range 50 { // the order must not depend on a map
		j := NewJar("198.51.100.10")
		j.SetCookies(at, (&http.Response{Header: http.Header{"Set-Cookie": {
			"SID=; expires=Thursday,01-Jan-1970 00:00:00 GMT; ; Secure; HttpOnly",
			"SID=abc; path=/ ; ; Secure; HttpOnly",
			"Token=; path=/; expires=Thursday,01-Jan-1970 00:00:00 GMT; ",
			"lang=en; path=/", "z=1; path=/redfish", "later=1; path=/; expires=Thursday,01-Jan-2099 00:00:00 GMT"}}}).Cookies())
		var got []string
		for _, c := range j.Cookies(below) {
			got = append(got, c.String())
		}
		if s := strings.Join(got, "; "); s != "z=1; SID=abc; lang=en; later=1" {
			t.Fatal(s)
		}
		// Set again, a cookie keeps its place.
		j.SetCookies(at, []*http.Cookie{ck("SID", "new", "/", "", 0)})
		if c := j.copy().Cookies(below); c[1].String() != "SID=new" {
			t.Fatal(c)
		}
	}
}

// A shared login's cookies stay in front, and a name it deleted stays its own.
func TestJarProtect(t *testing.T) {
	t.Parallel()
	at, _ := url.Parse("https://198.51.100.10/cgi/login")
	j := NewJar("198.51.100.10")
	j.SetCookies(at, []*http.Cookie{ck("SID", "abc", "/", "", 0), ck("Token", "", "/", "", -1)})
	if names := j.Protect(); len(names) != 2 || !names["SID"] || !names["Token"] {
		t.Fatal(names)
	}
	j.SetCookies(at, []*http.Cookie{ck("x", "1", "/cgi", "", 0)})
	for _, c := range [][]*http.Cookie{j.Cookies(at), j.copy().Cookies(at)} {
		if len(c) != 2 || c[0].Name != "SID" {
			t.Fatal(c)
		}
	}
	if names := j.Protect(); len(names) != 2 {
		t.Fatalf("a later cookie counts as the login's: %v", names)
	}
}

func TestCookieDate(t *testing.T) {
	t.Parallel()
	epoch := time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)
	for s, want := range map[string]time.Time{
		"Thursday,01-Jan-1970 00:00:00 GMT": epoch,
		"Thu, 01 Jan 1970 00:00:00 GMT":     epoch,
		"Thu Jan  1 00:00:00 1970":          epoch,
		"Thursday, 01-Jan-70 00:00:00 GMT":  epoch,
		"1 February 2031 1:2:3":             time.Date(2031, 2, 1, 1, 2, 3, 0, time.UTC),
		"31 Feb 2031 00:00:00":              {},
		"01 Jan 1600 00:00:00":              {},
		"01 Jan 2031 24:00:00":              {},
		"01 Jan 2031":                       {},
		"anfeb 2031 01 00:00:00":            {},
		"0":                                 {},
		"":                                  {},
		strings.Repeat("9", 1000):           {},
	} {
		if got := cookieDate(s); !got.Equal(want) {
			t.Errorf("%.40q: %v", s, got)
		}
	}
}

// ck is a cookie as a BMC sets it, for the server-side jar.
func ck(name, value, path, domain string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: path, Domain: domain, MaxAge: maxAge} // #nosec G124 -- a BMC's cookie, kept server-side
}

// TestProxyEndAborts: ending a session (logout) aborts its requests in
// flight at once, and the end event counts the bytes sent so far.
func TestProxyEndAborts(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	ps, cookie := e.open(t)
	e.serve(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("abc"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	// The session ends once the proxy is streaming the answer; ending it
	// while the request is still on its way gives an error page instead.
	rec := &wroteRecorder{ResponseRecorder: httptest.NewRecorder(), wrote: make(chan struct{})}
	r := e.req(t, cookie, http.MethodGet, "/stream", nil)
	done := make(chan bool)
	go func() { done <- e.serveTo(rec, r) }()
	select {
	case <-rec.wrote:
	case <-time.After(5 * time.Second):
		t.Fatal("the answer never streamed")
	}
	e.svc.EndAppSession(t.Context(), "app-1")
	select {
	case aborted := <-done:
		if !aborted {
			t.Fatal("the response was not aborted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a request outlived its session")
	}
	ev := e.events(t, ActionProxy)
	if last := ev[len(ev)-1]; last["reason"] != endLogout || ps.ctx.Err() == nil {
		t.Fatalf("end event %v", last)
	}
}

// TestProxyUploadCutAnswered: a BMC that answers a cut upload before the
// transport reports the cut still gives the browser 413, never the BMC's
// 200 (T30). The upstream reads the body to its error, then answers.
func TestProxyUploadCutAnswered(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	e.svc.bounds = bounds{upload: 1 << 10, response: 1 << 10, stall: time.Minute, exchange: time.Minute}
	e.svc.cfg.Upstreams = cutAnsweringUpstreams{}
	_, cookie := e.open(t)
	r := e.req(t, cookie, http.MethodPost, "/upload", io.MultiReader(strings.NewReader(strings.Repeat("x", 2048))))
	r.ContentLength = -1
	if rec, _ := e.do(r); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("cut upload answered: %d", rec.Code)
	}
}

type cutAnsweringUpstreams struct{ okUpstreams }

func (cutAnsweringUpstreams) Open(context.Context, Session) (Upstream, error) {
	return cutAnsweringUpstreams{}, nil
}

func (cutAnsweringUpstreams) RoundTrip(_ context.Context, r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		if _, err := io.Copy(io.Discard, r.Body); err == nil {
			return nil, errors.New("upload not cut")
		}
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
}

// TestRedirectText: the text of a card's redirect may break off, which must not
// stop the browser from following it (R0.19).
func TestRedirectText(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	e.serve(func(w http.ResponseWriter, _ *http.Request) {
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 302 Found\r\nLocation: /start.html\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\nno chunk")
		_ = c.Close()
	})
	_, cookie := e.open(t)
	rec, _ := e.do(e.req(t, cookie, http.MethodGet, "/index.html", nil))
	if rec.Code != http.StatusFound || !strings.HasSuffix(rec.Header().Get("Location"), "/start.html") ||
		rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != "0" {
		t.Errorf("%d %v %q", rec.Code, rec.Header(), rec.Body)
	}
}

// TestLanguage: of a card's language header only a language passes.
func TestLanguage(t *testing.T) {
	t.Parallel()
	for v, want := range map[string]string{
		"en": "en", " de ": "de", "zh-cn": "zh-cn", "zh_CN": "zh_CN", "en-US,en;q=0.9": "en-US", "fr;x": "fr",
		"": "en", "0123456789abcdef": "en", "ab%2Fcdefgh": "ab", "abcdefghijklmnop": "en", "de0123456789": "en", "en-abcdefghijkl": "en",
	} {
		if got := language(v); got != want {
			t.Errorf("%q became %q, want %q", v, got, want)
		}
	}
}
