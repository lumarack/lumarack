package api

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/bmc/proxy"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// testBMCDomain is the proxy domain in tests: a loopback server without
// TLS takes a .localhost domain.
const testBMCDomain = "bmc.localhost"

// clock is a settable test clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// okUpstreams stands in for the BMC: every request answers 200. The
// proxy's own tests run real pinned BMCs.
type okUpstreams struct{}

func (okUpstreams) Open(context.Context, proxy.Session) (proxy.Upstream, error) {
	return okUpstreams{}, nil
}

func (okUpstreams) RoundTrip(context.Context, *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
}

func (okUpstreams) DialWebSocket(context.Context, *http.Request) (*websocket.Conn, *http.Response, error) {
	return nil, nil, errors.New("no WebSocket")
}
func (okUpstreams) ResponseHeaders(*http.Request, int) []string { return nil }
func (okUpstreams) Close(string)                                {}

// bmcHarness serves the app and the BMC proxy hosts, with the TLS pin
// harness's endpoint.
type bmcHarness struct {
	tlsPinHarness
	proxy *proxy.Service
	clock *clock
}

func newBMCHarness(t *testing.T) bmcHarness {
	t.Helper()
	c := &clock{t: time.Now()}
	var svc *proxy.Service
	hh := newTLSPinHarnessWith(t, func(cfg *Config, pins *tlslegacy.PinService, log *audit.Log) {
		svc = proxy.New(proxy.Config{Domain: testBMCDomain, Scheme: "http", Pins: pins, Audit: log,
			Logger: cfg.Logger, Now: c.now, ClientIP: ClientAddr, Upstreams: okUpstreams{}})
		cfg.BMC = svc
	})
	return bmcHarness{tlsPinHarness: hh, proxy: svc, clock: c}
}

// pin confirms the device's current certificate as the admin.
func (bh bmcHarness) pin(t *testing.T) {
	t.Helper()
	fp := bh.scan(t, bh.ops).Fingerprint
	if rec := bh.do(t, req{method: "POST", path: bh.base + "/confirm", cookie: bh.root,
		body: bh.confirmBody(t, fp)}); rec.Code != http.StatusNoContent && rec.Code != http.StatusOK {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
	}
}

func (bh bmcHarness) ticketPath(ws, host, ep string) string {
	return "/api/workspaces/" + ws + "/hosts/" + host + "/endpoints/" + ep + "/bmc-ticket"
}

// ticket asks for a ticket as cookie's user and returns the answer.
func (bh bmcHarness) ticket(t *testing.T, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	return bh.do(t, req{method: "POST", path: bh.ticketPath(bh.a.ID, bh.host.ID, bh.ep.ID), cookie: cookie, body: "{}"})
}

// ticketURL issues a ticket and returns its URL.
func (bh bmcHarness) ticketURL(t *testing.T, cookie string) *url.URL {
	t.Helper()
	rec := bh.ticket(t, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("ticket: %d %s", rec.Code, rec.Body)
	}
	u, err := url.Parse(decodeInto[ticketJSON](t, rec.Body.Bytes()).URL)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// nav is a top-level navigation from the app to u, as a browser sends it.
func nav(u *url.URL, site string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, u.String(), nil)
	r.Host = u.Host
	if site != "" {
		r.Header.Set("Sec-Fetch-Site", site)
	}
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	return r
}

func (bh bmcHarness) serve(r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	bh.h.ServeHTTP(rec, r)
	return rec
}

// redeem redeems u and returns the answer and the proxy cookie, if set.
func (bh bmcHarness) redeem(t *testing.T, u *url.URL) (*httptest.ResponseRecorder, *http.Cookie) {
	t.Helper()
	rec := bh.serve(nav(u, "same-site"))
	for _, c := range rec.Result().Cookies() {
		if c.Name == proxy.CookieName {
			return rec, c
		}
	}
	return rec, nil
}

// panel requests a panel page on host with a proxy cookie.
func (bh bmcHarness) panel(host string, c *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+host+"/index.html", nil)
	r.Host = host
	r.RequestURI = "/index.html"
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if c != nil {
		r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value}) // #nosec G124 -- request side
	}
	return bh.serve(r)
}

func (bh bmcHarness) bmcHost() string { return bh.ep.ID + "." + testBMCDomain }

// proxyEvents returns the bmc.proxy events' results and details, oldest
// first.
func (bh bmcHarness) proxyEvents(t *testing.T) [][2]string {
	t.Helper()
	rows, err := bh.db.QueryContext(t.Context(), `SELECT result, details FROM audit_events
		WHERE action = ? ORDER BY seq`, proxy.ActionProxy)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out [][2]string
	for rows.Next() {
		var r, d string
		if err := rows.Scan(&r, &d); err != nil {
			t.Fatal(err)
		}
		out = append(out, [2]string{r, d})
	}
	return out
}

func (bh bmcHarness) lastProxyEvent(t *testing.T) (string, string) {
	t.Helper()
	ev := bh.proxyEvents(t)
	if len(ev) == 0 {
		t.Fatal("no bmc.proxy event")
	}
	return ev[len(ev)-1][0], ev[len(ev)-1][1]
}

// TestBMCTicketAcceptance: an operator's ticket opens a proxy session on
// the endpoint's own host with a host-only cookie; the ticket works once;
// the cookie works only on its host; logout ends the session at once.
func TestBMCTicketAcceptance(t *testing.T) {
	t.Parallel()
	bh := newBMCHarness(t)
	bh.pin(t)

	u := bh.ticketURL(t, bh.ops)
	if u.Scheme != "http" || u.Host != bh.bmcHost() || u.Path != "/.lumarack/open" || len(u.Query()["ticket"]) != 1 {
		t.Fatalf("ticket URL %s", u.Redacted())
	}
	ticket := u.Query().Get("ticket")

	rec, c := bh.redeem(t, u)
	if rec.Code != http.StatusOK || c == nil {
		t.Fatalf("redeem: %d %s", rec.Code, rec.Body)
	}
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
		t.Fatalf("cookie %+v", c)
	}
	h := rec.Header()
	if h.Get("Referrer-Policy") != "no-referrer" || h.Get("Cache-Control") != "no-store" ||
		strings.Contains(h.Get("Content-Security-Policy"), "sandbox") ||
		!strings.Contains(rec.Body.String(), `http-equiv="refresh" content="0;url=/"`) {
		t.Fatalf("redeem page %v %s", h, rec.Body)
	}
	res, d := bh.lastProxyEvent(t)
	for _, want := range []string{`"phase":"start"`, `"endpoint":"` + bh.ep.ID, `"address":"198.51.100.30"`,
		`"fingerprint":"SHA256:`, `"kind":"bmc"`, `"driver":"idrac"`} {
		if res != "success" || !strings.Contains(d, want) {
			t.Fatalf("start event %s %s, want %s", res, d, want)
		}
	}
	if strings.Contains(d, ticket) || strings.Contains(d, c.Value) || strings.Contains(bh.logs.String(), ticket) {
		t.Fatal("the ticket or cookie leaked into an event or the log")
	}

	// Single use: a second redemption is refused and audited.
	if rec, c2 := bh.redeem(t, u); rec.Code != http.StatusForbidden || c2 != nil {
		t.Fatalf("second redeem: %d", rec.Code)
	}
	if res, d := bh.lastProxyEvent(t); res != "failure" || !strings.Contains(d, `"reason":"unknown"`) {
		t.Fatalf("refusal event %s %s", res, d)
	}

	if rec := bh.panel(bh.bmcHost(), c); rec.Code != http.StatusOK {
		t.Fatalf("panel: %d %s", rec.Code, rec.Body)
	}
	// The cookie is bound to its endpoint (T27): another endpoint's host
	// answers as if there were no session.
	other := "01900000-0000-7000-8000-0000000000ff." + testBMCDomain
	if rec := bh.panel(other, c); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Open this BMC panel from Lumarack") {
		t.Fatalf("other host: %d %s", rec.Code, rec.Body)
	}
	if rec := bh.panel(bh.bmcHost(), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("no cookie: %d", rec.Code)
	}

	// Logout ends the proxy session at once.
	if rec := bh.do(t, req{method: "POST", path: "/api/logout", cookie: bh.ops, body: "{}"}); rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d %s", rec.Code, rec.Body)
	}
	if rec := bh.panel(bh.bmcHost(), c); rec.Code != http.StatusForbidden {
		t.Fatalf("after logout: %d", rec.Code)
	}
	if res, d := bh.lastProxyEvent(t); res != "success" || !strings.Contains(d, `"phase":"end"`) ||
		!strings.Contains(d, `"reason":"logout"`) || !strings.Contains(d, `"requests":1`) {
		t.Fatalf("end event %s %s", res, d)
	}
}

// TestBMCTicketIssueRefusals: who may get a ticket, for which endpoint,
// and how many.
func TestBMCTicketIssueRefusals(t *testing.T) {
	t.Parallel()
	bh := newBMCHarness(t)

	// Unpinned: the user is sent to the pin flow first (T44).
	if rec := bh.ticket(t, bh.ops); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "not confirmed") {
		t.Fatalf("unpinned: %d %s", rec.Code, rec.Body)
	}
	bh.pin(t)

	cases := []struct {
		name   string
		cookie string
		path   string
		want   int
	}{
		{"viewer", bh.viewer, bh.ticketPath(bh.a.ID, bh.host.ID, bh.ep.ID), http.StatusForbidden},
		{"other workspace's admin", bh.otherTeam, bh.ticketPath(bh.a.ID, bh.host.ID, bh.ep.ID), http.StatusNotFound},
		{"endpoint through another workspace", bh.otherTeam, bh.ticketPath(bh.b.ID, bh.host.ID, bh.ep.ID), http.StatusNotFound},
		{"ssh endpoint", bh.ops, bh.ticketPath(bh.a.ID, bh.host.ID, bh.ssh.ID), http.StatusNotFound},
		{"unknown endpoint", bh.ops, bh.ticketPath(bh.a.ID, bh.host.ID, "01900000-0000-7000-8000-000000000001"), http.StatusNotFound},
	}
	for _, tc := range cases {
		if rec := bh.do(t, req{method: "POST", path: tc.path, cookie: tc.cookie, body: "{}"}); rec.Code != tc.want {
			t.Errorf("%s: %d %s", tc.name, rec.Code, rec.Body)
		}
	}
	// No CSRF token: the router refuses (T19).
	if rec := bh.do(t, req{method: "POST", path: bh.ticketPath(bh.a.ID, bh.host.ID, bh.ep.ID), cookie: bh.ops,
		body: "{}", csrf: "-"}); rec.Code != http.StatusForbidden {
		t.Fatalf("no csrf: %d", rec.Code)
	}

	// At most 8 open tickets per user.
	for i := 0; i < 8; i++ {
		if rec := bh.ticket(t, bh.ops); rec.Code != http.StatusOK {
			t.Fatalf("ticket %d: %d %s", i, rec.Code, rec.Body)
		}
	}
	if rec := bh.ticket(t, bh.ops); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("ninth ticket: %d", rec.Code)
	}
	// Expired tickets free their slots.
	bh.clock.add(proxy.TicketTTL)
	if rec := bh.ticket(t, bh.ops); rec.Code != http.StatusOK {
		t.Fatalf("after expiry: %d %s", rec.Code, rec.Body)
	}

	// A changed certificate refuses until an admin confirms it.
	bh.server.setCert(t, false)
	if s := bh.scan(t, bh.ops); s.State != "changed" {
		t.Fatalf("scan of a changed key: %+v", s)
	}
	if rec := bh.ticket(t, bh.root); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "changed") {
		t.Fatalf("changed: %d %s", rec.Code, rec.Body)
	}

	// Sealed: nothing opens (G9).
	bh.vault.Seal()
	if rec := bh.ticket(t, bh.root); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("sealed: %d %s", rec.Code, rec.Body)
	}
}

// TestBMCTicketRateLimit: 30 tickets per user per minute.
func TestBMCTicketRateLimit(t *testing.T) {
	t.Parallel()
	bh := newBMCHarness(t)
	bh.pin(t)
	for i := 0; i < ticketsPerUser; i++ {
		u := bh.ticketURL(t, bh.ops)
		bh.redeem(t, u) // keeps open tickets under their own limit
	}
	if rec := bh.ticket(t, bh.ops); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("over the rate: %d %s", rec.Code, rec.Body)
	}
}

// TestBMCRedeemRefusals: every check a redemption makes, each audited, and
// each using up the ticket.
func TestBMCRedeemRefusals(t *testing.T) {
	t.Parallel()
	bh := newBMCHarness(t)
	bh.pin(t)

	refused := func(t *testing.T, r *http.Request, status int, reason string) {
		t.Helper()
		rec := bh.serve(r)
		if rec.Code != status || rec.Header().Get(proxy.CookieName) != "" {
			t.Fatalf("%s: %d %s", reason, rec.Code, rec.Body)
		}
		for _, c := range rec.Result().Cookies() {
			if c.Name == proxy.CookieName {
				t.Fatalf("%s: cookie set", reason)
			}
		}
		if reason == "" {
			return
		}
		if _, d := bh.lastProxyEvent(t); !strings.Contains(d, `"reason":"`+reason+`"`) {
			t.Fatalf("%s: event %s", reason, d)
		}
		// The ticket is used up.
		if rec, c := bh.redeem(t, r.URL); rec.Code == http.StatusOK || c != nil {
			t.Fatalf("%s: ticket still works", reason)
		}
	}

	// Not a top-level navigation: refused without touching the ticket.
	u := bh.ticketURL(t, bh.ops)
	for _, r := range []*http.Request{nav(u, "cross-site"), nav(u, "same-origin"), nav(u, "")} {
		if rec := bh.serve(r); rec.Code != http.StatusForbidden {
			t.Fatalf("fetch metadata %v: %d", r.Header, rec.Code)
		}
	}
	fetch := nav(u, "same-site")
	fetch.Header.Set("Sec-Fetch-Mode", "cors")
	if rec := bh.serve(fetch); rec.Code != http.StatusForbidden {
		t.Fatalf("fetch: %d", rec.Code)
	}
	post := nav(u, "same-site")
	post.Method = http.MethodPost
	if rec := bh.serve(post); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("post: %d", rec.Code)
	}
	if rec, c := bh.redeem(t, u); rec.Code != http.StatusOK || c == nil {
		t.Fatalf("the ticket was used by a refused request: %d", rec.Code)
	}

	t.Run("typed navigation", func(t *testing.T) {
		if rec := bh.serve(nav(bh.ticketURL(t, bh.ops), "none")); rec.Code != http.StatusOK {
			t.Fatalf("Sec-Fetch-Site none: %d", rec.Code)
		}
	})
	t.Run("expired", func(t *testing.T) {
		u := bh.ticketURL(t, bh.ops)
		bh.clock.add(proxy.TicketTTL)
		refused(t, nav(u, "same-site"), http.StatusForbidden, "expired")
	})
	t.Run("wrong host", func(t *testing.T) {
		u := bh.ticketURL(t, bh.ops)
		u.Host = "01900000-0000-7000-8000-0000000000ff." + testBMCDomain
		refused(t, nav(u, "same-site"), http.StatusForbidden, "wrong_host")
	})
	t.Run("garbage ticket", func(t *testing.T) {
		u := bh.ticketURL(t, bh.ops)
		u.RawQuery = "ticket=x&ticket=y"
		refused(t, nav(u, "same-site"), http.StatusForbidden, "")
	})
	t.Run("logged out", func(t *testing.T) {
		tok, _ := bh.auth.newSession("ops", false)
		u := bh.ticketURL(t, tok)
		bh.auth.mu.Lock()
		delete(bh.auth.sessions, tok)
		bh.auth.mu.Unlock()
		refused(t, nav(u, "same-site"), http.StatusForbidden, "session_ended")
	})
	t.Run("password change", func(t *testing.T) {
		tok, s := bh.auth.newSession("ops", false)
		u := bh.ticketURL(t, tok)
		bh.auth.mu.Lock()
		s.User.PasswordChangeRequired = true
		bh.auth.sessions[tok] = s
		bh.auth.mu.Unlock()
		refused(t, nav(u, "same-site"), http.StatusForbidden, "password_change")
	})
	t.Run("demoted", func(t *testing.T) {
		tok, _ := bh.auth.newSession("demoted", false)
		bh.member(t, "u-demoted", rbac.RoleOperator)
		u := bh.ticketURL(t, tok)
		bh.member(t, "u-demoted", rbac.RoleViewer)
		refused(t, nav(u, "same-site"), http.StatusForbidden, "forbidden")
		if res, _ := bh.lastProxyEvent(t); res != "denied" {
			t.Fatalf("result %s", res)
		}
	})
	t.Run("pin reset", func(t *testing.T) {
		u := bh.ticketURL(t, bh.ops)
		if rec := bh.do(t, req{method: "DELETE", path: bh.base, cookie: bh.root}); rec.Code >= 300 {
			t.Fatalf("reset: %d", rec.Code)
		}
		refused(t, nav(u, "same-site"), http.StatusConflict, "pin")
		bh.pin(t)
	})
	t.Run("sealed", func(t *testing.T) {
		u := bh.ticketURL(t, bh.ops)
		bh.vault.Seal()
		refused(t, nav(u, "same-site"), http.StatusServiceUnavailable, "sealed")
	})
}

// member gives user a role in workspace A, creating the user if needed.
func (bh bmcHarness) member(t *testing.T, user string, role rbac.Role) {
	t.Helper()
	if _, err := bh.db.ExecContext(t.Context(), `INSERT OR IGNORE INTO users (id, username) VALUES (?, ?)`,
		user, user); err != nil {
		t.Fatal(err)
	}
	if err := rbac.New(bh.db.DB, audit.New(bh.db.DB)).SetMembership(t.Context(), "u-root", user, bh.a.ID, role); err != nil {
		t.Fatal(err)
	}
}

// TestBMCHostDispatch: Host decides between the app and the proxy before
// anything else (T22, T25); BMC content is never on the app's origin.
func TestBMCHostDispatch(t *testing.T) {
	t.Parallel()
	bh := newBMCHarness(t)
	id := bh.ep.ID
	cases := []struct {
		host string
		want int
		html bool
	}{
		{testHost, http.StatusOK, false},
		{id + "." + testBMCDomain, http.StatusForbidden, true},
		{strings.ToUpper(id) + ".BMC.localhost", http.StatusForbidden, true},
		{id + "." + testBMCDomain + ":80", http.StatusForbidden, true},
		{id + "." + testBMCDomain + ":8443", http.StatusMisdirectedRequest, false},
		{"x" + id + "." + testBMCDomain, http.StatusMisdirectedRequest, false},
		{"a." + id + "." + testBMCDomain, http.StatusMisdirectedRequest, false},
		{testBMCDomain, http.StatusMisdirectedRequest, false},
		{"evil.example", http.StatusMisdirectedRequest, false},
	}
	for _, tc := range cases {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/session", nil)
		r.Host = tc.host
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: bh.ops}) // #nosec G124 -- request side
		rec := bh.serve(r)
		if rec.Code != tc.want {
			t.Errorf("%s: %d %s", tc.host, rec.Code, rec.Body)
			continue
		}
		isHTML := strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html")
		if isHTML != tc.html || (tc.html && strings.Contains(rec.Body.String(), "csrfToken")) {
			t.Errorf("%s: served by the wrong side: %s", tc.host, rec.Body)
		}
		if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: headers %v", tc.host, rec.Header())
		}
	}
}

// TestBMCProxyOff: without bmc.domain the ticket route says so and no BMC
// host is answered.
func TestBMCProxyOff(t *testing.T) {
	t.Parallel()
	hh := newTLSPinHarness(t)
	if rec := hh.do(t, req{method: "POST", path: "/api/workspaces/" + hh.a.ID + "/hosts/" + hh.host.ID + "/endpoints/" +
		hh.ep.ID + "/bmc-ticket", cookie: hh.ops, body: "{}"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("ticket: %d %s", rec.Code, rec.Body)
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	r.Host = hh.ep.ID + "." + testBMCDomain
	rec := httptest.NewRecorder()
	hh.h.ServeHTTP(rec, r)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("BMC host: %d", rec.Code)
	}
}

// TestFetchSiteGuard: the app API refuses requests a browser marks as
// same-site or cross-site, such as a BMC panel's, before the session is
// touched (T25); no response carries CORS headers.
func TestFetchSiteGuard(t *testing.T) {
	t.Parallel()
	bh := newBMCHarness(t)
	for _, tc := range []struct {
		site string
		want int
	}{{"", http.StatusOK}, {"same-origin", http.StatusOK}, {"none", http.StatusOK},
		{"same-site", http.StatusForbidden}, {"cross-site", http.StatusForbidden}, {"bogus", http.StatusForbidden}} {
		h := http.Header{}
		if tc.site != "" {
			h.Set("Sec-Fetch-Site", tc.site)
		}
		rec := bh.do(t, req{method: "GET", path: "/api/session", cookie: bh.ops, header: h, origin: "-"})
		if rec.Code != tc.want {
			t.Errorf("%q: %d %s", tc.site, rec.Code, rec.Body)
		}
		for k := range rec.Header() {
			if strings.HasPrefix(k, "Access-Control-") {
				t.Errorf("%q: CORS header %s", tc.site, k)
			}
		}
	}
	// The UI itself is not under /api/ and stays reachable from a panel.
	h := http.Header{}
	h.Set("Sec-Fetch-Site", "same-site")
	if rec := bh.do(t, req{method: "GET", path: "/", header: h, origin: "-"}); rec.Code == http.StatusForbidden {
		t.Fatalf("UI: %d", rec.Code)
	}
}

// TestBMCCertificateBySNI: names under the BMC domain get the BMC
// certificate; every other name gets the app's.
func TestBMCCertificateBySNI(t *testing.T) {
	t.Parallel()
	app, bmc := &tls.Certificate{Certificate: [][]byte{{1}}}, &tls.Certificate{Certificate: [][]byte{{2}}}
	svc := proxy.New(proxy.Config{Domain: "bmc.example.com", Scheme: "https"})
	c := serverTLSConfig(app, bmc, svc)
	for name, want := range map[string]*tls.Certificate{
		"01900000-0000-7000-8000-000000000001.bmc.example.com": bmc,
		"lumarack.example.com":                                 nil, "bmc.example.com": nil, "": nil,
	} {
		got, err := c.GetCertificate(&tls.ClientHelloInfo{ServerName: name})
		if err != nil || got != want {
			t.Errorf("%q: %v %v", name, got, err)
		}
	}
	if c.MinVersion != tls.VersionTLS12 || len(c.Certificates) != 1 {
		t.Fatalf("config %+v", c)
	}
	if serverTLSConfig(app, nil, svc).GetCertificate != nil {
		t.Fatal("GetCertificate without a BMC certificate")
	}
}

// TestBMCDirect (T218): Open directly needs connect on the host, answers the
// address built from the stored endpoint, and is audited; it needs no proxy
// and no confirmed certificate.
func TestBMCDirect(t *testing.T) {
	t.Parallel()
	hh := newTLSPinHarness(t)
	path := func(ws, ep string) string {
		return "/api/workspaces/" + ws + "/hosts/" + hh.host.ID + "/endpoints/" + ep + "/bmc-direct"
	}
	for _, tc := range []struct {
		name, cookie, path string
		want               int
	}{
		{"viewer", hh.viewer, path(hh.a.ID, hh.ep.ID), http.StatusForbidden},
		{"other team", hh.otherTeam, path(hh.a.ID, hh.ep.ID), http.StatusNotFound},
		{"other workspace", hh.otherTeam, path(hh.b.ID, hh.ep.ID), http.StatusNotFound},
		{"unknown endpoint", hh.ops, path(hh.a.ID, "nope"), http.StatusNotFound},
	} {
		if rec := hh.do(t, req{method: http.MethodPost, path: tc.path, cookie: tc.cookie, body: "{}"}); rec.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, rec.Code, rec.Body, tc.want)
		}
	}
	events := func() (n int, details string) {
		if err := hh.db.QueryRowContext(t.Context(), `SELECT count(*), coalesce(max(details), '') FROM audit_events WHERE action = 'bmc.direct'`).
			Scan(&n, &details); err != nil {
			t.Fatal(err)
		}
		return n, details
	}
	if n, d := events(); n != 0 {
		t.Fatalf("%d events %s", n, d)
	}
	rec := hh.do(t, req{method: http.MethodPost, path: path(hh.a.ID, hh.ep.ID), cookie: hh.ops, body: "{}"})
	if rec.Code != http.StatusOK || decodeInto[ticketJSON](t, rec.Body.Bytes()).URL != "https://198.51.100.30/" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if n, d := events(); n != 1 || !strings.Contains(d, `"address":"198.51.100.30"`) {
		t.Fatalf("%d events %s", n, d)
	}
}

// TestBMCLoginState: a member with connect reads how the last automatic
// login went; without one, nothing is known.
func TestBMCLoginState(t *testing.T) {
	t.Parallel()
	bh := newBMCHarness(t)
	path := "/api/workspaces/" + bh.a.ID + "/hosts/" + bh.host.ID + "/endpoints/" + bh.ep.ID + "/bmc-login"
	rec := bh.do(t, req{method: http.MethodGet, path: path, cookie: bh.ops})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `{"known":false,"reason":"","at":null,"until":null}`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := bh.do(t, req{method: http.MethodGet, path: path, cookie: bh.viewer}); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: %d", rec.Code)
	}
	if rec := bh.do(t, req{method: http.MethodGet, path: path, cookie: bh.otherTeam}); rec.Code != http.StatusNotFound {
		t.Fatalf("other team: %d", rec.Code)
	}
}
