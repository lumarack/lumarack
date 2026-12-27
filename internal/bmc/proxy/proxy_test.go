package proxy

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

const (
	epID  = "01900000-0000-7000-8000-000000000001"
	epID2 = "01900000-0000-7000-8000-000000000002"
)

func TestParseDomain(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in, name, port string
		ok             bool
	}{
		{"bmc.example.com", "bmc.example.com", "", true},
		{"BMC.Example.com:8443", "bmc.example.com", "8443", true},
		{"bmc.localhost", "bmc.localhost", "", true},
		{"localhost", "", "", false},
		{"bmc.example.com.", "", "", false},
		{"*.example.com", "", "", false},
		{"10.0.0.1", "", "", false},
		{"[::1]:443", "", "", false},
		{"bmc.example.com:0", "", "", false},
		{"bmc.example.com:080", "", "", false},
		{"bmc.example.com:70000", "", "", false},
		{"bmc..example.com", "", "", false},
		{"-bmc.example.com", "", "", false},
		{"bmc_x.example.com", "", "", false},
		{"https://bmc.example.com", "", "", false},
		{strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 25), "", "", false},
	} {
		name, port, err := ParseDomain(tc.in)
		if (err == nil) != tc.ok || name != tc.name || port != tc.port {
			t.Errorf("%q: %q %q %v", tc.in, name, port, err)
		}
	}
}

func TestEndpointOf(t *testing.T) {
	t.Parallel()
	s := New(Config{Domain: "bmc.example.com", Port: "8443", Scheme: "https"})
	d := New(Config{Domain: "bmc.example.com", Scheme: "https"})
	for _, tc := range []struct {
		svc  *Service
		host string
		ok   bool
	}{
		{s, epID + ".bmc.example.com:8443", true},
		{s, strings.ToUpper(epID) + ".BMC.EXAMPLE.COM:8443", true},
		{s, epID + ".bmc.example.com", false},
		{s, epID + ".bmc.example.com:443", false},
		{d, epID + ".bmc.example.com", true},
		{d, epID + ".bmc.example.com:443", true},
		{d, epID + ".bmc.example.com:8443", false},
		{d, "bmc.example.com", false},
		{d, "x.bmc.example.com", false},
		{d, epID + "x.bmc.example.com", false},
		{d, "a." + epID + ".bmc.example.com", false},
		{d, epID + ".evilbmc.example.com", false},
		{d, epID + ".bmc.example.com.", false},
		{d, "01900000_0000-7000-8000-000000000001.bmc.example.com", false},
	} {
		got, ok := tc.svc.EndpointOf(tc.host)
		if ok != tc.ok || (ok && got != epID) {
			t.Errorf("%q: %q %v", tc.host, got, ok)
		}
	}
	if s.origin(epID) != "https://"+epID+".bmc.example.com:8443" || d.origin(epID) != "https://"+epID+".bmc.example.com" {
		t.Fatalf("origins %s %s", s.origin(epID), d.origin(epID))
	}
	if !d.Covers(epID+".BMC.example.com") || d.Covers("bmc.example.com") || d.Covers("app.example.com") {
		t.Fatal("Covers")
	}
}

func TestTickets(t *testing.T) {
	t.Parallel()
	ts := newTickets()
	now := time.Now()
	v, err := ts.add(&ticket{userID: "u1", expires: now.Add(TicketTTL)}, now)
	if err != nil || len(v) != 43 {
		t.Fatalf("add: %q %v", v, err)
	}
	for h, tk := range ts.open {
		if strings.Contains(string(h[:]), v) || tk.hash != h {
			t.Fatal("ticket value stored")
		}
	}
	if ts.take(v[:42]) != nil || ts.take(v+"A") != nil || ts.take(strings.ToUpper(v)) != nil {
		t.Fatal("a wrong value redeemed")
	}
	if ts.take(v) == nil || ts.take(v) != nil {
		t.Fatal("single use")
	}
	for i := 0; i < maxTicketsPerUser; i++ {
		if _, err := ts.add(&ticket{userID: "u1", expires: now.Add(TicketTTL)}, now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ts.add(&ticket{userID: "u1", expires: now.Add(TicketTTL)}, now); !errors.Is(err, ErrTooManyTickets) {
		t.Fatalf("per user: %v", err)
	}
	if _, err := ts.add(&ticket{userID: "u2", appRef: "a2", expires: now.Add(TicketTTL)}, now); err != nil {
		t.Fatal(err)
	}
	ts.dropApp("a2")
	if len(ts.open) != maxTicketsPerUser {
		t.Fatalf("dropApp: %d", len(ts.open))
	}
	if _, err := ts.add(&ticket{userID: "u1", expires: now.Add(2 * TicketTTL)}, now.Add(TicketTTL)); err != nil {
		t.Fatalf("expired tickets were not swept: %v", err)
	}
}

// fakePins answers Ready with err, or a fixed endpoint.
type fakePins struct {
	mu    sync.Mutex
	err   error
	ready tlslegacy.Ready
}

func (f *fakePins) Ready(_ context.Context, _, _, _, endpointID string) (tlslegacy.Ready, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return tlslegacy.Ready{}, f.err
	}
	r := f.ready
	r.EndpointID = endpointID
	return r, nil
}

func (f *fakePins) set(err error, fp string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
	if fp != "" {
		f.ready.Fingerprint = fp
	}
}

type fakeAudit struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
	// onStart, when set, runs once when a start event is written.
	onStart func()
}

func (f *fakeAudit) Append(_ context.Context, e audit.Event) error {
	f.mu.Lock()
	if f.err != nil {
		f.mu.Unlock()
		return f.err
	}
	f.events = append(f.events, e)
	var hook func()
	if e.Details["phase"] == "start" {
		hook, f.onStart = f.onStart, nil
	}
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	return nil
}

func (f *fakeAudit) count(phase, reason string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, e := range f.events {
		if e.Details["phase"] == phase && (reason == "" || e.Details["reason"] == reason) {
			n++
		}
	}
	return n
}

func (f *fakeAudit) last() audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.events[len(f.events)-1]
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// okUpstreams answers every request with 200.
type okUpstreams struct{}

func (okUpstreams) Open(context.Context, Session) (Upstream, error) { return okUpstreams{}, nil }

func (okUpstreams) RoundTrip(context.Context, *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
}

func (okUpstreams) DialWebSocket(context.Context, *http.Request) (*websocket.Conn, *http.Response, error) {
	return nil, nil, errors.New("no WebSocket")
}
func (okUpstreams) ResponseHeaders(*http.Request, int) []string { return nil }
func (okUpstreams) Close(string)                                {}

// fakeApp is an app session a SessionCheck reads; active counts the
// checks that marked it active.
type fakeApp struct {
	mu     sync.Mutex
	user   string
	err    error
	active int
}

func (a *fakeApp) check(_ context.Context, active bool) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if active {
		a.active++
	}
	return a.user, a.err
}

func (a *fakeApp) set(user string, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.user, a.err = user, err
}

type env struct {
	svc   *Service
	pins  *fakePins
	audit *fakeAudit
	clock *testClock
	logs  *bytes.Buffer
}

func newEnv() env {
	e := env{pins: &fakePins{ready: tlslegacy.Ready{Kind: "bmc", Address: "198.51.100.30", Port: 443,
		Fingerprint: "SHA256:one", Profile: tlslegacy.Modern}},
		audit: &fakeAudit{}, clock: &testClock{t: time.Now()}, logs: &bytes.Buffer{}}
	e.svc = New(Config{Domain: "bmc.example.com", Scheme: "https", Pins: e.pins, Audit: e.audit,
		Upstreams: okUpstreams{},
		Logger:    slog.New(slog.NewTextHandler(e.logs, nil)), Now: e.clock.now})
	return e
}

// open issues and redeems a ticket for app and returns the session.
func (e env) open(t *testing.T, app *fakeApp, appRef string) *session {
	t.Helper()
	ps, _ := e.openCookie(t, app, appRef)
	return ps
}

// openCookie is open, also returning the cookie value.
func (e env) openCookie(t *testing.T, app *fakeApp, appRef string) (*session, string) {
	t.Helper()
	raw, err := e.svc.Issue(t.Context(), TicketRequest{UserID: app.user, AppRef: appRef, WorkspaceID: "ws",
		HostID: "h", EndpointID: epID, Check: app.check})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, raw, nil)
	r.Host = u.Host
	r.Header.Set("Sec-Fetch-Site", "same-site")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	rec := httptest.NewRecorder()
	e.svc.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("redeem: %d %s", rec.Code, rec.Body)
	}
	for _, c := range rec.Result().Cookies() {
		if ps := e.svc.sessions.get(c.Value); ps != nil {
			return ps, c.Value
		}
	}
	t.Fatal("no session")
	return nil, ""
}

func (e env) alive(ps *session) bool {
	e.svc.sessions.mu.Lock()
	defer e.svc.sessions.mu.Unlock()
	return e.svc.sessions.open[ps.hash] == ps
}

// TestRecheck: every reason a running session ends, each with an end
// event.
func TestRecheck(t *testing.T) {
	t.Parallel()
	cases := []struct {
		reason string
		change func(e env, app *fakeApp)
	}{
		{endSessionEnded, func(_ env, a *fakeApp) { a.set("", ErrSessionEnded) }},
		{endSessionEnded, func(_ env, a *fakeApp) { a.set("u-other", nil) }},
		{endPasswordChange, func(_ env, a *fakeApp) { a.set("u1", ErrPasswordChange) }},
		{endForbidden, func(e env, _ *fakeApp) { e.pins.set(rbac.ErrForbidden, "") }},
		{endForbidden, func(e env, _ *fakeApp) { e.pins.set(rbac.ErrNotMember, "") }},
		{endSealed, func(e env, _ *fakeApp) { e.pins.set(vault.ErrSealed, "") }},
		{endEndpoint, func(e env, _ *fakeApp) { e.pins.set(tlslegacy.ErrNotFound, "") }},
		{endPin, func(e env, _ *fakeApp) { e.pins.set(tlslegacy.ErrPinUnconfirmed, "") }},
		{endPin, func(e env, _ *fakeApp) { e.pins.set(tlslegacy.ErrPinChanged, "") }},
		{endPin, func(e env, _ *fakeApp) { e.pins.set(nil, "SHA256:two") }},
		{endError, func(e env, _ *fakeApp) { e.pins.set(errors.New("db down"), "") }},
		{endIdle, func(e env, _ *fakeApp) { e.clock.add(sessionIdle) }},
		{endExpired, func(e env, _ *fakeApp) {
			for i := 0; i < 17; i++ {
				e.clock.add(sessionIdle - time.Minute)
				for _, ps := range e.svc.sessions.all() {
					ps.touch(e.clock.now())
				}
			}
		}},
	}
	for _, tc := range cases {
		e := newEnv()
		app := &fakeApp{user: "u1"}
		ps := e.open(t, app, "app-1")
		e.svc.recheckAll(t.Context())
		if !e.alive(ps) {
			t.Fatalf("%s: ended before the change", tc.reason)
		}
		tc.change(e, app)
		e.svc.recheckAll(t.Context())
		if e.alive(ps) {
			t.Errorf("%s: still open", tc.reason)
			continue
		}
		ev := e.audit.last()
		if ev.Details["phase"] != "end" || ev.Details["reason"] != tc.reason || ev.Details["session"] != ps.id {
			t.Errorf("%s: event %+v", tc.reason, ev)
		}
	}
}

// TestSessionLimitsAndReplace: per-user limits, a new redemption replacing
// the browser's old session, and logout and shutdown ending sessions.
func TestSessionLimitsAndReplace(t *testing.T) {
	t.Parallel()
	e := newEnv()
	app := &fakeApp{user: "u1"}
	var opened []*session
	for i := 0; i < maxSessionsPerUser; i++ {
		opened = append(opened, e.open(t, app, "app-1"))
	}
	raw, err := e.svc.Issue(t.Context(), TicketRequest{UserID: "u1", AppRef: "app-1", EndpointID: epID, Check: app.check})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, raw, nil)
	r.Host = u.Host
	r.Header.Set("Sec-Fetch-Site", "same-site")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	rec := httptest.NewRecorder()
	e.svc.ServeHTTP(rec, r)
	if rec.Code != http.StatusTooManyRequests || e.audit.last().Details["reason"] != reasonLimit {
		t.Fatalf("over the limit: %d %+v", rec.Code, e.audit.last())
	}

	// Another app session's panels survive this one's logout.
	other := e.open(t, &fakeApp{user: "u2"}, "app-2")
	e.svc.EndAppSession(t.Context(), "app-1")
	for _, ps := range opened {
		if e.alive(ps) {
			t.Fatal("logout left a session open")
		}
	}
	if !e.alive(other) {
		t.Fatal("logout ended another app session's panel")
	}
	e.svc.Close(t.Context())
	if e.alive(other) || e.audit.last().Details["reason"] != endShutdown {
		t.Fatalf("shutdown: %+v", e.audit.last())
	}
}

// TestStartNotAudited: a session whose start event cannot be written never
// takes effect (G4).
func TestStartNotAudited(t *testing.T) {
	t.Parallel()
	e := newEnv()
	app := &fakeApp{user: "u1"}
	raw, err := e.svc.Issue(t.Context(), TicketRequest{UserID: "u1", EndpointID: epID, Check: app.check})
	if err != nil {
		t.Fatal(err)
	}
	e.audit.mu.Lock()
	e.audit.err = errors.New("disk full")
	e.audit.mu.Unlock()
	u, _ := url.Parse(raw)
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, raw, nil)
	r.Host = u.Host
	r.Header.Set("Sec-Fetch-Site", "none")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	rec := httptest.NewRecorder()
	e.svc.ServeHTTP(rec, r)
	if rec.Code != http.StatusInternalServerError || len(e.svc.sessions.all()) != 0 || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("%d, %d sessions", rec.Code, len(e.svc.sessions.all()))
	}
	if strings.Contains(e.logs.String(), u.Query().Get("ticket")) {
		t.Fatal("ticket in the log")
	}
}

// TestIssueRefusals: Issue passes the pin service's refusals on and
// refuses an endpoint ID that cannot be a host label.
func TestIssueRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv()
	app := &fakeApp{user: "u1"}
	for _, want := range []error{rbac.ErrForbidden, vault.ErrSealed, tlslegacy.ErrPinUnconfirmed} {
		e.pins.set(want, "")
		if _, err := e.svc.Issue(t.Context(), TicketRequest{UserID: "u1", EndpointID: epID, Check: app.check}); !errors.Is(err, want) {
			t.Errorf("%v: %v", want, err)
		}
	}
	e.pins.set(nil, "")
	if _, err := e.svc.Issue(t.Context(), TicketRequest{UserID: "u1", EndpointID: "Not-A-UUID", Check: app.check}); !errors.Is(err, tlslegacy.ErrNotFound) {
		t.Fatalf("bad ID: %v", err)
	}
	if len(e.svc.tickets.open) != 0 {
		t.Fatal("a refused issue stored a ticket")
	}
}

// TestCookieOtherEndpoint: a cookie is used only on its own endpoint's
// host (T27), and a session past its idle limit is ended by its next
// request.
func TestCookieOtherEndpoint(t *testing.T) {
	t.Parallel()
	e := newEnv()
	ps, value := e.openCookie(t, &fakeApp{user: "u1"}, "app-1")
	get := func(endpoint string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
		r.Host = endpoint + ".bmc.example.com"
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.AddCookie(&http.Cookie{Name: CookieName, Value: value}) // #nosec G124 -- request side
		rec := httptest.NewRecorder()
		e.svc.ServeHTTP(rec, r)
		return rec
	}
	if rec := get(epID2); rec.Code != http.StatusForbidden {
		t.Fatalf("other endpoint: %d", rec.Code)
	}
	if rec := get(epID); rec.Code != http.StatusOK {
		t.Fatalf("own endpoint: %d", rec.Code)
	}
	e.clock.add(sessionIdle)
	if rec := get(epID); rec.Code != http.StatusForbidden || e.alive(ps) {
		t.Fatalf("idle: %d", rec.Code)
	}
	if ev := e.audit.last(); ev.Details["reason"] != endIdle || ev.Details["requests"] != int64(1) {
		t.Fatalf("end event %+v", ev)
	}
}

func TestGate(t *testing.T) {
	t.Parallel()
	c := &testClock{t: time.Now()}
	g := newGate(time.Minute, 4, c.now)
	if ok, _ := g.pass("a"); !ok {
		t.Fatal("first")
	}
	for i := 0; i < 3; i++ {
		if ok, _ := g.pass("a"); ok {
			t.Fatal("within the window")
		}
	}
	c.add(time.Minute)
	if ok, n := g.pass("a"); !ok || n != 3 {
		t.Fatalf("next window: %v %d", ok, n)
	}
	for _, k := range []string{"b", "c", "d", "e", "f"} {
		g.pass(k)
	}
	if len(g.entries) > 4 {
		t.Fatalf("unbounded: %d", len(g.entries))
	}
}
