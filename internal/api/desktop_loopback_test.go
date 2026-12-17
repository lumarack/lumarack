package api

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/bmc/proxy"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/desktop"
)

func redeems(st *socketTickets, v string) bool {
	_, ok := st.redeem(v, "/p", "o")
	return ok
}

// TestSocketTicketBinding: a ticket is redeemed only for the path and
// Origin it was issued for, and reports the session it belongs to; a
// refused redemption uses it up (T91).
func TestSocketTicketBinding(t *testing.T) {
	t.Parallel()
	st := newSocketTickets(time.Now)
	b := socketBinding{ref: "sess", path: "/api/x", origin: "wails://wails"}
	if ref, ok := st.redeem(st.issue(b), "/api/x", "wails://wails"); !ok || ref != "sess" {
		t.Fatalf("redeem: %q %v", ref, ok)
	}
	for name, tc := range map[string][2]string{
		"other path":   {"/api/y", "wails://wails"},
		"other origin": {"/api/x", "http://evil.example"},
		"no origin":    {"/api/x", ""},
	} {
		v := st.issue(b)
		if _, ok := st.redeem(v, tc[0], tc[1]); ok {
			t.Errorf("%s: redeemed", name)
		}
		if _, ok := st.redeem(v, "/api/x", "wails://wails"); ok {
			t.Errorf("%s: a refused ticket was not used up", name)
		}
	}
}

// TestSocketTickets: a ticket is used up by its first redemption, expires
// after 30 s, has a fixed length, and at most 32 are outstanding.
func TestSocketTickets(t *testing.T) {
	t.Parallel()
	c := &clock{t: time.Now()}
	st := newSocketTickets(c.now)
	v := st.issue(socketBinding{ref: "r", path: "/p", origin: "o"})
	if len(v) != 43 || strings.ContainsAny(v, "+/=") {
		t.Fatalf("ticket %q", v)
	}
	if !redeems(st, v) || redeems(st, v) {
		t.Fatal("a ticket is redeemed exactly once")
	}
	cleared := st.issue(socketBinding{ref: "r", path: "/p", origin: "o"})
	st.clear() // lock and logout
	if redeems(st, cleared) {
		t.Fatal("a ticket survived clear")
	}
	old := st.issue(socketBinding{ref: "r", path: "/p", origin: "o"})
	c.add(socketTicketTTL)
	if redeems(st, old) {
		t.Fatal("an expired ticket was redeemed")
	}
	for _, bad := range []string{"", "x", v + "A", strings.Repeat("A", 43)} {
		if redeems(st, bad) {
			t.Fatalf("redeemed %q", bad)
		}
	}
	for range maxSocketTickets {
		if st.issue(socketBinding{ref: "r", path: "/p", origin: "o"}) == "" {
			t.Fatal("refused under the limit")
		}
	}
	if st.issue(socketBinding{ref: "r", path: "/p", origin: "o"}) != "" {
		t.Fatal("issued over the limit")
	}
	c.add(socketTicketTTL)
	if st.issue(socketBinding{ref: "r", path: "/p", origin: "o"}) == "" {
		t.Fatal("expired tickets still count")
	}
}

// TestTakeSocketTicket: exactly one ticket subprotocol is taken, and the
// other subprotocols stay for the route.
func TestTakeSocketTicket(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in, ticket, rest string
		ok               bool
	}{
		{"lumarack.terminal.v1, lumarack.csrf.c, lumarack.desktop.abc", "abc", "lumarack.terminal.v1, lumarack.csrf.c", true},
		{"lumarack.terminal.v1", "", "lumarack.terminal.v1", false},
		{"lumarack.desktop.a, lumarack.desktop.b", "b", "", false},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://wails.localhost/", nil)
		r.Header.Set("Sec-WebSocket-Protocol", tc.in)
		v, ok := takeSocketTicket(r)
		if ok != tc.ok || (ok && v != tc.ticket) || r.Header.Get("Sec-WebSocket-Protocol") != tc.rest {
			t.Errorf("%q: %q %v, rest %q", tc.in, v, ok, r.Header.Get("Sec-WebSocket-Protocol"))
		}
	}
}

// desktopTerminal serves the terminal harness's API in desktop mode, as
// the operator: in process, and on a loopback listener.
type desktopTerminal struct {
	terminalHarness
	s      *Server
	addr   string
	token  string // the local session: the operator's, or root's
	origin string // the app origin
}

func newDesktopTerminal(t *testing.T, asRoot bool) desktopTerminal {
	t.Helper()
	th := newTerminalHarness(t)
	token := th.ops
	if asRoot {
		token = th.root
	}
	return newDesktopTerminalAs(t, th, token)
}

// newDesktopTerminalAs serves th's API in desktop mode with token as the
// local session.
func newDesktopTerminalAs(t *testing.T, th terminalHarness, token string, tweak ...func(*Config)) desktopTerminal {
	t.Helper()
	return newDesktopTerminalOn(t, th, token, "tcp4", "127.0.0.1:0", tweak...)
}

// newDesktopTerminalOn is newDesktopTerminalAs with the loopback listener on
// network and laddr; it skips the test where the address cannot be bound.
func newDesktopTerminalOn(t *testing.T, th terminalHarness, token, network, laddr string, tweak ...func(*Config)) desktopTerminal {
	t.Helper()
	cfg := *th.cfg
	for _, f := range tweak {
		f(&cfg)
	}
	cfg.Desktop = &fakeDesktop{setUp: true, token: token}
	cfg.Forwards = th.ssh
	cfg.forwardCheckInterval = 20 * time.Millisecond
	cfg.DesktopListen = func(ctx context.Context, port int) (net.Listener, error) {
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil && port != 0 {
			return nil, desktop.ErrPortInUse
		}
		return ln, err
	}
	s := NewServer(cfg)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), network, laddr)
	if err != nil {
		t.Skipf("cannot listen on %s %s: %v", network, laddr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	for s.loopback.Load() == nil { // Serve records the address first
		time.Sleep(time.Millisecond)
	}
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	origin := "http://" + DesktopHost
	if cfg.DesktopOrigin != "" {
		origin = cfg.DesktopOrigin
	}
	return desktopTerminal{terminalHarness: th, s: s, addr: ln.Addr().String(), token: token, origin: origin}
}

// ticket asks for a socket ticket for path in process, as the page does.
func (dt desktopTerminal) ticket(t *testing.T, path string) string {
	t.Helper()
	return dt.ticketAs(t, path, dt.origin, http.StatusOK).Ticket
}

// ticketAs asks as the page with origin and expects status.
func (dt desktopTerminal) ticketAs(t *testing.T, path, origin string, status int) socketTicketJSON {
	t.Helper()
	path, _, _ = strings.Cut(path, "?") // the ticket is for the path; the query is not bound
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, dt.origin+"/api/desktop/socket-ticket",
		strings.NewReader(`{"path":"`+path+`"}`))
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(CSRFHeader, csrfToken(dt.token))
	rec := httptest.NewRecorder()
	dt.s.Handler().ServeHTTP(rec, r)
	if rec.Code != status {
		t.Fatalf("socket ticket: %d %s", rec.Code, rec.Body)
	}
	if status != http.StatusOK {
		return socketTicketJSON{}
	}
	return decodeInto[socketTicketJSON](t, rec.Body.Bytes())
}

// dial upgrades on the loopback listener with host as the URL's host, as
// the WebView does for ws://wails.localhost/ through its mapping.
func (dt desktopTerminal) dial(t *testing.T, host, origin, path string, protocols ...string) (*websocket.Conn, int) {
	t.Helper()
	hdr := http.Header{}
	if origin != "" {
		hdr.Set("Origin", origin)
	}
	return dt.dialWith(t, host, hdr, path, protocols...)
}

func (dt desktopTerminal) dialWith(t *testing.T, host string, hdr http.Header, path string, protocols ...string) (*websocket.Conn, int) {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", dt.addr)
	}}}
	c, resp, err := websocket.Dial(t.Context(), "ws://"+host+path, &websocket.DialOptions{HTTPClient: client,
		HTTPHeader: hdr, Subprotocols: protocols})
	status := 0
	if resp != nil {
		status = resp.StatusCode
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	if err != nil {
		return nil, status
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	return c, status
}

func (dt desktopTerminal) protocols(ticket string) []string {
	p := []string{terminalProtocol, csrfProtocolPrefix + csrfToken(dt.token)}
	if ticket != "" {
		p = append(p, socketTicketProtocol+ticket)
	}
	return p
}

// TestDesktopLoopbackTerminal: a terminal opens over the loopback listener
// with a socket ticket, and the server selects only the terminal protocol.
func TestDesktopLoopbackTerminal(t *testing.T) {
	t.Parallel()
	dt := newDesktopTerminal(t, false)
	origin := "http://" + DesktopHost
	path := dt.path(dt.a.ID, dt.host.ID, dt.ep.ID)
	c, status := dt.dial(t, DesktopHost, origin, path, dt.protocols(dt.ticket(t, path))...)
	if c == nil {
		t.Fatalf("upgrade refused: %d", status)
	}
	if c.Subprotocol() != terminalProtocol {
		t.Fatalf("subprotocol %q", c.Subprotocol())
	}
	if typ, b := read(t, c); typ != websocket.MessageText || string(b) != `{"type":"connected"}` {
		t.Fatalf("first message %v %s", typ, b)
	}
	typeIn(t, c, "hi\n")
	if _, b := read(t, c); string(b) != "echo: hi\r\n" {
		t.Fatalf("echo %q", b)
	}
}

// TestDesktopLoopbackRefusals: the loopback listener refuses an upgrade
// without a ticket, with a used ticket, on another host, to a route that is
// not a WebSocket route, and a plain request; a foreign Origin still fails
// the route's own check. None of them reaches the device.
func TestDesktopLoopbackRefusals(t *testing.T) {
	t.Parallel()
	dt := newDesktopTerminal(t, false)
	origin := "http://" + DesktopHost
	path := dt.path(dt.a.ID, dt.host.ID, dt.ep.ID)

	used := dt.ticket(t, path)
	first, _ := dt.dial(t, DesktopHost, origin, path, dt.protocols(used)...)
	if first == nil {
		t.Fatal("first use refused")
	}
	if _, b := read(t, first); string(b) != `{"type":"connected"}` { // it reached the device
		t.Fatalf("first message %s", b)
	}
	for name, tc := range map[string]struct {
		host, origin, path string
		protocols          []string
		want               int
	}{
		"no ticket":      {DesktopHost, origin, path, dt.protocols(""), http.StatusForbidden},
		"used ticket":    {DesktopHost, origin, path, dt.protocols(used), http.StatusForbidden},
		"wrong ticket":   {DesktopHost, origin, path, dt.protocols(strings.Repeat("A", 43)), http.StatusForbidden},
		"two tickets":    {DesktopHost, origin, path, append(dt.protocols(dt.ticket(t, path)), socketTicketProtocol+dt.ticket(t, path)), http.StatusForbidden},
		"foreign origin": {DesktopHost, "http://evil.example", path, dt.protocols(dt.ticket(t, path)), http.StatusForbidden},
		"loopback host":  {dt.addr, origin, path, dt.protocols(dt.ticket(t, path)), http.StatusMisdirectedRequest},
		"rebound host":   {"evil.example", origin, path, dt.protocols(dt.ticket(t, path)), http.StatusMisdirectedRequest},
		"host with port": {DesktopHost + ":80", origin, path, dt.protocols(dt.ticket(t, path)), http.StatusMisdirectedRequest},
		"not ws route":   {DesktopHost, origin, "/api/session", dt.protocols(dt.ticket(t, path)), http.StatusNotFound},
	} {
		if c, status := dt.dial(t, tc.host, tc.origin, tc.path, tc.protocols...); c != nil || status != tc.want {
			t.Errorf("%s: connected %v, status %d, want %d", name, c != nil, status, tc.want)
		}
	}

	// A plain request on the app side: nothing but upgrades.
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", dt.addr)
	}}}
	for _, p := range []string{"/", "/api/session", path} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+DesktopHost+p, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, resp.StatusCode)
		}
	}
	if conns, _ := dt.shell.state(); conns != 1 {
		t.Fatalf("device saw %d connections, want only the first", conns)
	}
}

// TestDesktopLockEndsTerminals: Lock ends the session's terminals at
// once, before their next recheck.
func TestDesktopLockEndsTerminals(t *testing.T) {
	t.Parallel()
	dt := newDesktopTerminal(t, true) // root: an instance admin may lock
	c, _ := dt.dial(t, DesktopHost, "http://"+DesktopHost, dt.path(dt.a.ID, dt.host.ID, dt.ep.ID), dt.protocols(dt.ticket(t, dt.path(dt.a.ID, dt.host.ID, dt.ep.ID)))...)
	if c == nil {
		t.Fatal("upgrade refused")
	}
	read(t, c)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+DesktopHost+"/api/desktop/lock", strings.NewReader("{}"))
	r.Header.Set("Origin", "http://"+DesktopHost)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(CSRFHeader, csrfToken(dt.token))
	rec := httptest.NewRecorder()
	dt.s.Handler().ServeHTTP(rec, r)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("lock: %d %s", rec.Code, rec.Body)
	}
	if _, reason := closed(t, c); reason != string(sshx.EndSessionEnded) {
		t.Fatalf("close reason %q", reason)
	}
}

// TestDesktopBMCPanel: in desktop mode the ticket route opens the redeem
// URL in the browser and answers no URL; the proxy host is served on the
// loopback listener only, never in process.
func TestDesktopBMCPanel(t *testing.T) {
	t.Parallel()
	var saved *Config
	var svc *proxy.Service
	c := &clock{t: time.Now()}
	hh := newTLSPinHarnessWith(t, func(cfg *Config, pins *tlslegacy.PinService, log *audit.Log) {
		svc = proxy.New(proxy.Config{Domain: testBMCDomain, Scheme: "http", Pins: pins, Audit: log,
			Logger: cfg.Logger, Now: c.now, ClientIP: ClientAddr, Upstreams: okUpstreams{}})
		cfg.BMC = svc
		saved = cfg
	})
	bh := bmcHarness{tlsPinHarness: hh, proxy: svc, clock: c}
	bh.pin(t)

	cfg := *saved
	cfg.Desktop = &fakeDesktop{setUp: true, token: bh.ops}
	var mu sync.Mutex
	var opened []string
	cfg.DesktopOpen = func(u string) error {
		mu.Lock()
		defer mu.Unlock()
		opened = append(opened, u)
		return nil
	}
	s := NewServer(cfg)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		"http://"+DesktopHost+bh.ticketPath(bh.a.ID, bh.host.ID, bh.ep.ID), strings.NewReader("{}"))
	r.Header.Set("Origin", "http://"+DesktopHost)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(CSRFHeader, csrfToken(bh.ops))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, r)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"opened":true}` || len(opened) != 1 {
		t.Fatalf("ticket: %d %s, opened %v", rec.Code, rec.Body, opened)
	}
	u, err := url.Parse(opened[0])
	if err != nil || u.Hostname() != bh.ep.ID+"."+testBMCDomain {
		t.Fatalf("opened %q", opened[0])
	}

	// In process, a BMC host is misdirected, and the ticket stays unused.
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, nav(u, "none"))
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("in process: %d", rec.Code)
	}
	// On the loopback listener the default browser redeems it.
	rec = httptest.NewRecorder()
	s.srv.Handler.ServeHTTP(rec, nav(u, "none"))
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == proxy.CookieName {
			cookie = c
		}
	}
	if rec.Code != http.StatusOK || cookie == nil {
		t.Fatalf("redeem: %d %v", rec.Code, rec.Result().Cookies())
	}

	// Without an opener the desktop has no panel to offer.
	cfg.DesktopOpen = nil
	rec = httptest.NewRecorder()
	r = r.Clone(t.Context())
	r.Body = http.NoBody
	NewServer(cfg).Handler().ServeHTTP(rec, r)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no opener: %d", rec.Code)
	}
}

// newDirectDesktopTerminal serves the desktop as on macOS and Linux:
// WebKit's app origin and sockets opened directly on 127.0.0.1.
func newDirectDesktopTerminal(t *testing.T) desktopTerminal {
	t.Helper()
	th := newTerminalHarness(t)
	return newDesktopTerminalAs(t, th, th.ops, func(c *Config) {
		c.DesktopOrigin = "wails://wails"
		c.DesktopDirectSockets = true
	})
}

// TestDesktopDirectTerminal: on macOS and Linux the page opens the terminal
// on ws://127.0.0.1:<port> from the app origin. The upgrade is cross-site,
// and it goes through only with a ticket bound to this session, this path
// and the app's exact Origin. Nothing else is relaxed: the default
// browser's Origin, a ticket for another route or session, no ticket, the
// Windows host name and a rebound name all fail, and 127.0.0.1 is not an
// app host (T91).
func TestDesktopDirectTerminal(t *testing.T) {
	t.Parallel()
	dt := newDirectDesktopTerminal(t)
	path := dt.path(dt.a.ID, dt.host.ID, dt.ep.ID)
	const appOrigin = "wails://wails"
	hdr := func(origin string) http.Header {
		h := http.Header{}
		h.Set("Origin", origin)
		h.Set("Sec-Fetch-Site", "cross-site")
		h.Set("Sec-Fetch-Mode", "websocket")
		return h
	}

	got := dt.ticketAs(t, path, appOrigin, http.StatusOK)
	if got.Base != "ws://"+dt.addr {
		t.Fatalf("base %q, want ws://%s", got.Base, dt.addr)
	}
	c, status := dt.dialWith(t, dt.addr, hdr(appOrigin), path, dt.protocols(got.Ticket)...)
	if c == nil {
		t.Fatalf("upgrade refused: %d", status)
	}
	if typ, b := read(t, c); typ != websocket.MessageText || string(b) != `{"type":"connected"}` {
		t.Fatalf("first message %v %s", typ, b)
	}

	other := "/api/workspaces/" + dt.a.ID + "/hosts/" + dt.host.ID + "/endpoints/" + dt.ep.ID + "/terminal/attach"
	foreignRef := dt.s.tickets.issue(socketBinding{ref: sessionRef("someone-else"), path: dt.path0(path), origin: appOrigin})
	for name, tc := range map[string]struct {
		host      string
		origin    string
		ticket    string
		wantState int
	}{
		"browser origin":    {dt.addr, "http://evil.example", dt.ticket(t, path), http.StatusForbidden},
		"no origin":         {dt.addr, "", dt.ticket(t, path), http.StatusForbidden},
		"no ticket":         {dt.addr, appOrigin, "", http.StatusForbidden},
		"ticket other path": {dt.addr, appOrigin, dt.ticket(t, other), http.StatusForbidden},
		"other session":     {dt.addr, appOrigin, foreignRef, http.StatusForbidden},
		"windows host":      {DesktopHost, appOrigin, dt.ticket(t, path), http.StatusMisdirectedRequest},
		"rebound name":      {"evil.example:" + portOf(dt.addr), appOrigin, dt.ticket(t, path), http.StatusMisdirectedRequest},
		"wrong port":        {"127.0.0.1:1", appOrigin, dt.ticket(t, path), http.StatusMisdirectedRequest},
		"localhost name":    {"localhost:" + portOf(dt.addr), appOrigin, dt.ticket(t, path), http.StatusMisdirectedRequest},
	} {
		h := hdr(tc.origin)
		if tc.origin == "" {
			h.Del("Origin")
		}
		var protocols []string
		if tc.ticket == "" {
			protocols = dt.protocols("")
		} else {
			protocols = dt.protocols(tc.ticket)
		}
		if c, status := dt.dialWith(t, tc.host, h, path, protocols...); c != nil || status != tc.wantState {
			t.Errorf("%s: connected %v, status %d, want %d", name, c != nil, status, tc.wantState)
		}
	}
	// A cross-site request that is not a ticketed upgrade stays refused by
	// the in-process chain's guard.
	if conns, _ := dt.shell.state(); conns != 1 {
		t.Fatalf("device saw %d connections, want only the first", conns)
	}
}

// TestDesktopDirectTerminalIPv6: a connection that arrives on [::1] is
// refused in direct mode, whatever Host it names: the app side answers only
// the listener's own 127.0.0.1:<port>, so the page's ticketed upgrade cannot
// be steered to another loopback address or name (T91; deferred from
// T10.4a2-linux).
func TestDesktopDirectTerminalIPv6(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	dt := newDesktopTerminalOn(t, th, th.ops, "tcp6", "[::1]:0", func(c *Config) {
		c.DesktopOrigin = "wails://wails"
		c.DesktopDirectSockets = true
	})
	path := dt.path(dt.a.ID, dt.host.ID, dt.ep.ID)
	hdr := http.Header{}
	hdr.Set("Origin", "wails://wails")
	hdr.Set("Sec-Fetch-Site", "cross-site")
	port := portOf(dt.addr)
	for _, host := range []string{"[::1]:" + port, "127.0.0.1:" + port, "localhost:" + port, DesktopHost} {
		ticket := dt.ticket(t, path)
		if c, status := dt.dialWith(t, host, hdr, path, dt.protocols(ticket)...); c != nil || status != http.StatusMisdirectedRequest {
			t.Errorf("Host %s over [::1]: connected %v, status %d, want %d", host, c != nil, status, http.StatusMisdirectedRequest)
		}
	}
	if conns, _ := dt.shell.state(); conns != 0 {
		t.Fatalf("device saw %d connections over [::1]", conns)
	}
}

// TestDesktopDirectTicketRequests: tickets are issued only to the app
// origin and only for a declared WebSocket route.
func TestDesktopDirectTicketRequests(t *testing.T) {
	t.Parallel()
	dt := newDirectDesktopTerminal(t)
	path := dt.path(dt.a.ID, dt.host.ID, dt.ep.ID)
	dt.ticketAs(t, path, "http://"+DesktopHost, http.StatusForbidden)      // the Windows origin is not this app's
	dt.ticketAs(t, path, "http://evil.example", http.StatusForbidden)      // the Origin guard
	dt.ticketAs(t, "/api/session", "wails://wails", http.StatusBadRequest) // not a WebSocket route
	dt.ticketAs(t, "/other", "wails://wails", http.StatusBadRequest)
	dt.ticketAs(t, "", "wails://wails", http.StatusBadRequest)
}

// TestDesktopOriginConfig: a malformed DesktopOrigin accepts no Origin.
func TestDesktopOriginConfig(t *testing.T) {
	t.Parallel()
	for in, want := range map[string][2]string{
		"wails://wails":          {"wails", "wails"},
		"http://wails.localhost": {"http", "wails.localhost"},
		"wails://wails/":         {"", ""},
		"wails://wails/x":        {"", ""},
		"wails://u@wails":        {"", ""},
		"wails://wails?x":        {"", ""},
		"wails://wails#x":        {"", ""},
		"wails:wails":            {"", ""},
		"wails://":               {"", ""},
		"":                       {"", ""},
		"//wails":                {"", ""},
		"http://127.0.0.1:1234":  {"", ""},
		"wails://127.0.0.1":      {"", ""},
		"wails://[::1]":          {"", ""},
		"wails://localhost":      {"", ""},
		"wails://app.localhost":  {"", ""},
		"wails://wails:80":       {"", ""},
		"wails://WAILS":          {"", ""},
		"wails://*":              {"", ""},
		"wails://-a":             {"", ""},
	} {
		if s, h := parseDesktopOrigin(in); s != want[0] || h != want[1] {
			t.Errorf("%q: %q %q", in, s, h)
		}
	}
}

func portOf(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

// path0 is path without its query.
func (dt desktopTerminal) path0(p string) string {
	p, _, _ = strings.Cut(p, "?")
	return p
}
