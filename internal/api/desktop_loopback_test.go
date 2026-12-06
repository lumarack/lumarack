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

// TestSocketTickets: a ticket is used up by its first redemption, expires
// after 30 s, has a fixed length, and at most 32 are outstanding.
func TestSocketTickets(t *testing.T) {
	t.Parallel()
	c := &clock{t: time.Now()}
	st := newSocketTickets(c.now)
	v := st.issue()
	if len(v) != 43 || strings.ContainsAny(v, "+/=") {
		t.Fatalf("ticket %q", v)
	}
	if !st.redeem(v) || st.redeem(v) {
		t.Fatal("a ticket is redeemed exactly once")
	}
	cleared := st.issue()
	st.clear() // lock and logout
	if st.redeem(cleared) {
		t.Fatal("a ticket survived clear")
	}
	old := st.issue()
	c.add(socketTicketTTL)
	if st.redeem(old) {
		t.Fatal("an expired ticket was redeemed")
	}
	for _, bad := range []string{"", "x", v + "A", strings.Repeat("A", 43)} {
		if st.redeem(bad) {
			t.Fatalf("redeemed %q", bad)
		}
	}
	for range maxSocketTickets {
		if st.issue() == "" {
			t.Fatal("refused under the limit")
		}
	}
	if st.issue() != "" {
		t.Fatal("issued over the limit")
	}
	c.add(socketTicketTTL)
	if st.issue() == "" {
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
	s     *Server
	addr  string
	token string // the local session: the operator's, or root's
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
func newDesktopTerminalAs(t *testing.T, th terminalHarness, token string) desktopTerminal {
	t.Helper()
	cfg := *th.cfg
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
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return desktopTerminal{terminalHarness: th, s: s, addr: ln.Addr().String(), token: token}
}

// ticket asks for a socket ticket in process, as the page does.
func (dt desktopTerminal) ticket(t *testing.T) string {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+DesktopHost+"/api/desktop/socket-ticket",
		strings.NewReader("{}"))
	r.Header.Set("Origin", "http://"+DesktopHost)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(CSRFHeader, csrfToken(dt.token))
	rec := httptest.NewRecorder()
	dt.s.Handler().ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("socket ticket: %d %s", rec.Code, rec.Body)
	}
	return decodeInto[socketTicketJSON](t, rec.Body.Bytes()).Ticket
}

// dial upgrades on the loopback listener with host as the URL's host, as
// the WebView does for ws://wails.localhost/ through its mapping.
func (dt desktopTerminal) dial(t *testing.T, host, origin, path string, protocols ...string) (*websocket.Conn, int) {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", dt.addr)
	}}}
	hdr := http.Header{}
	if origin != "" {
		hdr.Set("Origin", origin)
	}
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
	c, status := dt.dial(t, DesktopHost, origin, path, dt.protocols(dt.ticket(t))...)
	if c == nil {
		t.Fatalf("upgrade refused: %d", status)
	}
	if c.Subprotocol() != terminalProtocol {
		t.Fatalf("subprotocol %q", c.Subprotocol())
	}
	if typ, b := read(t, c); typ != websocket.MessageText || string(b) != `{"type":"connected"}` {
		t.Fatalf("first message %v %s", typ, b)
	}
	send(t, c, websocket.MessageBinary, "hi\n")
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

	used := dt.ticket(t)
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
		"two tickets":    {DesktopHost, origin, path, append(dt.protocols(dt.ticket(t)), socketTicketProtocol+dt.ticket(t)), http.StatusForbidden},
		"foreign origin": {DesktopHost, "http://evil.example", path, dt.protocols(dt.ticket(t)), http.StatusForbidden},
		"loopback host":  {dt.addr, origin, path, dt.protocols(dt.ticket(t)), http.StatusMisdirectedRequest},
		"rebound host":   {"evil.example", origin, path, dt.protocols(dt.ticket(t)), http.StatusMisdirectedRequest},
		"host with port": {DesktopHost + ":80", origin, path, dt.protocols(dt.ticket(t)), http.StatusMisdirectedRequest},
		"not ws route":   {DesktopHost, origin, "/api/session", dt.protocols(dt.ticket(t)), http.StatusNotFound},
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
	c, _ := dt.dial(t, DesktopHost, "http://"+DesktopHost, dt.path(dt.a.ID, dt.host.ID, dt.ep.ID), dt.protocols(dt.ticket(t))...)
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
