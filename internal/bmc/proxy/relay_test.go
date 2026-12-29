package proxy

import (
	"context"
	"crypto/sha1" // #nosec G505 -- the WebSocket accept key (RFC 6455), not a security use
	"crypto/tls"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// echoBMC accepts a WebSocket, choosing from protocols, and echoes every
// message with its type.
func echoBMC(protocols ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: protocols,
			InsecureSkipVerify: true, CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		c.SetReadLimit(8 << 20)
		ctx := context.Background()
		for {
			typ, b, err := c.Read(ctx)
			if err != nil {
				return
			}
			if string(b) == "big" {
				b = make([]byte, maxRelayMessage+1)
			}
			if err := c.Write(ctx, typ, b); err != nil {
				return
			}
		}
	}
}

// rawUpgradeBMC answers the upgrade itself with protocol, which the
// browser may not have offered.
func rawUpgradeBMC(protocol string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) // #nosec G401 -- RFC 6455
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		// The test BMC runs over an unbuffered net.Pipe: a TLS close would
		// block writing its close_notify while the proxy, closing the
		// refused upgrade at the same moment, blocks writing its own. Drop
		// the transport instead, as a BMC that hangs up does.
		raw := c
		if tc, ok := c.(*tls.Conn); ok {
			raw = tc.NetConn()
		}
		defer func() { _ = raw.Close() }()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
			"Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n" +
			"Sec-WebSocket-Protocol: " + protocol + "\r\n\r\n")
		_ = rw.Flush()
	}
}

// proxyServer serves the proxy over a real listener, which WebSockets
// need.
func (e *bmcEnv) proxyServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(e.svc)
	t.Cleanup(srv.Close)
	return srv
}

// wsDial opens a WebSocket from the panel's page: its Origin, same-origin
// fetch metadata and the cookie; mod may change the headers.
func (e *bmcEnv) wsDial(t *testing.T, srv *httptest.Server, cookie, path string, mod func(http.Header),
	protocols ...string) (*websocket.Conn, int, error) {
	t.Helper()
	host := e.ep.ID + ".bmc.example.com"
	h := http.Header{}
	h.Set("Origin", "https://"+host)
	h.Set("Sec-Fetch-Site", "same-origin")
	if cookie != "" {
		h.Set("Cookie", CookieName+"="+cookie)
	}
	if mod != nil {
		mod(h)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, resp, err := websocket.Dial(ctx, "ws://"+srv.Listener.Addr().String()+path, &websocket.DialOptions{
		Host: host, HTTPHeader: h, Subprotocols: protocols, CompressionMode: websocket.CompressionDisabled})
	status := 0
	if resp != nil {
		status = resp.StatusCode
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	if c != nil {
		t.Cleanup(func() { _ = c.CloseNow() })
		c.SetReadLimit(8 << 20)
	}
	return c, status, err
}

// relayEnds waits for n relay end events and returns them.
func (e *bmcEnv) relayEnds(t *testing.T, n int) []map[string]any {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		var ends []map[string]any
		for _, ev := range e.events(t, ActionRelay) {
			if ev["phase"] == "end" {
				ends = append(ends, ev)
			}
		}
		if len(ends) >= n {
			return ends
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d relay end events, want %d", len(ends), n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// closeCode reads from c until it closes and returns the close code.
func closeCode(t *testing.T, c *websocket.Conn) websocket.StatusCode {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for {
		if _, _, err := c.Read(ctx); err != nil {
			return websocket.CloseStatus(err)
		}
	}
}

// TestRelayEcho: messages pass both ways with their types, the BMC gets a
// rebuilt upgrade, the browser gets the protocol the BMC chose, and the
// relay is audited without its URL, protocol or content (G7, T28).
func TestRelayEcho(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	e.serve(echoBMC("kvm.v2"))
	ps, cookie := e.open(t)
	srv := e.proxyServer(t)
	c, _, err := e.wsDial(t, srv, cookie, "/console/ws?token=secret-q", func(h http.Header) {
		h.Set("Authorization", "Bearer app")
		h.Add("Cookie", "__Host-lumarack_session=app")
	}, "kvm.v1", "kvm.v2")
	if err != nil {
		t.Fatal(err)
	}
	if c.Subprotocol() != "kvm.v2" {
		t.Fatalf("protocol %q", c.Subprotocol())
	}
	ctx := t.Context()
	for _, m := range []struct {
		typ websocket.MessageType
		b   string
	}{{websocket.MessageText, "hello"}, {websocket.MessageBinary, "\x00\x01\x02"}} {
		if err := c.Write(ctx, m.typ, []byte(m.b)); err != nil {
			t.Fatal(err)
		}
		typ, b, err := c.Read(ctx)
		if err != nil || typ != m.typ || string(b) != m.b {
			t.Fatalf("echo %v %q %v", typ, b, err)
		}
	}
	up := e.requests()[0]
	if up.Host != bmcAddr || up.URL.RequestURI() != "/console/ws?token=secret-q" ||
		up.Header.Get("Origin") != "https://"+bmcAddr || up.Header.Get("Cookie") != "" ||
		up.Header.Get("Authorization") != "" || up.Header.Get("Sec-WebSocket-Extensions") != "" ||
		up.Header.Get("Sec-Fetch-Site") != "" {
		t.Fatalf("upgrade at the BMC: %s %v", up.Host, up.Header)
	}
	_ = c.Close(websocket.StatusNormalClosure, "")
	end := e.relayEnds(t, 1)[0]
	if end["reason"] != relayClientClosed || end["session"] != ps.id || end["relay"] == "" ||
		end["messages_up"] != float64(2) || end["messages_down"] != float64(2) ||
		end["bytes_up"] != float64(8) || end["bytes_down"] != float64(8) {
		t.Fatalf("end event %v", end)
	}
	for _, ev := range e.events(t, ActionRelay) {
		for k, v := range ev {
			if s, ok := v.(string); ok && (strings.Contains(s, "console") || strings.Contains(s, "kvm") ||
				strings.Contains(s, "hello")) {
				t.Fatalf("event holds %s=%q", k, s)
			}
		}
	}
	e.svc.end(ctx, ps, endLogout)
	ev := e.events(t, ActionProxy)
	if last := ev[len(ev)-1]; last["relays"] != float64(1) {
		t.Fatalf("session end %v", last)
	}
}

// TestRelayRefused: an upgrade from another origin or host, without the
// session, or that the BMC does not answer as a WebSocket with an offered
// protocol never reaches the browser as a relay (T25, T27).
func TestRelayRefused(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	_, cookie := e.open(t)
	srv := e.proxyServer(t)
	other := "01900000-0000-7000-8000-0000000000ff"
	for _, tc := range []struct {
		name      string
		bmc       http.HandlerFunc
		cookie    string
		mod       func(http.Header)
		protocols []string
		status    int
		reached   bool
	}{
		{name: "foreign origin", cookie: cookie, status: http.StatusForbidden,
			mod: func(h http.Header) { h.Set("Origin", "https://"+other+".bmc.example.com") }},
		{name: "app origin", cookie: cookie, status: http.StatusForbidden,
			mod: func(h http.Header) { h.Set("Origin", "https://app.example.com") }},
		{name: "two origins", cookie: cookie, status: http.StatusForbidden,
			mod: func(h http.Header) { h.Add("Origin", h.Get("Origin")) }},
		{name: "no origin", cookie: cookie, status: http.StatusForbidden,
			mod: func(h http.Header) { h.Del("Origin") }},
		{name: "same-site", cookie: cookie, status: http.StatusForbidden,
			mod: func(h http.Header) { h.Set("Sec-Fetch-Site", "same-site") }},
		{name: "none", cookie: cookie, status: http.StatusForbidden,
			mod: func(h http.Header) { h.Set("Sec-Fetch-Site", "none") }},
		{name: "no session", status: http.StatusForbidden},
		{name: "unknown cookie", cookie: strings.Repeat("A", len(cookie)), status: http.StatusForbidden},
		{name: "bad protocol list", cookie: cookie, status: http.StatusBadRequest,
			mod: func(h http.Header) { h.Set("Sec-WebSocket-Protocol", "a b") }},
		{name: "reserved path", cookie: cookie, status: http.StatusNotFound},
		{name: "not 101", cookie: cookie, status: http.StatusBadGateway, reached: true,
			bmc: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }},
		{name: "protocol nobody offered", cookie: cookie, status: http.StatusBadGateway, reached: true,
			bmc: rawUpgradeBMC("evil"), protocols: []string{"kvm"}},
		{name: "protocol in another case", cookie: cookie, status: http.StatusBadGateway, reached: true,
			bmc: rawUpgradeBMC("KVM"), protocols: []string{"kvm"}},
	} {
		before := len(e.requests())
		if tc.bmc != nil {
			e.serve(tc.bmc)
		}
		path := "/ws"
		if tc.name == "reserved path" {
			path = "/.lumarack/ws"
		}
		c, status, err := e.wsDial(t, srv, tc.cookie, path, tc.mod, tc.protocols...)
		if err == nil {
			_ = c.CloseNow()
			t.Errorf("%s: relay opened", tc.name)
			continue
		}
		if status != tc.status {
			t.Errorf("%s: %d %v", tc.name, status, err)
		}
		if reached := len(e.requests()) > before; reached != tc.reached {
			t.Errorf("%s: BMC reached %v", tc.name, reached)
		}
	}

	// A non-WebSocket upgrade is not passed.
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/", nil)
	r.Host = e.ep.ID + ".bmc.example.com"
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "h2c")
	r.Header.Set("Origin", "https://"+r.Host)
	r.AddCookie(&http.Cookie{Name: CookieName, Value: cookie}) // #nosec G124 -- request side
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("h2c upgrade: %d", resp.StatusCode)
	}
	if ev := e.events(t, ActionRelay); len(ev) != 0 {
		t.Fatalf("refusals wrote relay events %v", ev)
	}
}

// A BMC that never answers the upgrade is given up. On its own, so that the
// short bound does not cut off the cases above on a busy machine.
func TestRelaySilentBMC(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	e.svc.bounds.handshake = 300 * time.Millisecond
	_, cookie := e.open(t)
	srv := e.proxyServer(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	e.serve(func(http.ResponseWriter, *http.Request) { <-release })
	c, status, err := e.wsDial(t, srv, cookie, "/ws", nil)
	if err == nil {
		_ = c.CloseNow()
		t.Fatal("relay opened")
	}
	if status != http.StatusGatewayTimeout {
		t.Errorf("%d %v", status, err)
	}
}

// TestRelayCookieOtherHost: a cookie for endpoint A on host B, with B's
// own Origin, opens nothing (T27).
func TestRelayCookieOtherHost(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	_, cookie := e.open(t)
	srv := e.proxyServer(t)
	other := "01900000-0000-7000-8000-0000000000ff.bmc.example.com"
	h := http.Header{}
	h.Set("Origin", "https://"+other)
	h.Set("Cookie", CookieName+"="+cookie)
	_, resp, err := websocket.Dial(t.Context(), "ws://"+srv.Listener.Addr().String()+"/ws",
		&websocket.DialOptions{Host: other, HTTPHeader: h})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden || len(e.requests()) != 0 {
		t.Fatalf("cookie on another host: %v %v", resp, err)
	}
}

// TestRelayBounds: an oversized message from either side, an idle relay
// and a relay over the endpoint's limit are closed with constant codes
// (T30).
func TestRelayBounds(t *testing.T) {
	t.Parallel()
	t.Run("too large", func(t *testing.T) {
		t.Parallel()
		e := newBMCEnv(t)
		e.serve(echoBMC())
		_, cookie := e.open(t)
		srv := e.proxyServer(t)
		c, _, err := e.wsDial(t, srv, cookie, "/ws", nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Write(t.Context(), websocket.MessageBinary, make([]byte, maxRelayMessage+1))
		if code := closeCode(t, c); code != websocket.StatusMessageTooBig {
			t.Fatalf("browser side: %v", code)
		}
		c, _, err = e.wsDial(t, srv, cookie, "/ws", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Write(t.Context(), websocket.MessageText, []byte("big")); err != nil {
			t.Fatal(err)
		}
		if code := closeCode(t, c); code != websocket.StatusMessageTooBig {
			t.Fatalf("BMC side: %v", code)
		}
		for _, end := range e.relayEnds(t, 2) {
			if end["reason"] != relayTooLarge {
				t.Fatalf("end %v", end)
			}
		}
	})
	t.Run("idle", func(t *testing.T) {
		t.Parallel()
		e := newBMCEnv(t)
		e.svc.bounds.relayIdle = 300 * time.Millisecond
		e.svc.bounds.ping = 50 * time.Millisecond
		e.serve(echoBMC())
		_, cookie := e.open(t)
		c, _, err := e.wsDial(t, e.proxyServer(t), cookie, "/ws", nil)
		if err != nil {
			t.Fatal(err)
		}
		if code := closeCode(t, c); code != websocket.StatusGoingAway {
			t.Fatalf("idle: %v", code)
		}
		if end := e.relayEnds(t, 1)[0]; end["reason"] != relayIdle {
			t.Fatalf("end %v", end)
		}
	})
	t.Run("endpoint limit", func(t *testing.T) {
		t.Parallel()
		e := newBMCEnv(t)
		e.serve(echoBMC())
		_, cookie := e.open(t)
		srv := e.proxyServer(t)
		for range maxRelaysEndpoint {
			if _, _, err := e.wsDial(t, srv, cookie, "/ws", nil); err != nil {
				t.Fatal(err)
			}
		}
		c, _, err := e.wsDial(t, srv, cookie, "/ws", nil)
		if err != nil {
			t.Fatal(err)
		}
		if code := closeCode(t, c); code != closeLimit {
			t.Fatalf("over the limit: %v", code)
		}
	})
}

// TestRelayCaps: relays per endpoint (shared by users), session and
// user.
func TestRelayCaps(t *testing.T) {
	t.Parallel()
	mk := func(user, endpoint string) *session { return &session{userID: user, endpoint: endpoint} }
	ss := newSessions(time.Now)
	a := mk("u1", "e1")
	for range maxRelaysEndpoint {
		if !ss.enterRelay(a, false) {
			t.Fatal("refused under the limits")
		}
	}
	if ss.enterRelay(mk("u2", "e1"), false) {
		t.Fatal("endpoint limit not shared by users")
	}
	// Console streams have their own allowance: a full endpoint does not
	// block them, and they do not count against panel sockets (T4.3b2).
	holder := mk("u3", "e1")
	if !ss.enterRelay(holder, true) || ss.relaysEndpoint["e1"] != maxRelaysEndpoint {
		t.Fatal("console stream blocked by panel sockets")
	}
	ss.leaveRelay(holder, true)
	if ss.relaysEndpoint["e1"] != maxRelaysEndpoint || ss.relaysUser["u3"] != 0 {
		t.Fatalf("console leave: %v %v", ss.relaysEndpoint, ss.relaysUser)
	}
	ss.leaveRelay(a, false)
	if ss.relaysUser["u1"] != maxRelaysEndpoint-1 || ss.relaysEndpoint["e1"] != maxRelaysEndpoint-1 ||
		a.openRelays != maxRelaysEndpoint-1 {
		t.Fatalf("leave: %v %v %d", ss.relaysUser, ss.relaysEndpoint, a.openRelays)
	}

	ss = newSessions(time.Now)
	b := mk("u1", "e2")
	for i := range maxRelaysSession + 1 {
		ss.relaysEndpoint = map[string]int{}
		if ok := ss.enterRelay(b, false); ok != (i < maxRelaysSession) {
			t.Fatalf("session relay %d: %v", i, ok)
		}
	}

	ss = newSessions(time.Now)
	ss.relaysUser["u1"] = maxRelaysUser - 1
	if !ss.enterRelay(mk("u1", "e3"), false) || ss.enterRelay(mk("u1", "e4"), false) {
		t.Fatal("user limit")
	}

	ss = newSessions(time.Now)
	ss.relays = maxRelays
	if ss.enterRelay(mk("u9", "e9"), false) {
		t.Fatal("total limit")
	}
}

// TestRelayEnds: a pin reset closes the BMC side at once and the recheck
// ends the session; logout, demotion and a sealed vault end a live relay
// within the recheck (G7, G9, T29).
func TestRelayEnds(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		act    func(t *testing.T, e *bmcEnv)
		reason string // the session's end reason
	}{
		{"pin reset", func(t *testing.T, e *bmcEnv) {
			if err := e.pins.ResetPin(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID); err != nil {
				t.Fatal(err)
			}
		}, endPin},
		{"logout", func(t *testing.T, e *bmcEnv) { e.svc.EndAppSession(t.Context(), "app-1") }, endLogout},
		{"demoted", func(t *testing.T, e *bmcEnv) {
			if err := e.rbac.SetMembership(t.Context(), "actor", e.oper, e.ws, rbac.RoleViewer); err != nil {
				t.Fatal(err)
			}
		}, endForbidden},
		{"sealed", func(_ *testing.T, e *bmcEnv) { e.vault.Seal() }, endSealed},
		{"shutdown", func(t *testing.T, e *bmcEnv) {
			// As the server shuts down: Wait returns once the relay's end
			// event is written.
			e.svc.Close(t.Context())
			e.svc.Wait(t.Context())
			n := 0
			for _, ev := range e.events(t, ActionRelay) {
				if ev["phase"] == "end" {
					n++
				}
			}
			if n != 1 {
				t.Fatalf("%d relay end events after Wait", n)
			}
		}, endShutdown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newBMCEnv(t)
			e.serve(echoBMC())
			ps, cookie := e.open(t)
			c, _, err := e.wsDial(t, e.proxyServer(t), cookie, "/ws", nil)
			if err != nil {
				t.Fatal(err)
			}
			// The browser keeps reading, so it answers close frames, and
			// notes when its close came. (Closing the BMC side may take
			// longer here: net.Pipe does not buffer TLS close_notify.)
			start := time.Now()
			codes := make(chan websocket.StatusCode, 1)
			var closedAfter atomic.Int64
			go func() {
				code := closeCode(t, c)
				closedAfter.Store(int64(time.Since(start)))
				codes <- code
			}()
			tc.act(t, e)
			e.svc.recheckAll(t.Context())
			code := <-codes
			if d := time.Duration(closedAfter.Load()); d > 3*time.Second {
				t.Fatalf("relay ended after %v", d)
			}
			wantCode := closeEnded
			switch tc.name {
			case "pin reset":
				// Retiring the pool cut the BMC side before the recheck
				// could end the session.
				if code != websocket.StatusBadGateway && code != closeEnded {
					t.Fatalf("close code %v", code)
				}
				wantCode = code
			case "shutdown":
				wantCode = websocket.StatusGoingAway
			}
			if code != wantCode {
				t.Fatalf("close code %v", code)
			}
			end := e.relayEnds(t, 1)[0]
			if r := end["reason"]; r != tc.reason && (tc.name != "pin reset" || r != relayBMCLost) {
				t.Fatalf("relay end %v", end)
			}
			if ps.reason() != tc.reason {
				t.Fatalf("session end %q", ps.reason())
			}
		})
	}
}

// TestRelayBMCClose: the BMC's close code and reason never reach the
// browser, which gets a constant close.
func TestRelayBMCClose(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	e.serve(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		_ = c.Close(4001, "session=abc")
	})
	_, cookie := e.open(t)
	c, _, err := e.wsDial(t, e.proxyServer(t), cookie, "/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = c.Read(t.Context())
	var ce websocket.CloseError
	if !errors.As(err, &ce) || ce.Code != websocket.StatusNormalClosure || ce.Reason != "The BMC closed the connection." {
		t.Fatalf("close %v", err)
	}
	if end := e.relayEnds(t, 1)[0]; end["reason"] != relayBMCClosed {
		t.Fatalf("end %v", end)
	}
}

// lockedBuffer is a log sink safe for concurrent use.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestRelayNoUpstream: an upstream that cannot dial answers like a
// failed request, writes no relay event, and logs no BMC URL, nor a redirect
// that the error quotes (T23).
func TestRelayNoUpstream(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	e.svc.cfg.Upstreams = failingUpstreams{}
	var logs lockedBuffer
	e.svc.cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	_, cookie := e.open(t)
	_, status, err := e.wsDial(t, e.proxyServer(t), cookie, "/ws", nil)
	if err == nil || status != http.StatusBadGateway {
		t.Fatalf("%d %v", status, err)
	}
	if ev := e.events(t, ActionRelay); len(ev) != 0 {
		t.Fatalf("events %v", ev)
	}
	if l := logs.String(); !strings.Contains(l, "proxying a BMC request") || strings.Contains(l, "secret-q") {
		t.Fatalf("log %q", l)
	}
}

type failingUpstreams struct{ okUpstreams }

func (failingUpstreams) Open(context.Context, Session) (Upstream, error) {
	return failingUpstreams{}, nil
}

func (failingUpstreams) DialWebSocket(context.Context, *http.Request) (*websocket.Conn, *http.Response, error) {
	return nil, nil, &url.Error{Op: "Get", URL: "https://" + bmcAddr + "/ws?token=secret-q", Err: errors.New("failed to parse /%zz?token=secret-q")}
}
