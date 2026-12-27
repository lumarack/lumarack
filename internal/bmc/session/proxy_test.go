package session

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/bmc/drivers/drivertest"
	"github.com/lumarack/lumarack/internal/bmc/proxy"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// proxyEnv is the proxy over the pool, as cmd/server wires it.
type proxyEnv struct {
	*poolEnv
	svc *proxy.Service
}

func newProxy(t *testing.T) *proxyEnv {
	t.Helper()
	return newProxyOf(t, newPool(t))
}

func newProxyOf(t *testing.T, e *poolEnv) *proxyEnv {
	t.Helper()
	svc := proxy.New(proxy.Config{Domain: "bmc.example.com", Scheme: "https", Pins: e.Pins, Audit: e.Audit,
		Upstreams: e.pool, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	t.Cleanup(func() { svc.Close(context.Background()) })
	return &proxyEnv{poolEnv: e, svc: svc}
}

func (e *proxyEnv) host() string { return e.Endpoint.ID + ".bmc.example.com" }

// redeem opens a panel for user and returns its cookie.
func (e *proxyEnv) redeem(t *testing.T, user string) string {
	t.Helper()
	raw, err := e.svc.Issue(context.Background(), proxy.TicketRequest{UserID: user, AppRef: "app-" + user,
		WorkspaceID: e.WS, HostID: e.Host.ID, EndpointID: e.Endpoint.ID,
		Check: func(context.Context, bool) (string, error) { return user, nil }})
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
	for _, c := range rec.Result().Cookies() {
		if c.Name == proxy.CookieName {
			return c.Value
		}
	}
	t.Fatalf("redeem: %d %s", rec.Code, rec.Body)
	return ""
}

func (e *proxyEnv) get(t *testing.T, cookie, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
	r.Host = e.host()
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.AddCookie(&http.Cookie{Name: proxy.CookieName, Value: cookie}) // #nosec G124 -- request side
	rec := httptest.NewRecorder()
	e.svc.ServeHTTP(rec, r)
	return rec
}

// action follows a link of the page about a failed login.
func (e *proxyEnv) action(t *testing.T, cookie, name string, h ...string) *httptest.ResponseRecorder {
	t.Helper()
	return e.ask(t, cookie, "GET", "/.lumarack/"+name, "",
		append([]string{"Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document", "Sec-Fetch-User", "?1"}, h...)...)
}

// manual chooses the card's own login form.
func (e *proxyEnv) manual(t *testing.T, cookie string) {
	t.Helper()
	if rec := e.action(t, cookie, "manual"); rec.Code != http.StatusOK {
		t.Fatalf("by hand: %d %s", rec.Code, rec.Body)
	}
}

// TestProxyPanelLogout: one user's panel logout never reaches the BMC and
// ends only that user's panel (T47); the shared session stays.
func TestProxyPanelLogout(t *testing.T) {
	t.Parallel()
	e := newProxy(t)
	other := e.Member(t, rbac.RoleOperator)
	a, b := e.redeem(t, e.Oper), e.redeem(t, other)
	for _, c := range []string{a, b} {
		if rec := e.get(t, c, "/panel"); rec.Code != http.StatusOK || rec.Body.String() != "panel" {
			t.Fatalf("panel: %d %s", rec.Code, rec.Body)
		}
	}
	rec := e.get(t, a, drivertest.PathLogout)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "You left this BMC panel") {
		t.Fatalf("panel logout: %d %s", rec.Code, rec.Body)
	}
	if _, _, logouts, open := e.counts(); logouts != 0 || open != 1 {
		t.Fatalf("logouts %d open %d", logouts, open)
	}
	if rec := e.get(t, a, "/panel"); rec.Code != http.StatusForbidden {
		t.Fatalf("logged-out panel: %d", rec.Code)
	}
	if rec := e.get(t, b, "/panel"); rec.Code != http.StatusOK {
		t.Fatalf("other user's panel: %d", rec.Code)
	}
	if logins, _, _, _ := e.counts(); logins != 1 {
		t.Fatalf("logins %d", logins)
	}
	// The proxy session's end event names the shared session.
	var bmcSession string
	for _, ev := range e.Events(t, ActionSession) {
		if ev["phase"] == "start" {
			bmcSession, _ = ev["bmc_session"].(string)
		}
	}
	var found bool
	for _, ev := range e.Events(t, proxy.ActionProxy) {
		if ev["phase"] == "end" && ev["reason"] == "panel_logout" {
			ids, _ := ev["bmc_sessions"].([]any)
			found = len(ids) == 1 && ids[0] == bmcSession
		}
	}
	if !found {
		t.Fatalf("proxy end event does not name BMC session %q", bmcSession)
	}
}

// TestProxySessionEnded: a rotated credential ends the shared session;
// the panel gets a constant page, then logs in again on the next request.
func TestProxySessionEnded(t *testing.T) {
	t.Parallel()
	e := newProxy(t)
	c := e.redeem(t, e.Oper)
	if rec := e.get(t, c, "/panel"); rec.Code != http.StatusOK {
		t.Fatalf("panel: %d", rec.Code)
	}
	if _, err := e.Creds.UpdateProfile(context.Background(), e.Admin, e.WS, e.Profile.ID,
		credential.ProfileUpdate{Secret: []byte(drivertest.Password)}); err != nil {
		t.Fatal(err)
	}
	e.pool.sweep(context.Background())
	rec := e.get(t, c, "/panel")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "The BMC session ended") {
		t.Fatalf("ended: %d %s", rec.Code, rec.Body)
	}
	if rec := e.get(t, c, "/panel"); rec.Code != http.StatusOK {
		t.Fatalf("after the new login: %d", rec.Code)
	}
	if logins, _, logouts, _ := e.counts(); logins != 2 || logouts != 1 {
		t.Fatalf("logins %d logouts %d", logins, logouts)
	}

	// A refused credential is said, and the BMC's own login page comes only
	// when it is asked for (T173): this one answers 401.
	e.BMC.Set(true, false, false)
	if _, err := e.Creds.UpdateProfile(context.Background(), e.Admin, e.WS, e.Profile.ID,
		credential.ProfileUpdate{Secret: []byte("wrong")}); err != nil {
		t.Fatal(err)
	}
	e.pool.sweep(context.Background())
	_ = e.get(t, c, "/panel") // the ended session
	rec = e.get(t, c, "/panel")
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "refused the user name or password") || len(e.logins(t, "failure")) != 1 {
		t.Fatalf("refused login: %d %s, %v", rec.Code, rec.Body, e.logins(t, "failure"))
	}
	e.manual(t, c)
	if rec = e.get(t, c, "/panel"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("by hand: %d %s", rec.Code, rec.Body)
	}
	if logins, _, _, _ := e.counts(); logins != 3 {
		t.Fatalf("%d logins for one refusal", logins-2)
	}
}

// TestProxyEndDuringLogin: ending a proxy session never waits for a BMC
// login another request is running (T14).
func TestProxyEndDuringLogin(t *testing.T) {
	t.Parallel()
	e := newProxy(t)
	release := e.BMC.HoldLogins()
	defer release()
	c := e.redeem(t, e.Oper)
	got := make(chan int, 1)
	go func() { got <- e.get(t, c, "/panel").Code }()
	for {
		if logins, _, _, _ := e.counts(); logins == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	ended := make(chan struct{})
	go func() {
		e.svc.EndAppSession(context.Background(), "app-"+e.Oper)
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("logout waited for the BMC login")
	}
	select {
	case code := <-got:
		if code == http.StatusOK {
			t.Fatal("request served after its session ended")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("request still waiting after its session ended")
	}
	release()
}

// TestProxyConsole: with the pool, a second user's console stream is
// refused before the BMC is contacted, and the hold ends when the shared
// BMC session does (T4.3b).
func TestProxyConsole(t *testing.T) {
	t.Parallel()
	e := newProxy(t)
	e.BMC.Serve(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true,
			CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		for {
			if _, _, err := c.Read(context.Background()); err != nil {
				return
			}
		}
	})
	srv := httptest.NewServer(e.svc)
	t.Cleanup(srv.Close)
	dial := func(cookie string) (*websocket.Conn, int) {
		h := http.Header{}
		h.Set("Origin", "https://"+e.host())
		h.Set("Sec-Fetch-Site", "same-origin")
		h.Set("Cookie", proxy.CookieName+"="+cookie)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		c, resp, _ := websocket.Dial(ctx, "ws://"+srv.Listener.Addr().String()+drivertest.PathConsoleStream,
			&websocket.DialOptions{Host: e.host(), HTTPHeader: h, CompressionMode: websocket.CompressionDisabled})
		status := 0
		if resp != nil {
			status = resp.StatusCode
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
		}
		if c != nil {
			t.Cleanup(func() { _ = c.CloseNow() })
		}
		return c, status
	}
	streams := func() int {
		n := 0
		for _, s := range e.BMC.Requests() {
			if s.Path == drivertest.PathConsoleStream {
				n++
			}
		}
		return n
	}
	a, b := e.redeem(t, e.Oper), e.redeem(t, e.Member(t, rbac.RoleOperator))
	c, _ := dial(a)
	if c == nil {
		t.Fatal("holder's console refused")
	}
	go func() {
		for {
			if _, _, err := c.Read(context.Background()); err != nil {
				return
			}
		}
	}()
	if _, status := dial(b); status != http.StatusLocked || streams() != 1 {
		t.Fatalf("second user's console: %d, %d upgrades at the BMC", status, streams())
	}
	if rec := e.get(t, b, drivertest.PathConsole); rec.Code != http.StatusLocked {
		t.Fatalf("second user's viewer: %d", rec.Code)
	}

	// A rotated credential ends the shared session, its relays and then,
	// after the grace, the hold.
	if _, err := e.Creds.UpdateProfile(context.Background(), e.Admin, e.WS, e.Profile.ID,
		credential.ProfileUpdate{Secret: []byte(drivertest.Password)}); err != nil {
		t.Fatal(err)
	}
	e.pool.sweep(context.Background())
	deadline := time.Now().Add(15 * time.Second)
	for {
		var relayEnd, consoleEnd map[string]any
		for _, ev := range e.Events(t, proxy.ActionRelay) {
			if ev["phase"] == "end" {
				relayEnd = ev
			}
		}
		var bmcSession string
		for _, ev := range e.Events(t, proxy.ActionConsole) {
			switch ev["phase"] {
			case "start":
				bmcSession, _ = ev["bmc_session"].(string)
			case "end":
				consoleEnd = ev
			}
		}
		if relayEnd != nil && consoleEnd != nil {
			if relayEnd["reason"] != "bmc_session" || consoleEnd["reason"] != "session_ended" || bmcSession == "" ||
				consoleEnd["bmc_session"] != bmcSession {
				t.Fatalf("relay end %v, console end %v", relayEnd, consoleEnd)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no console end event")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The other user's upstream was on the ended session: one constant
	// page, then a new login and the console.
	if _, status := dial(b); status != http.StatusServiceUnavailable {
		t.Fatalf("console on the ended session: %d", status)
	}
	if c, status := dial(b); c == nil {
		t.Fatalf("console after the release: %d", status)
	}
}
