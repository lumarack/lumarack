package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// consoleUpstreams wraps Direct with a driver's console classification:
// /console is the viewer page and /console/ws its stream.
type consoleUpstreams struct{ Upstreams }

func (c consoleUpstreams) Open(ctx context.Context, s Session) (Upstream, error) {
	up, err := c.Upstreams.Open(ctx, s)
	if err != nil {
		return nil, err
	}
	return consoleUpstream{up}, nil
}

type consoleUpstream struct{ Upstream }

func (consoleUpstream) Console(r *http.Request) drivers.ConsoleKind {
	switch r.URL.Path {
	case "/console/ws":
		return drivers.ConsoleStream
	case "/console":
		return drivers.ConsolePage
	}
	return drivers.ConsoleNone
}

// newConsoleEnv is a bmcEnv whose upstreams know the console, in front of
// a BMC that echoes WebSockets and serves the viewer page.
func newConsoleEnv(t *testing.T) *bmcEnv {
	t.Helper()
	e := newBMCEnv(t)
	e.svc.cfg.Upstreams = consoleUpstreams{Direct(e.pins)}
	e.svc.bounds.consoleGrace = 300 * time.Millisecond
	echo := echoBMC()
	e.serve(func(w http.ResponseWriter, r *http.Request) {
		if isWebSocket(r) {
			echo(w, r)
			return
		}
		_, _ = io.WriteString(w, "viewer")
	})
	return e
}

// openAs redeems a ticket for user from app session appRef.
func (e *bmcEnv) openAs(t *testing.T, user, appRef string) (*session, string) {
	t.Helper()
	app := &fakeApp{user: user}
	raw, err := e.svc.Issue(t.Context(), TicketRequest{UserID: user, AppRef: appRef, WorkspaceID: e.ws,
		HostID: e.host.ID, EndpointID: e.ep.ID, Check: app.check})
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

// viewer navigates to the console viewer page.
func (e *bmcEnv) viewer(t *testing.T, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	r := e.req(t, cookie, http.MethodGet, "/console", nil)
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	rec, _ := e.do(r)
	return rec
}

// consoleEvents returns the bmc.console events of phase.
func (e *bmcEnv) consoleEvents(t *testing.T, phase string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ev := range e.events(t, ActionConsole) {
		if ev["phase"] == phase {
			out = append(out, ev)
		}
	}
	return out
}

// consoleEnd waits for the n-th console end event and returns it.
func (e *bmcEnv) consoleEnd(t *testing.T, n int) map[string]any {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		if ends := e.consoleEvents(t, "end"); len(ends) >= n {
			return ends[n-1]
		}
		if time.Now().After(deadline) {
			t.Fatalf("no console end event %d", n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// streams counts the console upgrades that reached the BMC.
func (e *bmcEnv) streams() int {
	n := 0
	for _, r := range e.requests() {
		if r.URL.Path == "/console/ws" {
			n++
		}
	}
	return n
}

// TestConsoleLock: one proxy session holds an endpoint's console; any
// other is refused with 423 before the BMC is contacted, on the stream and
// on the viewer page, with a page that names nobody (T47).
func TestConsoleLock(t *testing.T) {
	t.Parallel()
	e := newConsoleEnv(t)
	srv := e.proxyServer(t)
	other := e.member(t, rbac.RoleOperator)
	holder, a := e.openAs(t, e.oper, "app-1")
	_, b := e.openAs(t, other, "app-2")
	_, tab := e.openAs(t, e.oper, "app-3")

	if _, _, err := e.wsDial(t, srv, a, "/console/ws", nil); err != nil {
		t.Fatal(err)
	}
	if _, status, err := e.wsDial(t, srv, b, "/console/ws", nil); err == nil || status != http.StatusLocked {
		t.Fatalf("second user's console: %d %v", status, err)
	}
	if n := e.streams(); n != 1 {
		t.Fatalf("%d console upgrades reached the BMC", n)
	}
	rec := e.viewer(t, b)
	body := rec.Body.String()
	if rec.Code != http.StatusLocked || !strings.Contains(body, "open in another Lumarack session") {
		t.Fatalf("viewer page: %d %s", rec.Code, body)
	}
	for _, s := range []string{e.oper, other, holder.id} {
		if strings.Contains(body, s) {
			t.Fatalf("refusal page names %q", s)
		}
	}
	// The same user's other tab is told so.
	if _, status, _ := e.wsDial(t, srv, tab, "/console/ws", nil); status != http.StatusLocked {
		t.Fatalf("other tab's console: %d", status)
	}
	if rec := e.viewer(t, tab); rec.Code != http.StatusLocked || !strings.Contains(rec.Body.String(), "another tab of yours") {
		t.Fatalf("other tab's viewer: %d %s", rec.Code, rec.Body)
	}
	// The holder opens the viewer and a second stream; other panel
	// WebSockets run next to them up to their own cap of 2 (T4.3b2).
	if rec := e.viewer(t, a); rec.Code != http.StatusOK || rec.Body.String() != "viewer" {
		t.Fatalf("holder's viewer: %d %s", rec.Code, rec.Body)
	}
	if _, _, err := e.wsDial(t, srv, a, "/console/ws", nil); err != nil {
		t.Fatal(err)
	}
	for range maxRelaysEndpoint {
		if _, _, err := e.wsDial(t, srv, b, "/ws", nil); err != nil {
			t.Fatalf("panel socket next to the console: %v", err)
		}
	}
	c, _, err := e.wsDial(t, srv, b, "/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	if code := closeCode(t, c); code != closeLimit {
		t.Fatalf("panel socket over the cap: %v", code)
	}

	starts := e.consoleEvents(t, "start")
	if len(starts) != 1 || starts[0]["session"] != holder.id || starts[0]["console"] == "" {
		t.Fatalf("start events %v", starts)
	}
	// Refusals: one event per proxy session and minute.
	refused := e.consoleEvents(t, "refused")
	if len(refused) != 2 {
		t.Fatalf("refused events %v", refused)
	}
	for _, ev := range refused {
		if ev["reason"] != "in_use" || ev["holder_session"] != holder.id {
			t.Fatalf("refused event %v", ev)
		}
	}
}

// TestConsoleGrace: the holder's viewer may reconnect within the grace
// and keeps the lock; after it, the hold ends and another user gets it.
func TestConsoleGrace(t *testing.T) {
	t.Parallel()
	e := newConsoleEnv(t)
	e.svc.bounds.consoleGrace = 2 * time.Second
	srv := e.proxyServer(t)
	_, a := e.openAs(t, e.oper, "app-1")
	_, b := e.openAs(t, e.member(t, rbac.RoleOperator), "app-2")

	for range 2 {
		c, _, err := e.wsDial(t, srv, a, "/console/ws", nil)
		if err != nil {
			t.Fatalf("holder reconnect: %v", err)
		}
		_ = c.Close(websocket.StatusNormalClosure, "")
		e.relayEnds(t, 1)
	}
	if _, status, _ := e.wsDial(t, srv, b, "/console/ws", nil); status != http.StatusLocked {
		t.Fatalf("console during the grace: %d", status)
	}
	end := e.consoleEnd(t, 1)
	if end["reason"] != consoleClosed || end["relays"] != float64(2) || len(e.consoleEvents(t, "start")) != 1 {
		t.Fatalf("end event %v", end)
	}
	if _, _, err := e.wsDial(t, srv, b, "/console/ws", nil); err != nil {
		t.Fatalf("console after the grace: %v", err)
	}
}

// TestConsoleRelease: the lock is released on every end reason, after
// which another user gets the console.
func TestConsoleRelease(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		setup  func(e *bmcEnv)
		act    func(t *testing.T, e *bmcEnv)
		read   bool // the browser answers pings
		reason []string
	}{
		{name: "logout", read: true, reason: []string{consoleSessionEnded},
			act: func(t *testing.T, e *bmcEnv) { e.svc.EndAppSession(t.Context(), "app-1") }},
		{name: "demoted", read: true, reason: []string{consoleSessionEnded}, act: func(t *testing.T, e *bmcEnv) {
			if err := e.rbac.SetMembership(t.Context(), "actor", e.oper, e.ws, rbac.RoleViewer); err != nil {
				t.Fatal(err)
			}
			e.svc.recheckAll(t.Context())
		}},
		{name: "pin reset", read: true, reason: []string{consoleSessionEnded, consoleLost},
			act: func(t *testing.T, e *bmcEnv) {
				if err := e.pins.ResetPin(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID); err != nil {
					t.Fatal(err)
				}
				e.svc.recheckAll(t.Context())
			}},
		{name: "idle", read: true, reason: []string{consoleIdle},
			setup: func(e *bmcEnv) { e.svc.bounds.relayIdle = 300 * time.Millisecond }},
		{name: "ping loss", reason: []string{consoleLost},
			setup: func(e *bmcEnv) { e.svc.bounds.ping, e.svc.bounds.pong = 100*time.Millisecond, 100*time.Millisecond }},
		{name: "shutdown", read: true, reason: []string{consoleShutdown}, act: func(t *testing.T, e *bmcEnv) {
			e.svc.Close(t.Context())
			e.svc.Wait(t.Context())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newConsoleEnv(t)
			if tc.setup != nil {
				tc.setup(e)
			}
			srv := e.proxyServer(t)
			_, a := e.openAs(t, e.oper, "app-1")
			other := e.member(t, rbac.RoleOperator)
			c, _, err := e.wsDial(t, srv, a, "/console/ws", nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.read {
				go func() { _ = closeCode(t, c) }()
			}
			if tc.act != nil {
				tc.act(t, e)
			}
			end := e.consoleEnd(t, 1)
			ok := false
			for _, r := range tc.reason {
				ok = ok || end["reason"] == r
			}
			if !ok {
				t.Fatalf("end event %v, want %v", end, tc.reason)
			}
			e.svc.consoles.mu.Lock()
			held := len(e.svc.consoles.held)
			e.svc.consoles.mu.Unlock()
			if held != 0 {
				t.Fatal("lock still held")
			}
			if tc.name == "shutdown" || tc.name == "pin reset" {
				return // no new panel opens
			}
			_, b := e.openAs(t, other, "app-2")
			if _, _, err := e.wsDial(t, srv, b, "/console/ws", nil); err != nil {
				t.Fatalf("console after release: %v", err)
			}
		})
	}
}

// TestConsoleNoDriver: an upstream without a driver (a manual login) has
// no lock.
func TestConsoleNoDriver(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	e.serve(echoBMC())
	srv := e.proxyServer(t)
	_, a := e.openAs(t, e.oper, "app-1")
	_, b := e.openAs(t, e.member(t, rbac.RoleOperator), "app-2")
	for _, c := range []string{a, b} {
		if _, _, err := e.wsDial(t, srv, c, "/console/ws", nil); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(e.events(t, ActionConsole)); n != 0 {
		t.Fatalf("%d console events", n)
	}
}

// TestConsoleHolds: a reservation whose dial failed, or whose start event
// could not be written, ends silently; a hold takes at most two streams;
// a hold in its grace ends with its session.
func TestConsoleHolds(t *testing.T) {
	t.Parallel()
	e := newEnv()
	c := e.svc.consoles
	ps := &session{id: "s1", userID: "u1", endpoint: "e1", ctx: context.Background()}
	never := func(*hold) { t.Error("grace expired") }
	h, _, _ := c.reserve(ps, "c1", time.Now())
	if ended := c.release(h, "", false, time.Hour, never); ended != nil || len(c.held) != 0 {
		t.Fatalf("unstarted hold: %v %v", ended, c.held)
	}

	// A start event that cannot be written runs no console, and the next
	// relay writes it itself (G4).
	e.audit.mu.Lock()
	e.audit.err = errors.New("disk full")
	e.audit.mu.Unlock()
	h, _, _ = c.reserve(ps, "c2", time.Now())
	if err := e.svc.consoleStart(t.Context(), h, ""); err == nil || h.started {
		t.Fatalf("start without its event: %v", err)
	}
	if ended := c.release(h, "", false, time.Hour, never); ended != nil || len(c.held) != 0 {
		t.Fatal("unrecorded hold kept")
	}
	e.audit.mu.Lock()
	e.audit.err = nil
	e.audit.mu.Unlock()
	h, _, _ = c.reserve(ps, "c3", time.Now())
	if err := e.svc.consoleStart(t.Context(), h, "b1"); err != nil || e.audit.count("start", "") != 1 {
		t.Fatalf("start: %v", err)
	}
	if h2, _, _ := c.reserve(ps, "x", time.Now()); h2 != h {
		t.Fatal("second stream refused")
	}
	if h3, why, _ := c.reserve(ps, "x", time.Now()); h3 != nil || why != refuseFull {
		t.Fatal("third stream allowed")
	}
	c.release(h, "", false, time.Hour, never)
	if ended := c.release(h, consoleClosed, false, time.Hour, never); ended != nil || c.held["e1"] != h {
		t.Fatal("hold ended without its grace")
	}
	if got, why, holder := c.reserve(&session{id: "s2", userID: "u1", endpoint: "e1"}, "c4", time.Now()); got != nil ||
		why != refuseSameUser || holder != "s1" {
		t.Fatalf("other tab: %v %v %q", got, why, holder)
	}
	if ended := c.sessionEnded(ps, endLogout); ended != h || ended.last != consoleSessionEnded || len(c.held) != 0 {
		t.Fatalf("session end in grace: %v", ended)
	}
	if c.expired(h) {
		t.Fatal("expired after the session ended")
	}
}

// TestConsolePaths: a driver's matchers see one spelling of a path, so a
// BMC that normalises another cannot be reached past the lock (T47).
func TestConsolePaths(t *testing.T) {
	t.Parallel()
	for p, want := range map[string]bool{"/": true, "/console/ws": true, "/console/": true, "/console//ws": false,
		"/console/./ws": false, "/a/../console/ws": false, "/console/ws;x=1": false, `/console\ws`: false,
		"/console%2Fws": false} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://h"+p, nil)
		if got := canonicalPath(r); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
	e := newConsoleEnv(t)
	srv := e.proxyServer(t)
	_, a := e.openAs(t, e.oper, "app-1")
	_, b := e.openAs(t, e.member(t, rbac.RoleOperator), "app-2")
	if _, _, err := e.wsDial(t, srv, a, "/console/ws", nil); err != nil {
		t.Fatal(err)
	}
	// Two slashes are one, for the matcher and for the card (R0.19).
	if _, status, _ := e.wsDial(t, srv, b, "/console//ws", nil); status != http.StatusLocked {
		t.Fatalf("two slashes: %d", status)
	}
	for _, p := range []string{"/console/./ws", "/console/ws;a", "/console%2F%2Fws"} {
		if _, status, _ := e.wsDial(t, srv, b, p, nil); status != http.StatusBadRequest {
			t.Fatalf("%s: %d", p, status)
		}
	}
	if rec, _ := e.do(e.req(t, b, http.MethodGet, "/console/.//", nil)); rec.Code != http.StatusBadRequest {
		t.Fatalf("page: %d", rec.Code)
	}
	if n := e.streams(); n != 1 {
		t.Fatalf("%d console upgrades reached the BMC", n)
	}
}

// TestConsoleAdminRelease: an admin's release closes the holder's console
// relays with 4409, keeps the panel open, records bmc.console.release with
// the admin as actor and the holder in the details, ends the hold with
// "released", and bars that proxy session from taking the console again
// while another gets it (T4.3b2).
func TestConsoleAdminRelease(t *testing.T) {
	t.Parallel()
	e := newConsoleEnv(t)
	srv := e.proxyServer(t)
	holder, a := e.openAs(t, e.oper, "app-1")
	other := e.member(t, rbac.RoleOperator)

	if _, ok := e.svc.ConsoleHolder(e.ws, e.host.ID, e.ep.ID); ok {
		t.Fatal("holder before any console")
	}
	if err := e.svc.ReleaseConsole(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID); !errors.Is(err, ErrConsoleNotHeld) {
		t.Fatalf("release of a free console: %v", err)
	}
	streams := make([]*websocket.Conn, 2)
	for i := range streams {
		c, _, err := e.wsDial(t, srv, a, "/console/ws", nil)
		if err != nil {
			t.Fatal(err)
		}
		streams[i] = c
	}
	got, ok := e.svc.ConsoleHolder(e.ws, e.host.ID, e.ep.ID)
	if !ok || got.UserID != e.oper || got.Since.IsZero() {
		t.Fatalf("holder %v %v", got, ok)
	}
	// Another workspace or host never sees or releases it (T12).
	if _, ok := e.svc.ConsoleHolder("other-ws", e.host.ID, e.ep.ID); ok {
		t.Fatal("holder seen from another workspace")
	}
	if _, ok := e.svc.ConsoleHolder(e.ws, "other-host", e.ep.ID); ok {
		t.Fatal("holder seen from another host")
	}
	if err := e.svc.ReleaseConsole(t.Context(), e.admin, "other-ws", e.host.ID, e.ep.ID); !errors.Is(err, ErrConsoleNotHeld) {
		t.Fatalf("release from another workspace: %v", err)
	}

	if err := e.svc.ReleaseConsole(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID); err != nil {
		t.Fatal(err)
	}
	for _, c := range streams {
		_, _, err := c.Read(t.Context())
		var ce websocket.CloseError
		if !errors.As(err, &ce) || ce.Code != closeReleased || ce.Reason != "A workspace admin released this console." {
			t.Fatalf("close %v", err)
		}
	}
	end := e.consoleEnd(t, 1)
	if end["reason"] != consoleReleased || end["session"] != holder.id {
		t.Fatalf("end event %v", end)
	}
	for _, ev := range e.relayEnds(t, 2) {
		if ev["reason"] != relayReleased {
			t.Fatalf("relay end %v", ev)
		}
	}
	// The releases of a free console, here and from another workspace, are
	// refused and audited (T4.3b2 follow-up).
	var notHeld int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE action = ? AND result = 'failure'
		AND user_id = ? AND json_extract(details, '$.outcome') = 'not_held'`, ActionConsoleRelease, e.admin).Scan(&notHeld); err != nil ||
		notHeld != 2 {
		t.Fatalf("not_held events: %d %v", notHeld, err)
	}
	var actor, raw string
	if err := e.db.QueryRowContext(t.Context(), `SELECT user_id, details FROM audit_events WHERE action = ? AND result = 'success'`,
		ActionConsoleRelease).Scan(&actor, &raw); err != nil {
		t.Fatal(err)
	}
	var rel map[string]any
	if err := json.Unmarshal([]byte(raw), &rel); err != nil {
		t.Fatal(err)
	}
	if actor != e.admin || rel["holder"] != e.oper || rel["holder_session"] != holder.id ||
		rel["console"] != end["console"] || rel["endpoint"] != e.ep.ID {
		t.Fatalf("release event %s %v", actor, rel)
	}
	if ends := e.consoleEvents(t, "end"); len(ends) != 1 {
		t.Fatalf("end events %v", ends)
	}

	// The released session's panel stays open, but its viewer's
	// reconnect does not take the console back.
	if rec, _ := e.do(e.req(t, a, http.MethodGet, "/", nil)); rec.Code != http.StatusOK {
		t.Fatalf("panel after release: %d", rec.Code)
	}
	if _, status, _ := e.wsDial(t, srv, a, "/console/ws", nil); status != http.StatusLocked {
		t.Fatalf("reconnect after release: %d", status)
	}
	if rec := e.viewer(t, a); rec.Code != http.StatusLocked || !strings.Contains(rec.Body.String(), "admin released") {
		t.Fatalf("viewer after release: %d %s", rec.Code, rec.Body)
	}
	if ev := e.consoleEvents(t, "refused"); len(ev) != 1 || ev[0]["reason"] != consoleReleased {
		t.Fatalf("refused events %v", ev)
	}
	// Another user, or the same user from a new panel, gets it.
	_, b := e.openAs(t, other, "app-2")
	if _, _, err := e.wsDial(t, srv, b, "/console/ws", nil); err != nil {
		t.Fatalf("console after release: %v", err)
	}
	// The bar ends with its session.
	e.svc.EndAppSession(t.Context(), "app-1")
	e.svc.consoles.mu.Lock()
	barred := len(e.svc.consoles.barred)
	e.svc.consoles.mu.Unlock()
	if barred != 0 {
		t.Fatal("bar kept after the session ended")
	}
}

// TestConsoleReleaseRace: a release that cannot be recorded does not
// happen (G4); a relay that reserved the hold before an admin released it
// does not run, and the hold writes one end event.
func TestConsoleReleaseRace(t *testing.T) {
	t.Parallel()
	e := newEnv()
	c := e.svc.consoles
	ps := &session{id: "s1", userID: "u1", workspaceID: "w", hostID: "h", endpoint: "e1", ctx: context.Background()}
	h, _, _ := c.reserve(ps, "c1", time.Now())
	if err := e.svc.consoleStart(t.Context(), h, ""); err != nil {
		t.Fatal(err)
	}
	h2, _, _ := c.reserve(ps, "x", time.Now())
	e.audit.mu.Lock()
	e.audit.err = errors.New("disk full")
	e.audit.mu.Unlock()
	if err := e.svc.ReleaseConsole(t.Context(), "admin", "w", "h", "e1"); err == nil || h.released || c.held["e1"] != h {
		t.Fatalf("unrecorded release: %v", err)
	}
	e.audit.mu.Lock()
	e.audit.err = nil
	e.audit.mu.Unlock()
	if err := e.svc.ReleaseConsole(t.Context(), "admin", "w", "h", "e1"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.consoleStart(t.Context(), h2, ""); !errors.Is(err, errConsoleReleased) {
		t.Fatalf("start after release: %v", err)
	}
	never := func(*hold) { t.Error("grace after release") }
	for range 2 {
		if ended := c.release(h, consoleClosed, false, time.Hour, never); ended != nil {
			t.Fatal("second end event")
		}
	}
	if h.last != consoleReleased || e.audit.count("end", "") != 1 {
		t.Fatalf("end reason %q", h.last)
	}
}

// TestConsoleCapStarvation: panel sockets at the endpoint's cap block
// neither a new console nor the holder's reconnect (T4.3b2).
func TestConsoleCapStarvation(t *testing.T) {
	t.Parallel()
	e := newConsoleEnv(t)
	srv := e.proxyServer(t)
	_, a := e.openAs(t, e.oper, "app-1")
	_, b := e.openAs(t, e.member(t, rbac.RoleOperator), "app-2")
	for range maxRelaysEndpoint {
		if _, _, err := e.wsDial(t, srv, b, "/ws", nil); err != nil {
			t.Fatal(err)
		}
	}
	c, _, err := e.wsDial(t, srv, a, "/console/ws", nil)
	if err != nil {
		t.Fatalf("console next to full panel sockets: %v", err)
	}
	_ = c.Close(websocket.StatusNormalClosure, "")
	e.relayEnds(t, 1)
	if _, _, err := e.wsDial(t, srv, a, "/console/ws", nil); err != nil {
		t.Fatalf("reconnect next to full panel sockets: %v", err)
	}
}
