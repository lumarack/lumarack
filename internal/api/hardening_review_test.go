package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// handlerHarness drives the auth handlers directly, so tests can inspect
// their throttling state.
type handlerHarness struct {
	h      *authHandlers
	mux    *http.ServeMux
	clock  *testClock
	events *eventRecorder
}

func newHandlerHarness(fa *fakeAuth) handlerHarness {
	c := &testClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	ev := &eventRecorder{}
	h := newAuthHandlers(fa, discardLogger(), ev, c.now)
	mux := http.NewServeMux()
	h.register(&router{mux: mux, auth: fa, rbac: denyAll{}, logger: discardLogger()})
	return handlerHarness{h: h, mux: mux, clock: c, events: ev}
}

func (hh handlerHarness) login(t *testing.T, user, password string, ip int) int {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/login",
		strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, user, password)))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = fmt.Sprintf("192.0.2.%d:1", ip)
	rec := httptest.NewRecorder()
	hh.mux.ServeHTTP(rec, r)
	return rec.Code
}

func TestRefundRestoresLastAttempt(t *testing.T) {
	t.Parallel()
	b, c := newTestBackoff(userPolicy, 10)
	for range userPolicy.free + 1 {
		b.take("k")
	}
	failedAt := b.entries["k"].last
	c.advance(time.Second) // the delay has passed
	a := b.take("k")
	b.refund(a)
	if got := b.entries["k"].last; !got.Equal(failedAt) {
		t.Fatalf("last after refund = %v, want %v", got, failedAt)
	}
	// Refunded attempts do not keep the failures alive.
	c.advance(userPolicy.window - time.Second)
	if a := b.take("k"); a.verdict != allowed || b.entries["k"].count != 1 {
		t.Fatal("failures were not forgotten after the window")
	}
}

func TestLockedPairLeavesUsernameStateAlone(t *testing.T) {
	t.Parallel()
	hh := newHandlerHarness(&fakeAuth{hasUsers: true, password: "a long password"})
	for range pairPolicy.lockAfter {
		hh.login(t, "admin", "wrong", 1)
		hh.clock.advance(10 * time.Second)
	}
	uh := hh.h.users.hash("admin")
	before := *hh.h.byUser.entries[uh]
	for range 20 {
		if code := hh.login(t, "admin", "wrong", 1); code != 429 {
			t.Fatalf("locked pair = %d", code)
		}
		hh.clock.advance(30 * time.Second)
	}
	if after := *hh.h.byUser.entries[uh]; after != before {
		t.Fatalf("username state changed from %+v to %+v", before, after)
	}
	if got := hh.events.results(ActionLogin); strings.Count(strings.Join(got, ","), ResultLockout) != 1 {
		t.Fatalf("events %v: want exactly one lockout start", got)
	}
}

func TestBusyAttemptIsGivenBackAndReported(t *testing.T) {
	t.Parallel()
	hh := newHandlerHarness(&fakeAuth{hasUsers: true, password: "a long password"})
	for range maxInFlight {
		hh.h.inFlight <- struct{}{}
	}
	if code := hh.login(t, "admin", "x", 1); code != http.StatusServiceUnavailable {
		t.Fatalf("busy = %d", code)
	}
	if n := len(hh.h.byUser.entries) + len(hh.h.byPair.entries); n != 0 {
		t.Fatalf("a busy attempt left %d backoff entries", n)
	}
	if got := hh.events.results(ActionLogin); strings.Join(got, ",") != ResultBusy {
		t.Fatalf("events = %v", got)
	}
}

func TestFloodOfFreshUsernamesDoesNotBlockLogin(t *testing.T) {
	t.Parallel()
	hh := newHandlerHarness(&fakeAuth{hasUsers: true, password: "a long password"})
	small := 50
	hh.h.byUser = newBackoff(userPolicy, small, hh.clock.now)
	hh.h.byPair = newBackoff(pairPolicy, small, hh.clock.now)
	hh.h.byIP = newLimiter(loginPerIP, loginWindow, small, hh.clock.now)
	for i := range small * 2 {
		hh.login(t, fmt.Sprintf("flood%d", i), "x", i%200+1)
	}
	if code := hh.login(t, "admin", "a long password", 250); code != 200 {
		t.Fatalf("login after a flood of fresh usernames = %d", code)
	}
}

func TestRefusalEventsAreGated(t *testing.T) {
	t.Parallel()
	hh := newHandlerHarness(&fakeAuth{hasUsers: true, password: "a long password"})
	for i := range loginPerIP { // use up the per-IP budget
		hh.login(t, fmt.Sprintf("user%d", i), "wrong", 1)
	}
	n := len(hh.events.events)
	for range 1000 {
		hh.login(t, "admin", "wrong", 1)
	}
	if got := len(hh.events.events) - n; got != 1 {
		t.Fatalf("1000 refusals produced %d events, want 1", got)
	}
	hh.clock.advance(refusalEventWindow)
	hh.login(t, "admin", "wrong", 1)
	if e := hh.events.last(); e.Suppressed != 999 {
		t.Fatalf("next refusal event = %+v, want 999 suppressed", e)
	}
}

func TestRefusalGateBounded(t *testing.T) {
	t.Parallel()
	c := &testClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	g := newRefusalGate(time.Minute, 4, c.now)
	passed := 0
	for i := range 100 {
		if ok, _ := g.pass(fmt.Sprintf("k%d", i)); ok {
			passed++
		}
	}
	// Three keys of their own, then one shared overflow event.
	if passed != 4 || len(g.entries) > 4 {
		t.Fatalf("passed %d events with %d keys, want 4 and at most 4", passed, len(g.entries))
	}
}

func TestUserHashIsKeyed(t *testing.T) {
	t.Parallel()
	a, b := newUserHasher(), newUserHasher()
	if a.hash("Admin") != a.hash("admin") {
		t.Fatal("hash is case-sensitive")
	}
	if a.hash("admin") == b.hash("admin") {
		t.Fatal("two hashers with different keys agree")
	}
}

func TestLimiterEvictsOnlyUnthrottledKeys(t *testing.T) {
	t.Parallel()
	c := &testClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	l := newLimiter(2, time.Minute, 2, c.now)
	l.take("busy")
	l.take("busy") // at its limit
	l.take("quiet")
	if ok, _ := l.take("fresh"); !ok {
		t.Fatal("a key under its limit was not evicted for a new one")
	}
	if ok, _ := l.take("busy"); ok {
		t.Fatal("a throttled key was evicted")
	}
}
