package api

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// eventRecorder collects auth events.
type eventRecorder struct {
	mu     sync.Mutex
	events []AuthEvent
}

func (r *eventRecorder) AuthEvent(_ context.Context, e AuthEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	return nil
}

func (r *eventRecorder) results(action string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.events {
		if e.Action == action {
			out = append(out, e.Result)
		}
	}
	return out
}

func (r *eventRecorder) last() AuthEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.events[len(r.events)-1]
}

func newTestBackoff(p backoffPolicy, maxKeys int) (*backoff, *testClock) {
	c := &testClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	return newBackoff(p, maxKeys, c.now), c
}

func TestBackoffDelaysDoubleThenLock(t *testing.T) {
	t.Parallel()
	b, c := newTestBackoff(userPolicy, 10)

	for i := range userPolicy.free {
		if a := b.take("k"); a.verdict != allowed {
			t.Fatalf("free attempt %d = %v", i, a.verdict)
		}
	}
	// Failures past free: 1 s, 2 s, 4 s, 8 s before the next attempt.
	if a := b.take("k"); a.verdict != allowed {
		t.Fatal("first attempt past free refused")
	}
	for _, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second} {
		a := b.take("k")
		if a.verdict != throttled || a.wait != want {
			t.Fatalf("take = %v, %v; want throttled, %v", a.verdict, a.wait, want)
		}
		c.advance(want - time.Millisecond)
		if a := b.take("k"); a.verdict != throttled {
			t.Fatal("allowed before the delay passed")
		}
		c.advance(time.Millisecond)
		if a := b.take("k"); a.verdict != allowed {
			t.Fatalf("refused after %v", want)
		}
	}
	// That was the tenth failure: locked for 15 minutes.
	if a := b.take("k"); a.verdict != locked || a.wait != userPolicy.lockFor {
		t.Fatalf("take = %v, %v; want locked, %v", a.verdict, a.wait, userPolicy.lockFor)
	}
	c.advance(userPolicy.lockFor - time.Second)
	if a := b.take("k"); a.verdict != locked {
		t.Fatal("lock ended early")
	}
	c.advance(time.Second)
	if a := b.take("k"); a.verdict != allowed {
		t.Fatal("lock did not end")
	}
	if got := b.entries["k"].count; got != 1 {
		t.Fatalf("failures after the lock = %d, want a fresh count of 1", got)
	}
}

func TestBackoffDelayCap(t *testing.T) {
	t.Parallel()
	b := &backoff{p: backoffPolicy{base: time.Second, maxDelay: 5 * time.Minute}}
	for n, want := range map[int]time.Duration{1: time.Second, 3: 4 * time.Second, 9: 256 * time.Second, 10: 5 * time.Minute, 1000: 5 * time.Minute} {
		if got := b.delay(n); got != want {
			t.Errorf("delay(%d) = %v, want %v", n, got, want)
		}
	}
}

func TestBackoffRefundAndForget(t *testing.T) {
	t.Parallel()
	b, c := newTestBackoff(pairPolicy, 10)
	for range 10 {
		a := b.take("k")
		if a.verdict != allowed {
			t.Fatal("refunded attempts still counted")
		}
		b.refund(a)
	}
	if len(b.entries) != 0 {
		t.Fatal("a fully refunded key was kept")
	}
	for range pairPolicy.free + 1 {
		b.take("k")
	}
	if a := b.take("k"); a.verdict != throttled {
		t.Fatal("not throttled after free failures")
	}
	c.advance(pairPolicy.window)
	if a := b.take("k"); a.verdict != allowed {
		t.Fatal("failures not forgotten after the window")
	}
}

func TestBackoffBounded(t *testing.T) {
	t.Parallel()
	b, _ := newTestBackoff(pairPolicy, 3)
	for i := range 3 {
		if a := b.take(fmt.Sprintf("k%d", i)); a.verdict != allowed {
			t.Fatalf("new key %d refused", i)
		}
	}
	// Keys within their free failures make room for new ones.
	if a := b.take("fresh"); a.verdict != allowed {
		t.Fatal("full backoff refused a new key although no key was delayed")
	}

	// A table full of delayed keys refuses new keys instead of evicting them.
	b, c := newTestBackoff(pairPolicy, 3)
	for i := range 3 {
		for range pairPolicy.free + 1 {
			b.take(fmt.Sprintf("k%d", i))
		}
	}
	if a := b.take("fresh"); a.verdict == allowed {
		t.Fatal("full backoff evicted a delayed key")
	}
	if len(b.entries) != 3 || b.entries["k0"].count != pairPolicy.free+1 {
		t.Fatal("delayed state was evicted")
	}
	if b.noRoomUntil.IsZero() {
		t.Fatal("a sweep that freed nothing did not record when to sweep again")
	}
	c.advance(pairPolicy.window)
	if a := b.take("fresh"); a.verdict != allowed {
		t.Fatal("forgotten keys were not dropped")
	}
}

func TestUsernameLockoutAcrossIPs(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{hasUsers: true, password: "a long password"}
	h := newHarness(fa)
	login := func(user, password string, i int) *httpResult {
		rec := h.do(t, req{method: http.MethodPost, path: "/api/login",
			body: fmt.Sprintf(`{"username":%q,"password":%q}`, user, password), remote: fmt.Sprintf("192.0.2.%d:1", i)})
		return &httpResult{code: rec.Code, body: rec.Body.String(), retry: rec.Header().Get("Retry-After")}
	}

	// One failure each from ten addresses, slow enough to pass the backoff.
	for i := range userPolicy.lockAfter {
		if r := login("admin", "wrong", i+1); r.code != 401 {
			t.Fatalf("attempt %d = %d", i, r.code)
		}
		h.clock.advance(10 * time.Second)
	}
	if got := h.events.results(ActionLogin); got[len(got)-1] != ResultLockout {
		t.Fatalf("last events %v, want a lockout start", got[len(got)-2:])
	}
	// The right password from a fresh address is refused while locked.
	lockedAdmin := login("admin", "a long password", 100)
	if lockedAdmin.code != 429 || lockedAdmin.retry == "" {
		t.Fatalf("locked user = %+v", lockedAdmin)
	}
	if e := h.events.last(); e.Result != ResultLocked {
		t.Fatalf("event = %+v, want locked", e)
	}

	// An unknown username is locked the same way, with the same answer.
	for i := range userPolicy.lockAfter {
		login("nobody", "wrong", 120+i)
		h.clock.advance(10 * time.Second)
	}
	lockedNobody := *login("nobody", "x", 200)
	if lockedNobody != *lockedAdmin {
		t.Fatalf("unknown user locked = %+v, known = %+v", lockedNobody, lockedAdmin)
	}

	// The lock ends.
	h.clock.advance(userPolicy.lockFor)
	if r := login("admin", "a long password", 101); r.code != 200 {
		t.Fatalf("after lock = %+v", r)
	}
}

func TestSuccessKeepsOtherIPsFailures(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{hasUsers: true, password: "a long password"}
	h := newHarness(fa)
	login := func(password string, i int) int {
		rec := h.do(t, req{method: http.MethodPost, path: "/api/login",
			body: fmt.Sprintf(`{"username":"admin","password":%q}`, password), remote: fmt.Sprintf("192.0.2.%d:1", i)})
		h.clock.advance(10 * time.Second)
		return rec.Code
	}
	for i := range 7 {
		login("wrong", i+1)
	}
	if code := login("a long password", 50); code != 200 {
		t.Fatalf("success = %d", code)
	}
	// The success did not clear the seven failures: three more lock it.
	for i := range 3 {
		if code := login("wrong", 60+i); code != 401 {
			t.Fatalf("failure %d = %d", i, code)
		}
	}
	if code := login("a long password", 70); code != 429 {
		t.Fatalf("after ten failures = %d, want 429", code)
	}
}

func TestAuthEventsReported(t *testing.T) {
	t.Parallel()
	h := newHarness(&fakeAuth{hasUsers: true, password: "a long password"})
	h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"Admin","password":"wrong"}`})
	h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"admin","password":"a long password"}`})
	got := h.events.results(ActionLogin)
	if strings.Join(got, ",") != "failure,success" {
		t.Fatalf("events = %v", got)
	}
	for _, e := range h.events.events {
		if e.UserHash == "" || e.UserHash != h.events.events[0].UserHash || e.IP == "" {
			t.Errorf("event %+v lacks the user hash or IP, or the case changed the hash", e)
		}
	}
	if h.events.last().UserID == "" {
		t.Error("success event without user ID")
	}

	hs := newHarness(&fakeAuth{})
	hs.do(t, req{method: http.MethodPost, path: "/api/setup",
		body: `{"token":"guess","username":"admin","password":"a long password","vaultPassphrase":"vault passphrase"}`})
	if got := hs.events.results(ActionSetup); strings.Join(got, ",") != "failure" {
		t.Fatalf("setup events = %v", got)
	}
}

func TestSlogAuthEventsHaveNoSecrets(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	cfg := testConfig(nil)
	cfg.Auth = &fakeAuth{hasUsers: true, password: "correct horse battery"}
	cfg.Logger = slog.New(slog.NewJSONHandler(&buf, nil))
	h := harness{h: NewServer(cfg).Handler()}
	h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"alice-secret-name","password":"hunter2-password"}`})
	h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"admin","password":"correct horse battery"}`})

	out := buf.String()
	for _, secret := range []string{"alice-secret-name", "hunter2-password", "correct horse battery", SessionCookie} {
		if strings.Contains(out, secret) {
			t.Errorf("log contains %q: %s", secret, out)
		}
	}
	if !strings.Contains(out, `"result":"failure"`) || !strings.Contains(out, `"result":"success"`) || !strings.Contains(out, `"user_hash":"`) {
		t.Errorf("log lacks the events: %s", out)
	}
}

type httpResult struct {
	code  int
	body  string
	retry string
}
