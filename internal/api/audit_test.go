package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// auditRecorder collects audit events; when fail is set, Append fails.
type auditRecorder struct {
	mu       sync.Mutex
	events   []audit.Event
	fail     error
	ctxAlive bool // the last Append's context was not cancelled
}

func (a *auditRecorder) Append(ctx context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ctxAlive = ctx.Err() == nil
	if a.fail != nil {
		return a.fail
	}
	a.events = append(a.events, e)
	return nil
}

func (a *auditRecorder) summary() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, e := range a.events {
		out = append(out, e.Action+" "+e.Result+" "+e.Target)
	}
	return out
}

func newAuditHarness(fa *fakeAuth, rec *auditRecorder) harness {
	c := &testClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	cfg := testConfig(fstest.MapFS{})
	cfg.Auth, cfg.Now, cfg.Audit = fa, c.now, rec
	cfg.UsernameKey = []byte("0123456789abcdef0123456789abcdef")
	return harness{h: NewServer(cfg).Handler(), auth: fa, clock: c}
}

func TestAuthEventsAreAudited(t *testing.T) {
	t.Parallel()
	rec := &auditRecorder{}
	h := newAuditHarness(&fakeAuth{}, rec)
	setupBody := `{"token":"setup-token","username":"admin","password":"correct horse battery","vaultPassphrase":"vault pass phrase"}`
	h.do(t, req{method: http.MethodPost, path: "/api/setup", body: strings.Replace(setupBody, "setup-token", "wrong-token", 1)})
	h.do(t, req{method: http.MethodPost, path: "/api/setup", body: setupBody})
	h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"alice-secret-name","password":"hunter2-password"}`})
	login := h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"admin","password":"correct horse battery"}`})
	if login.Code != http.StatusOK {
		t.Fatalf("login: %d %s", login.Code, login.Body)
	}

	uh := newUserHasher([]byte("0123456789abcdef0123456789abcdef"))
	want := []string{
		"auth.setup failure user_hash:" + uh.hash("admin"),
		"auth.setup success user:u-admin",
		"auth.login failure user_hash:" + uh.hash("alice-secret-name"),
		"auth.login success user:u-admin",
	}
	if got := rec.summary(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	raw, err := json.Marshal(rec.events)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"alice-secret-name", "hunter2-password", "correct horse battery", "vault pass phrase",
		"setup-token", "wrong-token", "token-"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("audit events contain %q: %s", secret, raw)
		}
	}
	if e := rec.events[3]; e.UserID != "u-admin" || e.Details["ip"] == "" || e.Details["user_hash"] != uh.hash("admin") {
		t.Errorf("success event = %+v", e)
	}
}

// A refused request whose client has gone away is still audited.
func TestAuthEventSurvivesCancelledRequest(t *testing.T) {
	t.Parallel()
	rec := &auditRecorder{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	ev := auditAuthEvents{audit: rec, logger: discardLogger()}
	if err := ev.AuthEvent(ctx, AuthEvent{Action: ActionLogin, Result: ResultFailure, IP: "192.0.2.1", UserHash: "h"}); err != nil {
		t.Fatal(err)
	}
	if !rec.ctxAlive {
		t.Fatal("audit write ran on the cancelled request context")
	}
}

// Success fails closed: if the audit event cannot be written, the new
// session is revoked and the client gets 500 and no cookie.
func TestUnauditedSuccessIsRevoked(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, path, body string }{
		{"login", "/api/login", `{"username":"admin","password":"a long password"}`},
		{"setup", "/api/setup", `{"token":"setup-token","username":"admin","password":"a long password","vaultPassphrase":"vault pass phrase"}`},
	} {
		fa := &fakeAuth{}
		if tc.name == "login" {
			fa.hasUsers, fa.password = true, "a long password"
		}
		h := newAuditHarness(fa, &auditRecorder{fail: errors.New("disk full")})
		resp := h.do(t, req{method: http.MethodPost, path: tc.path, body: tc.body})
		if resp.Code != http.StatusInternalServerError || resp.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s: status %d, cookie %q", tc.name, resp.Code, resp.Header().Get("Set-Cookie"))
		}
		if fa.revoked != 1 || len(fa.sessions) != 0 {
			t.Errorf("%s: revoked %d, sessions left %d", tc.name, fa.revoked, len(fa.sessions))
		}
	}

	// A refusal whose event cannot be written is answered as usual.
	h := newAuditHarness(&fakeAuth{hasUsers: true, password: "a long password"}, &auditRecorder{fail: errors.New("disk full")})
	if resp := h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"admin","password":"nope"}`}); resp.Code != http.StatusUnauthorized {
		t.Errorf("failure with audit down: status %d", resp.Code)
	}
}

func TestLogoutPassesClientIP(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{}
	tok, _ := fa.newSession("op", false)
	h := newAuditHarness(fa, &auditRecorder{})
	if resp := h.do(t, req{method: http.MethodPost, path: "/api/logout", cookie: tok}); resp.Code != http.StatusNoContent {
		t.Fatalf("logout: %d", resp.Code)
	}
	if fa.logoutIP == "" {
		t.Fatal("logout did not get the client IP")
	}
}

func TestDenialsAreAuditedAndGated(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{}
	tok, _ := fa.newSession("op", false)
	fr := &fakeRBAC{member: map[string]map[string]bool{"u-op": {"w1": true}}}
	rec := &auditRecorder{}
	c := &testClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	rt := newRouter(fa, fr, rec, discardLogger(), c.now)
	noop := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	rt.handle("POST /api/w/{workspace}/power", workspace(rbac.PermPower), noop)
	rt.handle("GET /api/vault", instance(rbac.PermManageVault), noop)

	call := func(method, path string) int {
		r := httptest.NewRequestWithContext(t.Context(), method, path, nil)
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: tok}) // #nosec G124 -- request side
		r.Header.Set(CSRFHeader, csrfToken(tok))
		w := httptest.NewRecorder()
		rt.ServeHTTP(w, r)
		return w.Code
	}
	for range 3 {
		if code := call("POST", "/api/w/w1/power"); code != http.StatusForbidden {
			t.Fatalf("forbidden: %d", code)
		}
	}
	if code := call("POST", "/api/w/"+strings.Repeat("x", 100)+"/power"); code != http.StatusNotFound {
		t.Fatalf("non-member: %d", code)
	}
	call("GET", "/api/vault")
	call("POST", "/api/w/w9/power")
	want := []string{
		"access.denied denied route:POST /api/w/{workspace}/power",
		"access.denied denied route:POST /api/w/{workspace}/power",
		"access.denied denied route:GET /api/vault",
	}
	if got := rec.summary(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// A member's verified workspace is the event's workspace; a probed one
	// is only a detail, and only when it is a plausible ID.
	if e := rec.events[0]; e.WorkspaceID != "w1" || e.Details["reason"] != "forbidden" || e.Details["permission"] != string(rbac.PermPower) {
		t.Errorf("forbidden event = %+v", e)
	}
	if e := rec.events[1]; e.WorkspaceID != "" || e.Details["reason"] != "not_member" || e.Details["requested_workspace"] != nil {
		t.Errorf("over-long workspace recorded: %+v", e)
	}

	// Within the window, a second non-member probe is suppressed.
	if len(rec.events) != 3 {
		t.Fatalf("events = %d, want 3", len(rec.events))
	}

	c.advance(time.Minute)
	call("POST", "/api/w/w1/power")
	if e := rec.events[len(rec.events)-1]; e.Details["suppressed"] != 2 || e.UserID != "u-op" {
		t.Errorf("event after window = %+v", e)
	}
}

// A flood of wrong passwords from many clients and usernames adds a bounded
// number of failure rows.
func TestFailureEventsAreBounded(t *testing.T) {
	t.Parallel()
	rec := &auditRecorder{}
	h := newAuditHarness(&fakeAuth{hasUsers: true, password: "a long password"}, rec)
	for i := 0; i < 400; i++ {
		h.do(t, req{method: http.MethodPost, path: "/api/login", remote: fmt.Sprintf("192.0.2.%d:1234", i%250),
			body: fmt.Sprintf(`{"username":"user%d","password":"nope"}`, i)})
	}
	n := len(rec.summary())
	if n == 0 || n > failureEventKeys*pairPolicy.lockAfter {
		t.Fatalf("%d failure events for 400 attempts", n)
	}
	if n >= 400 {
		t.Fatalf("failures not gated: %d events", n)
	}
}
