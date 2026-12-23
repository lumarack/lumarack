package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/lumarack/lumarack/internal/core/auth"
)

func (f *fakeAuth) ChangePassword(_ context.Context, userID, ref string, current, next []byte, _ string) (string, auth.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	known := false
	for tok := range f.sessions {
		known = known || sessionRef(tok) == ref
	}
	switch {
	case !known:
		return "", auth.Session{}, auth.ErrSessionInvalid
	case f.changeErr != nil:
		return "", auth.Session{}, f.changeErr
	case len(next) < auth.MinPasswordLen:
		return "", auth.Session{}, auth.ErrWeakPassword
	case userID != "u-admin" || string(current) != f.password:
		return "", auth.Session{}, auth.ErrInvalidCredentials
	case string(current) == string(next):
		return "", auth.Session{}, auth.ErrSamePassword
	}
	f.password = string(next)
	for tok, s := range f.sessions {
		if s.User.ID == userID {
			delete(f.sessions, tok)
		}
	}
	token, s := f.newSession("admin", true)
	return token, s, nil
}

// restrictedSession adds a session whose user must change the password.
func (f *fakeAuth) restrictedSession() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	tok, s := f.newSession("admin", true)
	s.User.PasswordChangeRequired = true
	f.sessions[tok] = s
	return tok
}

// A session that must change its password reaches only the reviewed
// routes; every other authenticated route answers 403 before it runs.
func TestRestrictedSessionRoutes(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{hasUsers: true, password: "the reset password"}
	cfg := testConfig(fstest.MapFS{})
	cfg.Auth = fa
	s := NewServer(cfg)
	h := s.Handler()
	tok := fa.restrictedSession()
	checked := 0
	for _, rt := range s.apiRoutes {
		if rt.access.kind == accessPublic {
			continue
		}
		method, path, _ := strings.Cut(rt.pattern, " ")
		path = strings.ReplaceAll(path, "{"+workspacePathValue+"}", "w1")
		r := httptest.NewRequestWithContext(t.Context(), method, "http://"+testHost+path, strings.NewReader("{}"))
		r.Header.Set("Origin", "http://"+testHost)
		r.Header.Set("Content-Type", "application/json")
		for k, v := range routeHeader(method, path) { // reaches WebSocket and stream routes' session check
			r.Header[k] = v
		}
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: tok}) // #nosec G124 -- request side
		r.Header.Set(CSRFHeader, csrfToken(tok))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		blocked := rec.Code == http.StatusForbidden && strings.Contains(rec.Body.String(), passwordChangeRequiredMsg)
		if blocked == passwordChangeRoutes[rt.pattern] {
			t.Errorf("%s: status %d %s; allowed while restricted: %v", rt.pattern, rec.Code, rec.Body, passwordChangeRoutes[rt.pattern])
		}
		checked++
	}
	if checked < 4 {
		t.Fatalf("only %d authenticated routes checked", checked)
	}
	for p := range passwordChangeRoutes {
		if reviewedRoutes[p] != "authenticated" {
			t.Errorf("%s is allowed while restricted but is not a reviewed authenticated route", p)
		}
	}
}

func TestChangePassword(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{hasUsers: true, password: "the reset password"}
	h := newHarness(fa)
	tok := fa.restrictedSession()
	change := func(cookie, current, next string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"currentPassword":%q,"newPassword":%q}`, current, next)
		return h.do(t, req{method: http.MethodPost, path: "/api/password", body: body, cookie: cookie})
	}

	if rec := h.do(t, req{method: http.MethodGet, path: "/api/session", cookie: tok}); !strings.Contains(rec.Body.String(), `"passwordChangeRequired":true`) {
		t.Fatalf("session = %d %s", rec.Code, rec.Body)
	}
	if rec := change("", "the reset password", "my new password!"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("without a session: %d", rec.Code)
	}
	if rec := change(tok, "the reset password", "short"); rec.Code != http.StatusBadRequest {
		t.Fatalf("weak password: %d %s", rec.Code, rec.Body)
	}
	if rec := change(tok, "the reset password", "the reset password"); rec.Code != http.StatusBadRequest {
		t.Fatalf("same password: %d %s", rec.Code, rec.Body)
	}
	if rec := change(tok, "wrong password", "my new password!"); rec.Code != http.StatusForbidden || sessionCookie(t, rec) != nil {
		t.Fatalf("wrong current password: %d %s", rec.Code, rec.Body)
	}
	if got := h.events.results(ActionPasswordChange); strings.Join(got, ",") != "failure" {
		t.Fatalf("events = %v", got)
	}
	if ev := h.events.last(); ev.UserID != "u-admin" {
		t.Fatalf("failure event user = %q", ev.UserID)
	}

	rec := change(tok, "the reset password", "my new password!")
	if rec.Code != http.StatusOK {
		t.Fatalf("change: %d %s", rec.Code, rec.Body)
	}
	var got sessionJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.PasswordChangeRequired || got.User.ID != "u-admin" {
		t.Fatalf("change answered %s (%v)", rec.Body, err)
	}
	c := sessionCookie(t, rec)
	if c == nil || c.Value == "" || c.Value == tok {
		t.Fatal("change did not set a new session cookie")
	}
	if rec := h.do(t, req{method: http.MethodGet, path: "/api/session", cookie: tok}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old session after change: %d", rec.Code)
	}
	if rec := h.do(t, req{method: http.MethodGet, path: "/api/session", cookie: c.Value}); rec.Code != http.StatusOK {
		t.Fatalf("new session: %d", rec.Code)
	}
}

// Wrong current passwords share the login backoff and lockout for the user,
// in both directions.
func TestChangePasswordSharesLoginLockout(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{hasUsers: true, password: "a long password"}
	h := newHarness(fa)
	tok, _ := fa.newSession("admin", true)
	for i := range userPolicy.lockAfter {
		rec := h.do(t, req{method: http.MethodPost, path: "/api/password", cookie: tok,
			remote: fmt.Sprintf("192.0.2.%d:1000", i+1),
			body:   `{"currentPassword":"guess","newPassword":"a new long password"}`})
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("guess %d: %d %s", i, rec.Code, rec.Body)
		}
		h.clock.advance(userPolicy.maxDelay)
	}
	if got := h.events.results(ActionPasswordChange); !strings.Contains(strings.Join(got, ","), ResultLockout) {
		t.Fatalf("no lockout after %d guesses: %v", userPolicy.lockAfter, got)
	}
	rec := h.do(t, req{method: http.MethodPost, path: "/api/login", remote: "198.51.100.1:1000",
		body: `{"username":"admin","password":"a long password"}`})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("login after password-change guesses: %d %s", rec.Code, rec.Body)
	}
	rec = h.do(t, req{method: http.MethodPost, path: "/api/password", cookie: tok, remote: "198.51.100.2:1000",
		body: `{"currentPassword":"a long password","newPassword":"a new long password"}`})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("change while locked: %d %s", rec.Code, rec.Body)
	}
}

func TestPasswordBodyRedacted(t *testing.T) {
	t.Parallel()
	b := passwordBody{CurrentPassword: "current-secret", NewPassword: "new-secret"}
	js, _ := json.Marshal(b)
	for _, out := range []string{fmt.Sprint(b), fmt.Sprintf("%+v %#v %d %x", b, b, b, b), string(js), fmt.Sprint(b.LogValue())} {
		if strings.Contains(out, "secret") {
			t.Fatalf("password in %q", out)
		}
	}
}

// Losing a race with a reset is a conflict, not a wrong password: no
// backoff is spent and the event says so.
func TestChangePasswordConflict(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{hasUsers: true, password: "a long password", changeErr: auth.ErrPasswordChanged}
	h := newHarness(fa)
	tok, _ := fa.newSession("admin", true)
	for range userPolicy.lockAfter + 1 {
		rec := h.do(t, req{method: http.MethodPost, path: "/api/password", cookie: tok,
			body: `{"currentPassword":"a long password","newPassword":"a new long password"}`})
		if rec.Code != http.StatusConflict {
			t.Fatalf("conflict: %d %s", rec.Code, rec.Body)
		}
	}
	for _, r := range h.events.results(ActionPasswordChange) {
		if r != ResultConflict {
			t.Fatalf("events = %v", h.events.results(ActionPasswordChange))
		}
	}
	if rec := h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"admin","password":"a long password"}`}); rec.Code != http.StatusOK {
		t.Fatalf("login after conflicts: %d %s", rec.Code, rec.Body)
	}
}

// Refusals of a restricted session are audited like other denials.
func TestRestrictedSessionDenialAudited(t *testing.T) {
	t.Parallel()
	rec := &auditRecorder{}
	fa := &fakeAuth{hasUsers: true}
	h := newAuditHarness(fa, rec)
	tok := fa.restrictedSession()
	if r := h.do(t, req{method: http.MethodGet, path: "/api/vault/status", cookie: tok}); r.Code != http.StatusForbidden {
		t.Fatalf("status = %d", r.Code)
	}
	want := ActionAccessDenied + " denied route:GET /api/vault/status"
	if got := rec.summary(); len(got) != 1 || got[0] != want {
		t.Fatalf("events %q, want %q", got, want)
	}
	if d := rec.events[0].Details["reason"]; d != "password_change_required" {
		t.Fatalf("reason = %v", d)
	}
}
