package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

func TestCSRFTokenDerivation(t *testing.T) {
	t.Parallel()
	a, b := csrfToken("session-a"), csrfToken("session-b")
	if a != csrfToken("session-a") {
		t.Fatal("token is not stable for one session")
	}
	if a == b {
		t.Fatal("two sessions share a token")
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(a) {
		t.Fatalf("token %q is not 32 bytes of unpadded base64url", a)
	}
	if strings.Contains(a, "session-a") {
		t.Fatal("token contains the session token")
	}
}

// csrfHarness serves with a server log the test can read.
func csrfHarness(fa *fakeAuth) (harness, *bytes.Buffer) {
	var logs bytes.Buffer
	cfg := testConfig(fstest.MapFS{})
	cfg.Auth, cfg.Logger = fa, slog.New(slog.NewTextHandler(&logs, nil))
	cfg.RBAC = &fakeRBAC{grants: map[string]map[string]bool{"u-admin": {"manage_settings": true}}}
	return harness{h: NewServer(cfg).Handler(), auth: fa}, &logs
}

// TestEveryWriteNeedsCSRF (T19) walks every registered API route: each
// authenticated write refuses a valid session without its own CSRF token,
// before the handler runs.
func TestEveryWriteNeedsCSRF(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{}
	tok, _ := fa.newSession("admin", true)
	other, _ := fa.newSession("other", false)
	h, logs := csrfHarness(fa)
	s := NewServer(testConfig(fstest.MapFS{}))
	checked := 0
	for _, rt := range s.apiRoutes {
		method, path, _ := strings.Cut(rt.pattern, " ")
		if rt.access.kind == accessPublic || safeMethod(method) {
			continue
		}
		checked++
		path = wildcard.ReplaceAllString(path, "x")
		cases := map[string]req{
			"missing":       {csrf: "-"},
			"wrong":         {csrf: "not-the-token"},
			"other session": {csrf: csrfToken(other)},
			"session token": {csrf: tok},
			"repeated":      {header: http.Header{CSRFHeader: {csrfToken(tok)}}},
		}
		for name, c := range cases {
			c.method, c.path, c.body, c.cookie = method, path, "{}", tok
			c.ctype = routeCType(method, path)
			rec := h.do(t, c)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "CSRF") {
				t.Errorf("%s with %s token: status %d %s, want 403", rt.pattern, name, rec.Code, rec.Body)
			}
		}
	}
	if checked < 3 {
		t.Fatalf("only %d authenticated writes checked", checked)
	}
	if strings.Contains(logs.String(), csrfToken(tok)) || strings.Contains(logs.String(), tok) {
		t.Fatal("a token was logged")
	}
	if !strings.Contains(logs.String(), "csrf token rejected") {
		t.Fatal("rejections were not logged")
	}
}

func TestWriteWithCSRFTokenWorks(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{}
	tok, _ := fa.newSession("admin", true)
	h, _ := csrfHarness(fa)
	body := `{"idleSeconds":1800,"maxSeconds":43200}`
	rec := h.do(t, req{method: http.MethodPut, path: "/api/admin/session-policy", body: body, cookie: tok})
	if rec.Code != http.StatusOK {
		t.Fatalf("write with token: %d %s", rec.Code, rec.Body)
	}
}

// A user who must change their password still needs the token for it.
func TestRestrictedSessionNeedsCSRF(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{}
	tok := fa.restrictedSession()
	h := newHarness(fa)
	rec := h.do(t, req{method: http.MethodPost, path: "/api/password", cookie: tok, csrf: "-",
		body: `{"currentPassword":"x","newPassword":"y"}`})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "CSRF") {
		t.Fatalf("status %d %s, want CSRF 403", rec.Code, rec.Body)
	}
}

func csrfOfBody(t *testing.T, rec interface{ Bytes() []byte }) string {
	t.Helper()
	var s sessionJSON
	if err := json.Unmarshal(rec.Bytes(), &s); err != nil {
		t.Fatalf("session body: %v", err)
	}
	return s.CSRFToken
}

// Every session body carries the token of the session it belongs to, and a
// new session (setup, login, password change) gets a new one.
func TestSessionBodiesCarryCSRF(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{}
	h := newHarness(fa)
	rec := h.do(t, req{method: http.MethodPost, path: "/api/setup",
		body: `{"token":"setup-token","username":"admin","password":"a long password","vaultPassphrase":"vault passphrase"}`})
	setupTok := sessionCookie(t, rec).Value
	if got := csrfOfBody(t, rec.Body); got != csrfToken(setupTok) {
		t.Fatalf("setup body token %q", got)
	}

	rec = h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"admin","password":"a long password"}`})
	loginTok := sessionCookie(t, rec).Value
	loginCSRF := csrfOfBody(t, rec.Body)
	if loginCSRF != csrfToken(loginTok) || loginCSRF == csrfToken(setupTok) {
		t.Fatalf("login body token %q", loginCSRF)
	}

	rec = h.do(t, req{method: http.MethodGet, path: "/api/session", cookie: loginTok})
	if got := csrfOfBody(t, rec.Body); got != loginCSRF {
		t.Fatalf("session body token %q, want the login's", got)
	}

	rec = h.do(t, req{method: http.MethodPost, path: "/api/password", cookie: loginTok, csrf: loginCSRF,
		body: `{"currentPassword":"a long password","newPassword":"another long password"}`})
	if rec.Code != http.StatusOK {
		t.Fatalf("password change: %d %s", rec.Code, rec.Body)
	}
	newTok := sessionCookie(t, rec).Value
	newCSRF := csrfOfBody(t, rec.Body)
	if newCSRF != csrfToken(newTok) || newCSRF == loginCSRF {
		t.Fatalf("password change body token %q", newCSRF)
	}
	// The old token does not work with the new session.
	rec = h.do(t, req{method: http.MethodPost, path: "/api/password", cookie: newTok, csrf: loginCSRF,
		body: `{"currentPassword":"another long password","newPassword":"a third long password"}`})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("old token after password change: %d", rec.Code)
	}
}

func TestLogoutChecksCSRFForValidSession(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{}
	tok, _ := fa.newSession("admin", true)
	h := newHarness(fa)

	rec := h.do(t, req{method: http.MethodPost, path: "/api/logout", cookie: tok, csrf: "-"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("logout without token: %d", rec.Code)
	}
	if rec := h.do(t, req{method: http.MethodGet, path: "/api/session", cookie: tok}); rec.Code != http.StatusOK {
		t.Fatalf("session ended by a logout without token: %d", rec.Code)
	}
	if rec := h.do(t, req{method: http.MethodPost, path: "/api/logout", cookie: tok}); rec.Code != http.StatusNoContent {
		t.Fatalf("logout with token: %d", rec.Code)
	}
	// An unknown or ended session is only cleared, token or not.
	if rec := h.do(t, req{method: http.MethodPost, path: "/api/logout", cookie: tok, csrf: "-"}); rec.Code != http.StatusNoContent {
		t.Fatalf("logout of an ended session: %d", rec.Code)
	}
	if rec := h.do(t, req{method: http.MethodPost, path: "/api/logout"}); rec.Code != http.StatusNoContent {
		t.Fatalf("logout without cookie: %d", rec.Code)
	}
}

// The Origin check stays in front: a cross-site write with the right token
// is still refused.
func TestOriginCheckedBeforeCSRF(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{}
	tok, _ := fa.newSession("admin", true)
	h := newHarness(fa)
	rec := h.do(t, req{method: http.MethodPost, path: "/api/logout", cookie: tok, origin: "http://evil.example"})
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "CSRF") {
		t.Fatalf("foreign origin: %d %s, want the Origin 403", rec.Code, rec.Body)
	}
}
