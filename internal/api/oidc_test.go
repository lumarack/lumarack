package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/oidc"
)

// fakeOIDC is a scripted OIDC service.
type fakeOIDC struct {
	startErr    error
	callbackErr error
	outcome     oidc.Outcome
	linkErr     error
	confirmErr  error
	pendingErr  error

	gotHandle, gotState, gotCode, gotIDPError, gotSession string
}

func (f *fakeOIDC) Providers() []oidc.Public { return []oidc.Public{{ID: "corp", Name: "Corp SSO"}} }

func (f *fakeOIDC) Start(context.Context, string) (string, string, error) {
	if f.startErr != nil {
		return "", "", f.startErr
	}
	return "https://idp.example.com/authorize?state=s", "handle-1", nil
}

func (f *fakeOIDC) StartLink(_ context.Context, _, _, sessionRef string, pw []byte) (string, string, error) {
	f.gotSession = sessionRef
	if string(pw) != "right" {
		return "", "", auth.ErrInvalidCredentials
	}
	if f.linkErr != nil {
		return "", "", f.linkErr
	}
	return "https://idp.example.com/authorize?prompt=login", "handle-2", nil
}

func (f *fakeOIDC) Callback(_ context.Context, _, handle, state, code, idpErr, _ string) (oidc.Outcome, error) {
	f.gotHandle, f.gotState, f.gotCode, f.gotIDPError = handle, state, code, idpErr
	return f.outcome, f.callbackErr
}

func (f *fakeOIDC) PendingLink(_, sessionRef string) (oidc.Pending, error) {
	f.gotSession = sessionRef
	if f.pendingErr != nil {
		return oidc.Pending{}, f.pendingErr
	}
	return oidc.Pending{Provider: "corp", ProviderName: "Corp SSO", Subject: "sub-1", Name: "Alice"}, nil
}

func (f *fakeOIDC) ConfirmLink(_ context.Context, _, sessionRef, _ string) error {
	f.gotSession = sessionRef
	return f.confirmErr
}

func oidcHarness(t *testing.T, fo *fakeOIDC) harness {
	t.Helper()
	fa := &fakeAuth{password: "right"}
	c := &testClock{t: testHarnessTime}
	cfg := testConfig(fstest.MapFS{})
	cfg.Auth, cfg.Now, cfg.OIDC = fa, c.now, fo
	ev := &eventRecorder{}
	cfg.AuthEvents = ev
	return harness{h: NewServer(cfg).Handler(), auth: fa, clock: c, events: ev}
}

var testHarnessTime = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func cookieNamed(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestOIDCRoutesAbsentWithoutConfig(t *testing.T) {
	t.Parallel()
	h := newHarness(&fakeAuth{})
	for _, p := range []string{"/auth/oidc/corp/start", "/auth/oidc/corp/callback", "/api/auth/oidc/providers"} {
		// Served by the static handler (here without a built UI), not by OIDC.
		rec := h.do(t, req{method: http.MethodGet, path: p})
		if rec.Code == http.StatusSeeOther || rec.Code == http.StatusOK || rec.Code == http.StatusForbidden || cookieNamed(rec, OIDCCookie) != nil {
			t.Errorf("%s = %d, served without OIDC configured", p, rec.Code)
		}
	}
}

func TestOIDCStart(t *testing.T) {
	t.Parallel()
	fo := &fakeOIDC{}
	h := oidcHarness(t, fo)
	// A navigation, also when it comes from another site (a link in a mail).
	rec := h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/start", header: http.Header{"Sec-Fetch-Site": {"cross-site"}}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "https://idp.example.com/authorize?state=s" {
		t.Fatalf("start = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	c := cookieNamed(rec, OIDCCookie)
	if c == nil || c.Value != "handle-1" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode ||
		c.Path != "/" || c.Domain != "" || c.MaxAge != 600 {
		t.Fatalf("attempt cookie = %+v", c)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the redirect is cacheable")
	}
	// Five starts a minute per client.
	for range 4 {
		h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/start"})
	}
	if rec := h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/start"}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("sixth start = %d", rec.Code)
	}
	// Not on another Host.
	hr := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/oidc/corp/start", nil)
	hr.Host = "evil.example.net"
	other := httptest.NewRecorder()
	h.h.ServeHTTP(other, hr)
	if other.Code != http.StatusMisdirectedRequest {
		t.Fatalf("start on another host = %d", other.Code)
	}
}

func TestOIDCStartErrors(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err  error
		want int
	}{
		"unknown provider": {oidc.ErrUnknownProvider, http.StatusNotFound},
		"busy":             {oidc.ErrBusy, http.StatusServiceUnavailable},
		"unavailable":      {oidc.ErrUnavailable, http.StatusBadGateway},
		"internal":         {errors.New("boom SECRET"), http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := oidcHarness(t, &fakeOIDC{startErr: tc.err})
			rec := h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/start"})
			if rec.Code != tc.want || strings.Contains(rec.Body.String(), "SECRET") || cookieNamed(rec, OIDCCookie) != nil {
				t.Fatalf("start = %d %q", rec.Code, rec.Body)
			}
		})
	}
}

func TestOIDCCallbackLogin(t *testing.T) {
	t.Parallel()
	fo := &fakeOIDC{outcome: oidc.Outcome{Token: "session-token"}}
	h := oidcHarness(t, fo)
	hr := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/oidc/corp/callback?state=st&code=cd", nil)
	hr.Header.Set("Sec-Fetch-Site", "cross-site")                   // the provider's redirect
	hr.AddCookie(&http.Cookie{Name: OIDCCookie, Value: "handle-1"}) // #nosec G124 -- request side
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, hr)
	if rec.Code != http.StatusOK || fo.gotHandle != "handle-1" || fo.gotState != "st" || fo.gotCode != "cd" {
		t.Fatalf("callback = %d, got %+v", rec.Code, fo)
	}
	s := sessionCookie(t, rec)
	if s == nil || s.Value != "session-token" || s.SameSite != http.SameSiteStrictMode || !s.HttpOnly || !s.Secure {
		t.Fatalf("session cookie = %+v", s)
	}
	if a := cookieNamed(rec, OIDCCookie); a == nil || a.MaxAge >= 0 {
		t.Fatalf("attempt cookie not cleared: %+v", a)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `http-equiv="refresh"`) || strings.Contains(strings.ToLower(body), "<script") {
		t.Fatalf("page = %s", body)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "sandbox") {
		t.Fatalf("CSP = %q", csp)
	}
}

func TestOIDCCallbackRefusal(t *testing.T) {
	t.Parallel()
	fo := &fakeOIDC{callbackErr: &oidc.Refusal{Reason: oidc.ReasonStateMismatch}}
	h := oidcHarness(t, fo)
	rec := h.do(t, req{method: http.MethodGet, path: `/auth/oidc/corp/callback?error=%3Cscript%3Ealert(1)%3C/script%3E&state=%3Cb%3E`})
	body := rec.Body.String()
	if rec.Code != http.StatusForbidden || !strings.Contains(body, "state_mismatch") || strings.Contains(body, "script") ||
		strings.Contains(body, "<b>") || sessionCookie(t, rec) != nil {
		t.Fatalf("refusal = %d %s", rec.Code, body)
	}
	if fo.gotIDPError != "<script>alert(1)</script>" { // passed on, never echoed
		t.Fatalf("idp error = %q", fo.gotIDPError)
	}
	fo.callbackErr = &oidc.Refusal{Reason: oidc.ReasonThrottled}
	if rec := h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/callback"}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("throttled = %d", rec.Code)
	}
	fo.callbackErr = errors.New("db exploded SECRET")
	rec = h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/callback"})
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "SECRET") {
		t.Fatalf("internal = %d %s", rec.Code, rec.Body)
	}
}

func TestOIDCCallbackThrottle(t *testing.T) {
	t.Parallel()
	fo := &fakeOIDC{callbackErr: &oidc.Refusal{Reason: oidc.ReasonStateMismatch}}
	h := oidcHarness(t, fo)
	var last int
	for range loginPerIP + 1 {
		last = h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/callback"}).Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("callback %d = %d", loginPerIP+1, last)
	}
}

func TestOIDCCallbackLinkKeepsAttempt(t *testing.T) {
	t.Parallel()
	h := oidcHarness(t, &fakeOIDC{outcome: oidc.Outcome{Link: true}})
	rec := h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/callback?state=s&code=c"})
	if rec.Code != http.StatusOK || sessionCookie(t, rec) != nil || cookieNamed(rec, OIDCCookie) != nil {
		t.Fatalf("link callback = %d, cookies %v", rec.Code, rec.Result().Cookies())
	}
}

func TestOIDCProvidersPublic(t *testing.T) {
	t.Parallel()
	h := oidcHarness(t, &fakeOIDC{})
	rec := h.do(t, req{method: http.MethodGet, path: "/api/auth/oidc/providers"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `{"providers":[{"id":"corp","name":"Corp SSO"}]}`) {
		t.Fatalf("providers = %d %s", rec.Code, rec.Body)
	}
}

func TestOIDCLinkRoutes(t *testing.T) {
	t.Parallel()
	fo := &fakeOIDC{}
	h := oidcHarness(t, fo)
	fa := h.auth
	token, _ := fa.newSession("alice", false)

	for _, r := range []req{
		{method: http.MethodPost, path: "/api/auth/oidc/corp/link", body: `{"password":"right"}`},
		{method: http.MethodGet, path: "/api/auth/oidc/link/pending"},
		{method: http.MethodPost, path: "/api/auth/oidc/link/confirm", body: `{}`},
	} {
		if rec := h.do(t, r); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without a session = %d", r.method, r.path, rec.Code)
		}
	}
	// The password is checked: wrong is 403, and counts like a login failure.
	rec := h.do(t, req{method: http.MethodPost, path: "/api/auth/oidc/corp/link", body: `{"password":"wrong"}`, cookie: token})
	if rec.Code != http.StatusForbidden || cookieNamed(rec, OIDCCookie) != nil {
		t.Fatalf("wrong password = %d %s", rec.Code, rec.Body)
	}
	if got := h.events.results(ActionOIDCLink); len(got) == 0 {
		t.Fatal("a wrong password was not reported")
	}
	// Without the CSRF token it is refused before the password is read.
	if rec := h.do(t, req{method: http.MethodPost, path: "/api/auth/oidc/corp/link", body: `{"password":"right"}`, cookie: token, csrf: "-"}); rec.Code != http.StatusForbidden {
		t.Fatalf("no CSRF token = %d", rec.Code)
	}
	rec = h.do(t, req{method: http.MethodPost, path: "/api/auth/oidc/corp/link", body: `{"password":"right"}`, cookie: token})
	c := cookieNamed(rec, OIDCCookie)
	if rec.Code != 200 || c == nil || c.Value != "handle-2" || !strings.Contains(rec.Body.String(), "prompt=login") ||
		fo.gotSession != sessionRef(token) {
		t.Fatalf("link = %d %s, session %q", rec.Code, rec.Body, fo.gotSession)
	}

	// Pending: needs the attempt cookie.
	rec = h.do(t, req{method: http.MethodGet, path: "/api/auth/oidc/link/pending", cookie: token})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("pending without the attempt cookie = %d", rec.Code)
	}
	withAttempt := func(r req) *httptest.ResponseRecorder {
		hr := httptest.NewRequestWithContext(t.Context(), r.method, r.path, strings.NewReader(r.body))
		hr.Header.Set("Origin", "http://"+testHost)
		hr.Header.Set("Content-Type", "application/json")
		hr.AddCookie(&http.Cookie{Name: SessionCookie, Value: token})   // #nosec G124 -- request side
		hr.AddCookie(&http.Cookie{Name: OIDCCookie, Value: "handle-2"}) // #nosec G124 -- request side
		if r.method != http.MethodGet {
			hr.Header.Set(CSRFHeader, csrfToken(token))
		}
		out := httptest.NewRecorder()
		h.h.ServeHTTP(out, hr)
		return out
	}
	rec = withAttempt(req{method: http.MethodGet, path: "/api/auth/oidc/link/pending"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"subject":"sub-1"`) || fo.gotSession != sessionRef(token) {
		t.Fatalf("pending = %d %s", rec.Code, rec.Body)
	}
	fo.pendingErr = oidc.ErrNoPendingLink
	if rec = withAttempt(req{method: http.MethodGet, path: "/api/auth/oidc/link/pending"}); rec.Code != http.StatusNotFound {
		t.Fatalf("pending for another session = %d", rec.Code)
	}

	for err, want := range map[error]int{
		nil:                       http.StatusNoContent,
		oidc.ErrNoPendingLink:     http.StatusNotFound,
		auth.ErrIdentityTaken:     http.StatusConflict,
		auth.ErrAlreadyLinked:     http.StatusConflict,
		auth.ErrDisabled:          http.StatusForbidden,
		errors.New("boom SECRET"): http.StatusInternalServerError,
	} {
		fo.confirmErr = err
		rec = withAttempt(req{method: http.MethodPost, path: "/api/auth/oidc/link/confirm", body: `{}`})
		if rec.Code != want || strings.Contains(rec.Body.String(), "SECRET") {
			t.Errorf("confirm with %v = %d %s, want %d", err, rec.Code, rec.Body, want)
		}
	}
	// Confirming needs the CSRF token like every write.
	hr := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/oidc/link/confirm", strings.NewReader(`{}`))
	hr.Header.Set("Origin", "http://"+testHost)
	hr.Header.Set("Content-Type", "application/json")
	hr.AddCookie(&http.Cookie{Name: SessionCookie, Value: token})   // #nosec G124 -- request side
	hr.AddCookie(&http.Cookie{Name: OIDCCookie, Value: "handle-2"}) // #nosec G124 -- request side
	out := httptest.NewRecorder()
	h.h.ServeHTTP(out, hr)
	if out.Code != http.StatusForbidden {
		t.Fatalf("confirm without CSRF = %d", out.Code)
	}
}

func TestOIDCRoutesDeclared(t *testing.T) {
	t.Parallel()
	cfg := testConfig(fstest.MapFS{})
	cfg.RBAC = &fakeRBAC{}
	cfg.OIDC = &fakeOIDC{}
	s := NewServer(cfg)
	seen := map[string]access{}
	for _, r := range s.apiRoutes {
		seen[r.pattern] = r.access
	}
	for _, p := range []string{"GET /auth/oidc/{provider}/start", "GET /auth/oidc/{provider}/callback"} {
		if seen[p].kind != accessNavigation {
			t.Errorf("%s is %v, want navigation", p, seen[p])
		}
	}
	for _, p := range []string{"POST /api/auth/oidc/{provider}/link", "GET /api/auth/oidc/link/pending", "POST /api/auth/oidc/link/confirm"} {
		if seen[p].kind != accessAuthenticated {
			t.Errorf("%s is %v, want authenticated", p, seen[p])
		}
	}
}

func TestNavigationDeclarationPanics(t *testing.T) {
	t.Parallel()
	for _, pattern := range []string{"POST /auth/oidc/x/start", "GET /api/auth/oidc/x/start", "GET /other/x"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%q was accepted as a navigation route", pattern)
				}
			}()
			newRouter(&fakeAuth{}, denyAll{}, nil, discardLogger(), time.Now).declare(pattern, navigation())
		}()
	}
}

func TestOIDCRoutesRefusedOnDesktop(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"GET /auth/oidc/{provider}/start", "GET /auth/oidc/{provider}/callback",
		"GET /api/auth/oidc/providers", "POST /api/auth/oidc/{provider}/link", "POST /api/auth/oidc/link/confirm"} {
		if !refusedOnDesktop(p) {
			t.Errorf("%s is served on the desktop", p)
		}
	}
}
