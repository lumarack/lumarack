package api

import (
	"context"
	"errors"
	"fmt"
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
	// linkPassword is accepted by StartLink besides "right".
	linkPassword string
	startErr     error
	callbackErr  error
	outcome      oidc.Outcome
	linkErr      error
	confirmErr   error
	pendingErr   error

	gotHandle, gotState, gotCode, gotIDPError, gotSession, gotHeld, gotPurpose string

	throttled []string // provider and client of each throttled event
}

func (f *fakeOIDC) CallbackThrottled(_ context.Context, provider, ip string, _ int) {
	f.throttled = append(f.throttled, provider+" "+ip)
}

func (f *fakeOIDC) Providers() []oidc.Public { return []oidc.Public{{ID: "corp", Name: "Corp SSO"}} }

func (f *fakeOIDC) Start(_ context.Context, _, heldRef string) (string, string, error) {
	f.gotHeld = heldRef
	if f.startErr != nil {
		return "", "", f.startErr
	}
	return "https://idp.example.com/authorize?state=s", "handle-1", nil
}

func (f *fakeOIDC) StartConfirm(_ context.Context, provider, _, sessionRef, purpose string) (string, string, error) {
	f.gotSession, f.gotPurpose = sessionRef, purpose
	if f.startErr != nil {
		return "", "", f.startErr
	}
	return "https://idp.example.com/authorize?prompt=login&confirm=" + provider, "handle-3", nil
}

func (f *fakeOIDC) StartLink(_ context.Context, _, _, sessionRef string, pw []byte) (string, string, error) {
	f.gotSession = sessionRef
	if string(pw) != "right" && (f.linkPassword == "" || string(pw) != f.linkPassword) {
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

// A refusal that did not use up the attempt leaves the attempt cookie alone,
// so a cross-site navigation cannot end a sign-in in progress (review L1).
func TestOIDCCallbackRefusalKeepsCookieUnlessConsumed(t *testing.T) {
	t.Parallel()
	fo := &fakeOIDC{callbackErr: &oidc.Refusal{Reason: oidc.ReasonStateMismatch}}
	h := oidcHarness(t, fo)
	rec := h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/callback?state=bogus"})
	if rec.Code != http.StatusForbidden || cookieNamed(rec, OIDCCookie) != nil {
		t.Fatalf("unconsumed refusal = %d, cookie %+v", rec.Code, cookieNamed(rec, OIDCCookie))
	}
	fo.callbackErr = &oidc.Refusal{Reason: oidc.ReasonIDPError, Consumed: true}
	rec = h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/callback?state=s"})
	if c := cookieNamed(rec, OIDCCookie); c == nil || c.MaxAge >= 0 {
		t.Fatalf("consumed refusal did not clear the cookie: %+v", c)
	}
}

// Another site cannot replace the attempt cookie of a sign-in or pending link
// in progress (review L1).
func TestOIDCStartCrossSiteKeepsPendingAttempt(t *testing.T) {
	t.Parallel()
	h := oidcHarness(t, &fakeOIDC{})
	withCookie := func(site string) *httptest.ResponseRecorder {
		hr := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/oidc/corp/start", nil)
		hr.AddCookie(&http.Cookie{Name: OIDCCookie, Value: "pending-link"}) // #nosec G124 -- request side
		if site != "" {
			hr.Header.Set("Sec-Fetch-Site", site)
		}
		out := httptest.NewRecorder()
		h.h.ServeHTTP(out, hr)
		return out
	}
	rec := withCookie("cross-site")
	if rec.Code != http.StatusConflict || cookieNamed(rec, OIDCCookie) != nil {
		t.Fatalf("cross-site start over a pending attempt = %d, cookie %+v", rec.Code, cookieNamed(rec, OIDCCookie))
	}
	if rec := withCookie("same-site"); rec.Code != http.StatusConflict {
		t.Fatalf("same-site start over a pending attempt = %d", rec.Code)
	}
	for _, site := range []string{"same-origin", "none", ""} {
		if rec := withCookie(site); rec.Code != http.StatusSeeOther {
			t.Errorf("start with Sec-Fetch-Site %q = %d", site, rec.Code)
		}
	}
}

// Starts are limited per IPv6 /48 and overall as well as per client (M1).
func TestOIDCStartCoarseLimits(t *testing.T) {
	t.Parallel()
	start := func(h harness, remote string) int {
		return h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/start", remote: remote}).Code
	}
	// Many /64s of one /48: the 31st start in a minute is refused.
	h := oidcHarness(t, &fakeOIDC{})
	for i := range oidcStartPerNet {
		if got := start(h, fmt.Sprintf("[2001:db8:1:%x::1]:4000", i)); got != http.StatusSeeOther {
			t.Fatalf("start %d = %d", i, got)
		}
	}
	if got := start(h, "[2001:db8:1:ffff::1]:4000"); got != http.StatusTooManyRequests {
		t.Fatalf("start over the /48 limit = %d", got)
	}
	if got := start(h, "[2001:db8:2::1]:4000"); got != http.StatusSeeOther {
		t.Fatalf("another /48 = %d", got)
	}
	// Many addresses: the overall limit holds.
	h = oidcHarness(t, &fakeOIDC{})
	for i := range oidcStartTotal {
		if got := start(h, fmt.Sprintf("10.%d.%d.1:4000", i/250, i%250)); got != http.StatusSeeOther {
			t.Fatalf("start %d = %d", i, got)
		}
	}
	if got := start(h, "192.0.2.77:4000"); got != http.StatusTooManyRequests {
		t.Fatalf("start over the overall limit = %d", got)
	}
}

// A successful OIDC login, like a password login, ends the session the
// browser already held (review L5).
func TestOIDCLoginEndsHeldSession(t *testing.T) {
	t.Parallel()
	h := oidcHarness(t, &fakeOIDC{outcome: oidc.Outcome{Token: "session-token"}})
	old, _ := h.auth.newSession("alice", false)
	rec := h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/callback?state=s&code=c", cookie: old})
	if rec.Code != http.StatusOK || h.auth.replaced != 1 {
		t.Fatalf("callback = %d, replaced %d", rec.Code, h.auth.replaced)
	}
	if _, err := h.auth.Authenticate(t.Context(), old); err == nil {
		t.Fatal("the held session survived the sign-in")
	}
}

// Starting link mode is audited (review L5).
func TestOIDCLinkStartAudited(t *testing.T) {
	t.Parallel()
	h := oidcHarness(t, &fakeOIDC{})
	token, _ := h.auth.newSession("alice", false)
	rec := h.do(t, req{method: http.MethodPost, path: "/api/auth/oidc/corp/link", body: `{"password":"right"}`, cookie: token})
	if rec.Code != 200 {
		t.Fatalf("link = %d %s", rec.Code, rec.Body)
	}
	if got := h.events.results(ActionOIDCLink); len(got) != 1 || got[0] != ResultSuccess {
		t.Fatalf("link start events = %v", got)
	}
}

// TestOIDCHeldSession: the start captures the hash of the session the browser
// holds, only from a same-origin or typed navigation; the successful callback,
// which cannot see the Strict cookie, revokes it by that reference.
func TestOIDCHeldSession(t *testing.T) {
	t.Parallel()
	start := func(fo *fakeOIDC, token, site string) {
		h := oidcHarness(t, fo)
		old, _ := h.auth.newSession("old", false)
		if token == "" {
			token = old
		}
		hdr := http.Header{}
		if site != "" {
			hdr.Set("Sec-Fetch-Site", site)
		}
		h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/start", cookie: token, header: hdr})
	}
	for site, want := range map[string]bool{"": false, "same-origin": true, "none": false, "same-site": false, "cross-site": false} {
		fo := &fakeOIDC{}
		start(fo, "", site)
		if got := fo.gotHeld != ""; got != want {
			t.Errorf("Sec-Fetch-Site %q: captured = %v, want %v", site, got, want)
		}
		if fo.gotHeld != "" && fo.gotHeld != sessionRef("token-1") {
			t.Errorf("captured %q, not the session's hash", fo.gotHeld)
		}
	}
	fo := &fakeOIDC{}
	start(fo, "no-such-cookie-value", "same-origin")
	if fo.gotHeld != sessionRef("no-such-cookie-value") {
		t.Errorf("held ref = %q", fo.gotHeld)
	}

	// The callback carries no session cookie but revokes the held session.
	fo = &fakeOIDC{}
	h := oidcHarness(t, fo)
	old, _ := h.auth.newSession("old", false)
	other, _ := h.auth.newSession("other", false)
	fo.outcome = oidc.Outcome{Token: "session-token", HeldSession: sessionRef(old)}
	rec := h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/callback?state=s&code=c", header: http.Header{"Sec-Fetch-Site": {"cross-site"}}})
	if rec.Code != http.StatusOK {
		t.Fatalf("callback = %d", rec.Code)
	}
	if _, err := h.auth.Authenticate(t.Context(), old); err == nil {
		t.Fatal("the held session survived the sign-in")
	}
	if _, err := h.auth.Authenticate(t.Context(), other); err != nil {
		t.Fatalf("another session was revoked: %v", err)
	}

	// An internal error (an unaudited login) revokes nothing either.
	fo = &fakeOIDC{callbackErr: errors.New("x")}
	h = oidcHarness(t, fo)
	old, _ = h.auth.newSession("old", false)
	fo.outcome = oidc.Outcome{HeldSession: sessionRef(old)}
	h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/callback?state=s&code=c"})
	if _, err := h.auth.Authenticate(t.Context(), old); err != nil {
		t.Fatalf("an internal error revoked the held session: %v", err)
	}

	// A refused sign-in revokes nothing.
	fo = &fakeOIDC{callbackErr: &oidc.Refusal{Reason: oidc.ReasonStateMismatch}}
	h = oidcHarness(t, fo)
	old, _ = h.auth.newSession("old", false)
	fo.outcome = oidc.Outcome{HeldSession: sessionRef(old)}
	h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/callback?state=s&code=c"})
	if _, err := h.auth.Authenticate(t.Context(), old); err != nil {
		t.Fatalf("a refused sign-in revoked the held session: %v", err)
	}
}

// TestOIDCCallbackThrottledEvent: a callback refused by the per-client limit
// is audited, once per client a window and, across clients, only up to a
// bound, so that throttled callbacks cannot grow the audit log.
func TestOIDCCallbackThrottledEvent(t *testing.T) {
	t.Parallel()
	fo := &fakeOIDC{callbackErr: &oidc.Refusal{Reason: oidc.ReasonStateMismatch}}
	h := oidcHarness(t, fo)
	flood := func(remote string) {
		for range loginPerIP + 5 {
			h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/callback", remote: remote})
		}
	}
	flood("192.0.2.1:1000")
	if len(fo.throttled) != 1 || fo.throttled[0] != "corp 192.0.2.1" {
		t.Fatalf("events %q", fo.throttled)
	}
	h.clock.advance(refusalEventWindow)
	h.do(t, req{method: http.MethodGet, path: "/auth/oidc/corp/callback", remote: "192.0.2.1:1000"})
	if len(fo.throttled) != 2 {
		t.Fatalf("after the window: %d events", len(fo.throttled))
	}
	fo.throttled = nil
	for i := range failureEventKeys * 2 {
		flood(fmt.Sprintf("198.51.%d.%d:1000", i/250, i%250+1))
	}
	// One per tracked client (the first client's key is still held) and one
	// for all the rest.
	if n := len(fo.throttled); n < failureEventKeys-1 || n > failureEventKeys {
		t.Fatalf("%d events from %d clients, want about %d", n, failureEventKeys*2, failureEventKeys)
	}
}
