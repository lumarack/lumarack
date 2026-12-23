package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// fakeAuth stands in for the auth service.
type fakeAuth struct {
	// loginUser is who LoginStep lets in; "admin" when empty.
	loginUser string
	mu        sync.Mutex
	hasUsers  bool
	password  string // the one valid password for user "admin"
	sessions  map[string]auth.Session
	logins    int
	lastIP    string
	setupErr  error
	nextToken int
	block     chan struct{} // when set, Login waits on it
	waiting   int           // logins waiting on block
	policy    auth.SessionPolicy
	policyErr error
	actor     string // last SetSessionPolicy actor
	logoutIP  string
	revoked   int
	replaced  int // held sessions ended by a new login
	replIP    string
	changeErr error // when set, ChangePassword returns it
	idle      time.Duration
	seen      map[string]time.Time // last active use, with idle set
}

func (f *fakeAuth) SessionPolicy(context.Context) (auth.SessionPolicy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.policy == (auth.SessionPolicy{}) {
		return auth.DefaultSessionPolicy, f.policyErr
	}
	return f.policy, f.policyErr
}

func (f *fakeAuth) SetSessionPolicy(_ context.Context, actorID string, p auth.SessionPolicy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actor = actorID
	if err := p.Validate(); err != nil {
		return err
	}
	if f.policyErr != nil {
		return f.policyErr
	}
	f.policy = p
	return nil
}

func (f *fakeAuth) SetupComplete(context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hasUsers, nil
}

func (f *fakeAuth) newSession(user string, admin bool) (string, auth.Session) {
	if f.sessions == nil {
		f.sessions = map[string]auth.Session{}
	}
	f.nextToken++
	token := fmt.Sprintf("token-%d", f.nextToken)
	s := auth.Session{User: auth.User{ID: "u-" + user, Username: user, InstanceAdmin: admin}, ExpiresAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	f.sessions[token] = s
	return token, s
}

func (f *fakeAuth) CompleteSetup(_ context.Context, req auth.SetupRequest) (string, auth.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hasUsers {
		return "", auth.Session{}, auth.ErrSetupDone
	}
	if f.setupErr != nil {
		return "", auth.Session{}, f.setupErr
	}
	if req.Token != "setup-token" {
		return "", auth.Session{}, auth.ErrInvalidSetupCode
	}
	f.hasUsers = true
	f.password = string(req.Password)
	token, s := f.newSession(req.Username, true)
	return token, s, nil
}

func (f *fakeAuth) CheckSetupToken(token string) bool { return token == "setup-token" }

func (f *fakeAuth) LoginStep(_ context.Context, username string, password []byte, ip string) (auth.LoginResult, error) {
	if f.block != nil {
		f.mu.Lock()
		f.waiting++
		f.mu.Unlock()
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logins++
	f.lastIP = ip
	want := f.loginUser
	if want == "" {
		want = "admin"
	}
	if username != want || string(password) != f.password || f.password == "" {
		return auth.LoginResult{}, auth.ErrInvalidCredentials
	}
	token, s := f.newSession(username, true)
	return auth.LoginResult{Token: token, Session: s}, nil
}

func (f *fakeAuth) Authenticate(_ context.Context, token string) (auth.Session, error) {
	return f.session(token, true)
}

// Check is Authenticate without marking the session active.
func (f *fakeAuth) Check(_ context.Context, token string) (auth.Session, error) {
	return f.session(token, false)
}

// session returns the session for token. With idle set, a session not
// used actively for that long (wall clock) is gone, as with the real
// policy; active marks it used.
func (f *fakeAuth) session(token string, active bool) (auth.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[token]
	if !ok {
		return auth.Session{}, auth.ErrSessionInvalid
	}
	if f.idle > 0 {
		if f.seen == nil {
			f.seen = map[string]time.Time{}
		}
		if seen, ok := f.seen[token]; ok && time.Since(seen) >= f.idle {
			delete(f.sessions, token)
			return auth.Session{}, auth.ErrSessionInvalid
		}
		if _, ok := f.seen[token]; active || !ok {
			f.seen[token] = time.Now()
		}
	}
	return s, nil
}

func (f *fakeAuth) Logout(_ context.Context, token, ip string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sessions, token)
	f.logoutIP = ip
	return nil
}

func (f *fakeAuth) Revoke(_ context.Context, token string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sessions, token)
	f.revoked++
	return nil
}

func (f *fakeAuth) LogoutReplaced(_ context.Context, token, ip string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.replIP = ip
	if _, ok := f.sessions[token]; ok {
		f.replaced++
	}
	delete(f.sessions, token)
	return nil
}

func (f *fakeAuth) LogoutReplacedRef(_ context.Context, ref, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for tok := range f.sessions {
		if sessionRef(tok) == ref {
			delete(f.sessions, tok)
			f.replaced++
		}
	}
	return nil
}

// TestHeldEnded: what belonged to a replaced session is ended when the session
// is gone, its event missing or not, and kept when ending it failed.
func TestHeldEnded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"ended", nil, 1},
		{"ended but not audited", fmt.Errorf("x: %w", auth.ErrNotAudited), 1},
		{"not ended", errors.New("database is locked"), 0},
	} {
		n := 0
		h := &authHandlers{logger: slog.New(slog.DiscardHandler), onLogout: func(string) { n++ }}
		h.heldEnded("ref", tc.err)
		if n != tc.want {
			t.Errorf("%s: onLogout ran %d times, want %d", tc.name, n, tc.want)
		}
	}
}

type harness struct {
	h      http.Handler
	auth   *fakeAuth
	clock  *testClock
	events *eventRecorder
}

// inFlightSlots reports the logins currently blocked inside fakeAuth.
func (h harness) inFlightSlots() []struct{} {
	return make([]struct{}, h.auth.waiting)
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newHarness(fa *fakeAuth) harness {
	c := &testClock{t: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	cfg := testConfig(fstest.MapFS{})
	cfg.Auth, cfg.Now = fa, c.now
	ev := &eventRecorder{}
	cfg.AuthEvents = ev
	return harness{h: NewServer(cfg).Handler(), auth: fa, clock: c, events: ev}
}

type req struct {
	method, path, body string
	origin, ctype      string
	cookie             string
	// csrf is the X-CSRF-Token: empty derives it from cookie on writes,
	// "-" omits it.
	csrf   string
	remote string
	header http.Header
}

func (h harness) do(t *testing.T, r req) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	if r.body != "" {
		body = strings.NewReader(r.body)
	}
	hr := httptest.NewRequestWithContext(t.Context(), r.method, r.path, body)
	if r.origin == "" && r.method != http.MethodGet {
		r.origin = "http://" + testHost
	}
	if r.origin != "-" {
		hr.Header.Set("Origin", r.origin)
	}
	if r.ctype == "" && r.method != http.MethodGet && r.method != http.MethodHead {
		r.ctype = "application/json"
	}
	if r.ctype != "-" && r.ctype != "" {
		hr.Header.Set("Content-Type", r.ctype)
	}
	if r.cookie != "" {
		// A request cookie carries only name and value.
		hr.AddCookie(&http.Cookie{Name: SessionCookie, Value: r.cookie}) // #nosec G124 -- request side
	}
	if r.csrf == "" && r.cookie != "" && !safeMethod(r.method) {
		r.csrf = csrfToken(r.cookie)
	}
	if r.csrf != "-" && r.csrf != "" {
		hr.Header.Set(CSRFHeader, r.csrf)
	}
	if r.remote != "" {
		hr.RemoteAddr = r.remote
	}
	for k, vs := range r.header {
		for _, v := range vs {
			hr.Header.Add(k, v)
		}
	}
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, hr)
	return rec
}

func sessionCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookie {
			return c
		}
	}
	return nil
}

func TestSetupFlow(t *testing.T) {
	t.Parallel()
	h := newHarness(&fakeAuth{})

	rec := h.do(t, req{method: http.MethodGet, path: "/api/setup"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"setupRequired":true`) {
		t.Fatalf("setup status = %d %s", rec.Code, rec.Body)
	}

	body := `{"token":"%s","username":"admin","password":"a long password","vaultPassphrase":"vault passphrase"}`
	rec = h.do(t, req{method: http.MethodPost, path: "/api/setup", body: fmt.Sprintf(body, "wrong")})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong token = %d %s", rec.Code, rec.Body)
	}

	rec = h.do(t, req{method: http.MethodPost, path: "/api/setup", body: fmt.Sprintf(body, "setup-token")})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"instanceAdmin":true`) {
		t.Fatalf("setup = %d %s", rec.Code, rec.Body)
	}
	c := sessionCookie(t, rec)
	if c == nil || c.Value == "" {
		t.Fatal("setup did not set the session cookie")
	}

	// After setup, both endpoints are gone, and calls are not auth events.
	events := len(h.events.results(ActionSetup))
	rec = h.do(t, req{method: http.MethodPost, path: "/api/setup", body: fmt.Sprintf(body, "setup-token")})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("second setup = %d", rec.Code)
	}
	rec = h.do(t, req{method: http.MethodGet, path: "/api/setup"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("setup status after setup = %d %s", rec.Code, rec.Body)
	}
	if got := len(h.events.results(ActionSetup)); got != events {
		t.Fatalf("calls after setup produced %d events", got-events)
	}
}

func TestSetupErrors(t *testing.T) {
	t.Parallel()
	tests := map[error]int{
		auth.ErrInvalidUsername:                      400,
		auth.ErrWeakPassword:                         400,
		auth.ErrPasswordTooLong:                      400,
		fmt.Errorf("x: %w", vault.ErrWeakPassphrase): 400,
		fmt.Errorf("x: %w", vault.ErrUnsealFailed):   400,
		fmt.Errorf("database is on fire"):            500,
	}
	for setupErr, want := range tests {
		h := newHarness(&fakeAuth{setupErr: setupErr})
		rec := h.do(t, req{method: http.MethodPost, path: "/api/setup",
			body: `{"token":"setup-token","username":"a","password":"p","vaultPassphrase":"v"}`})
		if rec.Code != want {
			t.Errorf("%v: status = %d, want %d", setupErr, rec.Code, want)
		}
		if want == 500 && strings.Contains(rec.Body.String(), "fire") {
			t.Errorf("internal error leaked: %s", rec.Body)
		}
	}
}

func TestLoginSessionLogout(t *testing.T) {
	t.Parallel()
	h := newHarness(&fakeAuth{hasUsers: true, password: "a long password"})

	// Unknown user and wrong password get the same answer.
	wrongPass := h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"admin","password":"nope"}`})
	unknown := h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"ghost","password":"nope"}`})
	if wrongPass.Code != 401 || unknown.Code != 401 || wrongPass.Body.String() != unknown.Body.String() {
		t.Fatalf("failed logins differ: %d %s / %d %s", wrongPass.Code, wrongPass.Body, unknown.Code, unknown.Body)
	}
	if sessionCookie(t, wrongPass) != nil {
		t.Fatal("failed login set a cookie")
	}

	rec := h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"admin","password":"a long password"}`, remote: "192.0.2.7:5555"})
	if rec.Code != 200 {
		t.Fatalf("login = %d %s", rec.Code, rec.Body)
	}
	if h.auth.lastIP != "192.0.2.7" {
		t.Fatalf("client IP = %q", h.auth.lastIP)
	}
	c := sessionCookie(t, rec)
	if c == nil || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" || !c.Expires.IsZero() || c.MaxAge != 0 {
		t.Fatalf("cookie = %+v", c)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}

	rec = h.do(t, req{method: http.MethodGet, path: "/api/session", cookie: c.Value})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"username":"admin"`) {
		t.Fatalf("session = %d %s", rec.Code, rec.Body)
	}

	rec = h.do(t, req{method: http.MethodPost, path: "/api/logout", cookie: c.Value})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout = %d", rec.Code)
	}
	if cleared := sessionCookie(t, rec); cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("logout cookie = %+v", cleared)
	}

	for _, cookie := range []string{c.Value, "", "garbage"} {
		rec = h.do(t, req{method: http.MethodGet, path: "/api/session", cookie: cookie})
		if rec.Code != 401 {
			t.Errorf("session with %q = %d", cookie, rec.Code)
		}
	}
	// Logout without a session is harmless.
	if rec = h.do(t, req{method: http.MethodPost, path: "/api/logout"}); rec.Code != http.StatusNoContent {
		t.Fatalf("logout without session = %d", rec.Code)
	}
}

func TestRequestValidation(t *testing.T) {
	t.Parallel()
	h := newHarness(&fakeAuth{hasUsers: true, password: "a long password"})
	valid := `{"username":"admin","password":"a long password"}`

	tests := []struct {
		name string
		r    req
		want int
	}{
		{"no content type", req{method: http.MethodPost, path: "/api/login", body: valid, ctype: "-"}, 415},
		{"form content type", req{method: http.MethodPost, path: "/api/login", body: valid, ctype: "application/x-www-form-urlencoded"}, 415},
		{"text/plain", req{method: http.MethodPost, path: "/api/login", body: valid, ctype: "text/plain"}, 415},
		{"unknown field", req{method: http.MethodPost, path: "/api/login", body: `{"username":"admin","password":"x","admin":true}`}, 400},
		{"two objects", req{method: http.MethodPost, path: "/api/login", body: valid + valid}, 400},
		{"not json", req{method: http.MethodPost, path: "/api/login", body: "username=admin"}, 400},
		{"too large", req{method: http.MethodPost, path: "/api/login", body: `{"username":"` + strings.Repeat("a", maxBodyBytes) + `"}`}, 413},
		{"charset is fine", req{method: http.MethodPost, path: "/api/login", body: valid, ctype: "application/json; charset=utf-8"}, 200},
		{"wrong method", req{method: http.MethodGet, path: "/api/login"}, 404},
		{"unknown api path", req{method: http.MethodGet, path: "/api/nope"}, 404},
	}
	for _, tc := range tests {
		if rec := h.do(t, tc.r); rec.Code != tc.want {
			t.Errorf("%s: status = %d, want %d (%s)", tc.name, rec.Code, tc.want, rec.Body)
		}
	}
}

func TestHostAndOriginGuards(t *testing.T) {
	t.Parallel()
	h := newHarness(&fakeAuth{hasUsers: true, password: "a long password"})
	login := `{"username":"admin","password":"a long password"}`

	// A loopback listen address without TLS or a trusted proxy accepts
	// exactly http://example.com (port 80): scheme, host and port must match.
	origins := map[string]int{
		"http://" + testHost:           200,
		"http://EXAMPLE.com":           200,
		"http://example.com:80":        200, // the default port, spelled out
		"http://example.com/":          200,
		"https://" + testHost:          403, // another scheme
		"https://example.com:80":       403,
		"http://example.com:8443":      403, // another port
		"http://example.com:":          403,
		"-":                            403, // missing
		"null":                         403,
		"http://evil.example":          403,
		"http://example.com.evil.test": 403,
		"http://bmc1.example.com":      403, // a same-site subdomain
		"ftp://example.com":            403,
		"http://user@example.com":      403,
		"http://example.com/path":      403,
		"http://example.com?":          403,
		"http://example.com#x":         403,
		"example.com":                  403,
	}
	for origin, want := range origins {
		rec := h.do(t, req{method: http.MethodPost, path: "/api/login", body: login, origin: origin})
		if rec.Code != want {
			t.Errorf("Origin %q: status = %d, want %d", origin, rec.Code, want)
		}
	}

	for _, host := range []string{"evil.example", "127.0.0.1", "example.com:8443", ""} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
		r.Host = host
		rec := httptest.NewRecorder()
		h.h.ServeHTTP(rec, r)
		if rec.Code != http.StatusMisdirectedRequest {
			t.Errorf("Host %q: status = %d, want 421", host, rec.Code)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("Host %q: security headers missing on rejection", host)
		}
	}
}

func TestLoginThrottling(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{hasUsers: true, password: "a long password"}
	h := newHarness(fa)
	bad := `{"username":"admin","password":"wrong"}`

	good := `{"username":"admin","password":"a long password"}`

	// Free failures, then a delay, then a lockout for this IP and username.
	for i := range pairPolicy.free + 1 {
		if rec := h.do(t, req{method: http.MethodPost, path: "/api/login", body: bad}); rec.Code != 401 {
			t.Fatalf("attempt %d = %d", i, rec.Code)
		}
	}
	before := fa.logins
	rec := h.do(t, req{method: http.MethodPost, path: "/api/login", body: good})
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("during backoff = %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if fa.logins != before {
		t.Fatal("throttled attempt still reached the password check")
	}
	h.clock.advance(time.Second)
	if rec := h.do(t, req{method: http.MethodPost, path: "/api/login", body: bad}); rec.Code != 401 {
		t.Fatalf("after backoff = %d", rec.Code)
	}
	rec = h.do(t, req{method: http.MethodPost, path: "/api/login", body: good})
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "900" {
		t.Fatalf("locked = %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if fa.logins != before+1 {
		t.Fatal("locked attempt still reached the password check")
	}

	// The same IP can still log in as another user, and another IP as admin.
	if rec := h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"ADMIN","password":"x"}`, remote: "192.0.2.9:1"}); rec.Code != 401 {
		t.Fatalf("other IP = %d", rec.Code)
	}
	// After the window the limit resets.
	h.clock.advance(loginWindow)
	if rec := h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"admin","password":"a long password"}`}); rec.Code != 200 {
		t.Fatalf("after window = %d", rec.Code)
	}

	// Per-IP limit across usernames.
	h2 := newHarness(&fakeAuth{hasUsers: true, password: "a long password"})
	for i := range loginPerIP {
		body := fmt.Sprintf(`{"username":"user%d","password":"wrong"}`, i)
		if rec := h2.do(t, req{method: http.MethodPost, path: "/api/login", body: body}); rec.Code != 401 {
			t.Fatalf("spray %d = %d", i, rec.Code)
		}
	}
	if rec := h2.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"fresh","password":"x"}`}); rec.Code != 429 {
		t.Fatalf("spray over IP limit = %d", rec.Code)
	}
}

func TestSetupThrottling(t *testing.T) {
	t.Parallel()
	body := `{"token":"guess","username":"admin","password":"a long password","vaultPassphrase":"vault passphrase"}`
	post := func(h harness) int {
		return h.do(t, req{method: http.MethodPost, path: "/api/setup", body: body}).Code
	}

	// Per IP: free guesses, then a delay.
	h := newHarness(&fakeAuth{})
	for i := range setupPairPolicy.free + 1 {
		if code := post(h); code != 403 {
			t.Fatalf("guess %d = %d", i, code)
		}
	}
	if code := post(h); code != 429 {
		t.Fatalf("guess within the delay = %d", code)
	}

	// Waiting out the delays, the lockAfter-th guess starts a lockout.
	h = newHarness(&fakeAuth{})
	for i := range setupPairPolicy.lockAfter {
		if code := post(h); code != 403 {
			t.Fatalf("guess %d = %d", i, code)
		}
		h.clock.advance(setupPairPolicy.maxDelay)
	}
	if got := h.events.results(ActionSetup); got[len(got)-1] != ResultLockout {
		t.Fatalf("lockout not reported: %v", got)
	}
	if code := post(h); code != 429 {
		t.Fatalf("guess while locked = %d", code)
	}
}

// Wrong tokens from many IPs together lock guessing for everyone, so
// spreading guesses over addresses does not help.
func TestSetupGlobalLockout(t *testing.T) {
	t.Parallel()
	h := newHarness(&fakeAuth{})
	body := `{"token":"%s","username":"admin","password":"a long password","vaultPassphrase":"vault passphrase"}`
	post := func(token string, i int) int {
		return h.do(t, req{method: http.MethodPost, path: "/api/setup", body: fmt.Sprintf(body, token),
			remote: fmt.Sprintf("192.0.2.%d:1", i)}).Code
	}
	for i := range setupAllPolicy.lockAfter {
		if code := post("guess", i+1); code != 403 {
			t.Fatalf("guess %d = %d", i, code)
		}
		h.clock.advance(setupAllPolicy.maxDelay)
	}
	if code := post("guess", 100); code != 429 {
		t.Fatalf("guess while globally locked = %d", code)
	}
	// The lock never stops the real token (it has 256 bits; the lock only
	// slows guessing).
	if code := post("setup-token", 101); code != 200 {
		t.Fatalf("setup with the real token while locked = %d", code)
	}
}

// Rejected input does not count as a wrong token.
func TestSetupInputErrorsNotCounted(t *testing.T) {
	t.Parallel()
	h := newHarness(&fakeAuth{setupErr: auth.ErrWeakPassword})
	for i := range setupPerIP {
		if rec := h.do(t, req{method: http.MethodPost, path: "/api/setup",
			body: `{"token":"setup-token","username":"admin","password":"p","vaultPassphrase":"v"}`}); rec.Code != 400 {
			t.Fatalf("attempt %d = %d", i, rec.Code)
		}
	}
	if got := h.events.results(ActionSetup); strings.Join(got, ",") != "failure,failure,failure,failure,failure" {
		t.Fatalf("events = %v", got)
	}
}

func TestRequestBodiesRedact(t *testing.T) {
	t.Parallel()
	for _, v := range []any{
		setupBody{Token: "secret-token", Username: "admin", Password: "secret-password", VaultPassphrase: "secret-passphrase"},
		loginBody{Username: "admin", Password: "secret-password"},
	} {
		var out []string
		for _, f := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q"} {
			out = append(out, fmt.Sprintf(f, v))
		}
		if b, err := json.Marshal(v); err != nil {
			t.Fatalf("marshal: %v", err)
		} else {
			out = append(out, string(b))
		}
		var buf bytes.Buffer
		slog.New(slog.NewJSONHandler(&buf, nil)).Info("req", "body", v)
		out = append(out, buf.String())
		for _, o := range out {
			if strings.Contains(o, "secret-") || !strings.Contains(o, "REDACTED") {
				t.Errorf("not redacted: %s", o)
			}
		}
	}
}

func TestLimiterBounded(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	clock := &testClock{t: now}
	l := newLimiter(1, time.Minute, 3, clock.now)
	for i := range 3 {
		if ok, _ := l.take(fmt.Sprintf("k%d", i)); !ok {
			t.Fatalf("new key %d refused", i)
		}
	}
	// Full: a fresh key is refused instead of evicting a live counter.
	if ok, _ := l.take("fresh"); ok {
		t.Fatal("full limiter accepted a new key")
	}
	if ok, _ := l.take("k0"); ok {
		t.Fatal("live counter was reset")
	}
	if len(l.entries) > 3 {
		t.Fatalf("limiter holds %d keys, want at most 3", len(l.entries))
	}
	// Once the window passes, expired keys make room.
	clock.advance(time.Minute)
	if ok, _ := l.take("fresh"); !ok {
		t.Fatal("expired entries were not dropped")
	}
}

func TestMoreGuardCases(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{hasUsers: true, password: "a long password"}
	c := &testClock{t: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	cfg := testConfig(fstest.MapFS{})
	cfg.Auth, cfg.Now = fa, c.now
	cfg.AllowedHosts = append(cfg.AllowedHosts, "[::1]:8443")
	h := harness{h: NewServer(cfg).Handler(), auth: fa, clock: c}

	// OPTIONS is not exempt from the Origin check; HEAD is.
	if rec := h.do(t, req{method: http.MethodOptions, path: "/api/login", origin: "-"}); rec.Code != 403 {
		t.Errorf("OPTIONS without Origin = %d, want 403", rec.Code)
	}
	if rec := h.do(t, req{method: http.MethodHead, path: "/api/session", origin: "-"}); rec.Code != 401 {
		t.Errorf("HEAD without Origin = %d, want 401", rec.Code)
	}
	// Body-less writes must still be JSON, and come from this site.
	if rec := h.do(t, req{method: http.MethodPost, path: "/api/logout", ctype: "-"}); rec.Code != 415 {
		t.Errorf("logout without JSON type = %d, want 415", rec.Code)
	}
	if rec := h.do(t, req{method: http.MethodPost, path: "/api/logout", origin: "https://evil.example"}); rec.Code != 403 {
		t.Errorf("logout from foreign origin = %d, want 403", rec.Code)
	}

	hosts := map[string]int{"[::1]:8443": 200, "[::1]": 421, "example.com.": 421, "EXAMPLE.COM": 200}
	for host, want := range hosts {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
		r.Host = host
		rec := httptest.NewRecorder()
		h.h.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Errorf("Host %q = %d, want %d", host, rec.Code, want)
		}
	}
	if rec := h.do(t, req{method: http.MethodPost, path: "/api/login", origin: "http://example.com.",
		body: `{"username":"admin","password":"a long password"}`}); rec.Code != 403 {
		t.Errorf("trailing-dot Origin = %d, want 403", rec.Code)
	}
}

func TestClientIPKeysIPv6ByPrefix(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"192.0.2.7:1234":                "192.0.2.7",
		"[2001:db8:1:2:aaaa::1]:443":    "2001:db8:1:2::/64",
		"[2001:db8:1:2:ffff:ffff::9]:1": "2001:db8:1:2::/64",
		"[2001:db8:1:3::1]:1":           "2001:db8:1:3::/64",
		"[::ffff:192.0.2.7]:1":          "192.0.2.7",
		"not-an-address":                "not-an-address",
	}
	for remote, want := range tests {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		r.RemoteAddr = remote
		if got := clientIP(r); got != want {
			t.Errorf("clientIP(%q) = %q, want %q", remote, got, want)
		}
	}

	// Rotating addresses inside one /64 shares one budget.
	h := newHarness(&fakeAuth{hasUsers: true, password: "a long password"})
	for i := range loginPerIP {
		remote := fmt.Sprintf("[2001:db8:1:2::%x]:1", i+1)
		body := fmt.Sprintf(`{"username":"u%d","password":"x"}`, i)
		if rec := h.do(t, req{method: http.MethodPost, path: "/api/login", body: body, remote: remote}); rec.Code != 401 {
			t.Fatalf("attempt %d = %d", i, rec.Code)
		}
	}
	rec := h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"z","password":"x"}`, remote: "[2001:db8:1:2::ffff]:1"})
	if rec.Code != 429 || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("same /64 over limit = %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
}

func TestParallelAttemptsOnOneKey(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{hasUsers: true, password: "a long password"}
	h := newHarness(fa)
	var wg sync.WaitGroup
	for range 30 {
		wg.Go(func() {
			h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"admin","password":"wrong"}`})
		})
	}
	wg.Wait()
	if want := pairPolicy.free + 1; fa.logins > want {
		t.Fatalf("%d parallel attempts reached the password check, want at most %d", fa.logins, want)
	}
}

func TestInFlightCap(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{hasUsers: true, password: "a long password", block: make(chan struct{})}
	h := newHarness(fa)

	var wg sync.WaitGroup
	for i := range maxInFlight {
		wg.Go(func() {
			remote := fmt.Sprintf("192.0.2.%d:1", i+1)
			body := fmt.Sprintf(`{"username":"user%d","password":"x"}`, i)
			h.do(t, req{method: http.MethodPost, path: "/api/login", body: body, remote: remote})
		})
	}
	// Wait until every slot is taken.
	deadline := time.Now().Add(5 * time.Second)
	for {
		fa.mu.Lock()
		n := len(h.inFlightSlots())
		fa.mu.Unlock()
		if n == maxInFlight || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	rec := h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"admin","password":"x"}`, remote: "198.51.100.1:1"})
	close(fa.block)
	wg.Wait()
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("over in-flight cap = %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
}

func TestSlowBodyIsCutOff(t *testing.T) {
	t.Parallel()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv := NewServer(Config{Addr: addr, AllowedHosts: []string{addr}, Logger: discardLogger(), UI: fstest.MapFS{},
		Auth: &fakeAuth{hasUsers: true}, RequestTimeout: 300 * time.Millisecond})
	go func() { _ = srv.Serve(ctx, ln) }()

	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	// Promise 100 bytes, send 1, then stall.
	_, err = fmt.Fprintf(conn, "POST /api/login HTTP/1.1\r\nHost: %s\r\nOrigin: http://%s\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{", addr, addr)
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	_, _ = io.ReadAll(conn) // returns when the server closes the connection
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("stalled request held the connection for %v", elapsed)
	}
}

// A password login ends the session the browser already held, so signing in
// as someone else leaves nothing of the previous session (review L5).
func TestLoginEndsHeldSession(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{password: "right"}
	h := newHarness(fa)
	old, _ := fa.newSession("alice", false)
	rec := h.do(t, req{method: http.MethodPost, path: "/api/login", body: `{"username":"admin","password":"right"}`, cookie: old, csrf: "-"})
	if rec.Code != http.StatusOK || fa.replaced != 1 || fa.replIP == "" {
		t.Fatalf("login = %d %s, replaced %d", rec.Code, rec.Body, fa.replaced)
	}
	if _, err := fa.Authenticate(t.Context(), old); err == nil {
		t.Fatal("the held session survived the login")
	}
}

func (f *fakeAuth) IssueDesktopGrant(context.Context, string, string, string, string) (string, error) {
	return "c0de", nil
}

func (f *fakeAuth) RedeemDesktopGrant(context.Context, string, string, string) (string, auth.Session, error) {
	return "", auth.Session{}, auth.ErrGrantInvalid
}
