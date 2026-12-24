package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/desktop"
)

type fakeDesktop struct {
	mu         sync.Mutex
	auth       *fakeAuth
	setUp      bool
	token      string
	setupErr   error
	keyErr     error
	lockErr    error
	passphrase string
	keychain   bool
	locks      []string
	switches   []string
	tokenErr   error
	// statusPanic, when set, is what Status panics with.
	statusPanic any
	// unsealed makes Status report an open vault.
	unsealed bool
}

func (d *fakeDesktop) Status(context.Context) (desktop.Status, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.statusPanic != nil {
		panic(d.statusPanic)
	}
	state := vault.StateSealed
	if d.unsealed {
		state = vault.StateUnsealed
	}
	return desktop.Status{SetupRequired: !d.setUp, KeychainAvailable: true, KeychainEnabled: d.keychain,
		Vault: state}, nil
}

func (d *fakeDesktop) Setup(_ context.Context, passphrase []byte, keychain bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.setupErr != nil {
		return d.setupErr
	}
	if d.setUp {
		return desktop.ErrSetupDone
	}
	d.setUp, d.passphrase, d.keychain = true, string(passphrase), keychain
	return nil
}

func (d *fakeDesktop) Lock(_ context.Context, userID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.locks = append(d.locks, userID)
	return d.lockErr
}

func (d *fakeDesktop) SetKeychain(_ context.Context, userID string, enabled bool, passphrase []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.switches = append(d.switches, fmt.Sprintf("%s:%t:%s", userID, enabled, passphrase))
	return d.keyErr
}

func (d *fakeDesktop) SessionToken(context.Context) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.tokenErr != nil {
		return "", d.tokenErr
	}
	if !d.setUp {
		return "", desktop.ErrNotSetUp
	}
	if d.token == "" {
		d.auth.mu.Lock()
		d.token, _ = d.auth.newSession(auth.LocalUsername, true)
		d.auth.mu.Unlock()
	}
	return d.token, nil
}

type desktopHarness struct {
	h  http.Handler
	s  *Server
	d  *fakeDesktop
	fa *fakeAuth
}

func newDesktopHarness(t *testing.T, opts ...func(*Config)) desktopHarness {
	t.Helper()
	fa := &fakeAuth{}
	d := &fakeDesktop{auth: fa}
	cfg := testConfig(fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}})
	cfg.Auth = fa
	cfg.Desktop = d
	cfg.DesktopOpenLink = func(string) error { return nil }
	cfg.DesktopClipboard = func(context.Context) (string, error) { return "", nil }
	cfg.RBAC = &fakeRBAC{grants: map[string]map[string]bool{
		"u-" + auth.LocalUsername: {string(rbac.PermManageVault): true},
	}}
	for _, o := range opts {
		o(&cfg)
	}
	s := NewServer(cfg)
	return desktopHarness{h: s.Handler(), s: s, d: d, fa: fa}
}

// do sends a request as the WebView does: to wails.localhost, with its
// Origin on writes.
func (h desktopHarness) do(t *testing.T, method, path, body string, header http.Header) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, "http://"+DesktopHost+path, r)
	if method != http.MethodGet {
		req.Header.Set("Origin", "http://"+DesktopHost)
		req.Header.Set("Content-Type", "application/json")
	}
	for k, vs := range header {
		req.Header.Del(k)
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, req)
	return rec
}

func (h desktopHarness) csrf(t *testing.T) http.Header {
	t.Helper()
	token, err := h.d.SessionToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return http.Header{CSRFHeader: {csrfToken(token)}}
}

func desktopPatterns() []string {
	return []string{"GET /api/desktop", "POST /api/desktop/setup", "POST /api/desktop/lock", "PUT /api/desktop/keychain",
		"POST /api/desktop/socket-ticket", "POST /api/desktop/save",
		"POST /api/desktop/open-link", "POST /api/desktop/clipboard",
		"POST /api/desktop/windows", "DELETE /api/desktop/windows/{window}",
		"POST /api/desktop/windows/{window}/handoff", "DELETE /api/desktop/windows/{window}/handoff",
		"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/forwards",
		"GET /api/workspaces/{workspace}/forwards", "DELETE /api/workspaces/{workspace}/forwards/{id}"}
}

func TestDesktopModeOffByDefault(t *testing.T) {
	t.Parallel()
	s := NewServer(testConfig(fstest.MapFS{}))
	have := map[string]bool{}
	for _, rt := range s.apiRoutes {
		have[rt.pattern] = true
	}
	for _, p := range desktopPatterns() {
		if have[p] {
			t.Errorf("%s exists without desktop mode", p)
		}
	}
	for _, p := range []string{"POST /api/login", "POST /api/logout", "GET /api/admin/users", "GET /api/admin/session-policy"} {
		if !have[p] {
			t.Errorf("%s is missing without desktop mode", p)
		}
	}
	h := newHarness(&fakeAuth{})
	if rec := h.do(t, req{method: http.MethodGet, path: "/api/desktop"}); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/desktop on the server: %d", rec.Code)
	}
}

func TestDesktopRoutes(t *testing.T) {
	t.Parallel()
	h := newDesktopHarness(t)
	have := map[string]bool{}
	for _, rt := range h.s.apiRoutes {
		have[rt.pattern] = true
		if refusedOnDesktop(rt.pattern) {
			t.Errorf("%s is registered in desktop mode", rt.pattern)
		}
		if rt.access.kind == accessUndeclared {
			t.Errorf("%s has no access declaration", rt.pattern)
		}
	}
	for _, p := range desktopPatterns() {
		if !have[p] {
			t.Errorf("%s is missing in desktop mode", p)
		}
	}
	// The unchecked routes of desktop mode, reviewed (T13).
	reviewed := map[string]string{
		"GET /api/desktop":        "public",
		"POST /api/desktop/setup": "public",
		// A single-use ticket for one upgrade on the loopback listener,
		// in process only, behind the session, Origin and CSRF (T8.D2).
		"POST /api/desktop/socket-ticket": "authenticated",
		// The caller's own keyword highlighting rules (T9.6): the user comes
		// from the session, the key is global, nothing else is read or written.
		"GET /api/prefs/highlight-rules":    "authenticated",
		"PUT /api/prefs/highlight-rules":    "authenticated",
		"DELETE /api/prefs/highlight-rules": "authenticated",
		// The caller's own settings and last session (R0.10): the user comes
		// from the session, the keys are global, the values are choices and
		// IDs, strictly validated; nothing else is read or written.
		"GET /api/prefs/settings":        "authenticated",
		"PUT /api/prefs/settings":        "authenticated",
		"DELETE /api/prefs/settings":     "authenticated",
		"GET /api/prefs/last-session":    "authenticated",
		"PUT /api/prefs/last-session":    "authenticated",
		"DELETE /api/prefs/last-session": "authenticated",
		// Opens a confirmed http or https link from a terminal in the
		// default browser; the opener refuses every other scheme (T100).
		"POST /api/desktop/open-link": "authenticated",
		// The clipboard's text for one paste into the app's own page: in
		// process only, behind the session, Origin and CSRF (T176).
		"POST /api/desktop/clipboard": "authenticated",
		// Secondary windows (T9.2c): a listed view and a window ID only, Go
		// builds the URL; the handoff relays reattach tickets, whose attach
		// route checks the user, session and terminal (T71, T72). In
		// process only, behind the session, Origin and CSRF.
		"POST /api/desktop/windows": "authenticated",
		// Where each secondary window is (T9.2d): IDs and geometry only.
		"GET /api/desktop/windows":                     "authenticated",
		"DELETE /api/desktop/windows/{window}":         "authenticated",
		"POST /api/desktop/windows/{window}/handoff":   "authenticated",
		"DELETE /api/desktop/windows/{window}/handoff": "authenticated",
		"GET /api/session":                             "authenticated",
		"GET /api/about":                               "authenticated",
		"GET /api/vault/status":                        "authenticated",
		"GET /api/workspaces":                          "authenticated",
	}
	seen := 0
	for _, rt := range h.s.apiRoutes {
		if k := rt.access.kind; k == accessPublic || k == accessAuthenticated {
			seen++
			if reviewed[rt.pattern] != rt.access.String() {
				t.Errorf("%s is %s in desktop mode; review it", rt.pattern, rt.access)
			}
		}
	}
	if seen != len(reviewed) {
		t.Errorf("%d unchecked routes in desktop mode, %d reviewed", seen, len(reviewed))
	}

	h.d.setUp = true
	refused := []struct{ method, path string }{
		{http.MethodGet, "/api/setup"},
		{http.MethodPost, "/api/setup"},
		{http.MethodPost, "/api/login"},
		{http.MethodPost, "/api/logout"},
		{http.MethodPost, "/api/password"},
		{http.MethodGet, "/api/admin/users"},
		{http.MethodPost, "/api/admin/users"},
		{http.MethodPost, "/api/admin/users/x/reset-password"},
		{http.MethodPut, "/api/admin/users/x/instance-admin"},
		{http.MethodGet, "/api/admin/session-policy"},
		{http.MethodPut, "/api/admin/session-policy"},
		{http.MethodPut, "/api/admin/users/x/disabled"},
		{http.MethodPut, "/api/admin/users/x/identity"},
		{http.MethodDelete, "/api/admin/users/x/identity"},
		{http.MethodGet, "/api/admin/password-login"},
		{http.MethodPut, "/api/admin/password-login"},
		{http.MethodGet, "/api/workspaces/w/members"},
		{http.MethodPut, "/api/workspaces/w/members/u"},
		{http.MethodDelete, "/api/workspaces/w/members/u"},
		{http.MethodGet, "/api/admin/workspaces/w/members"},
	}
	for _, r := range refused {
		if rec := h.do(t, r.method, r.path, "{}", h.csrf(t)); rec.Code != http.StatusNotFound {
			t.Errorf("%s %s in desktop mode: %d, want 404", r.method, r.path, rec.Code)
		}
	}
}

func TestDesktopSession(t *testing.T) {
	t.Parallel()
	h := newDesktopHarness(t)

	// Before setup: no session, and no cookie reaches the WebView even
	// when the router clears one.
	rec := h.do(t, http.MethodGet, "/api/session", "", http.Header{"Cookie": {SessionCookie + "=forged"}})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("session before setup: %d", rec.Code)
	}
	if got := rec.Header().Values("Set-Cookie"); len(got) != 0 {
		t.Fatalf("Set-Cookie reached the WebView: %v", got)
	}

	h.d.setUp = true
	// A cookie sent by the WebView is replaced by the local session.
	attacker, _ := h.fa.newSession("intruder", true)
	rec = h.do(t, http.MethodGet, "/api/session", "", http.Header{"Cookie": {SessionCookie + "=" + attacker}})
	if rec.Code != http.StatusOK {
		t.Fatalf("session: %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"username":"local"`) || strings.Contains(rec.Body.String(), "intruder") {
		t.Fatalf("session body = %s", rec.Body)
	}
	if got := rec.Header().Values("Set-Cookie"); len(got) != 0 {
		t.Fatalf("Set-Cookie reached the WebView: %v", got)
	}
	if strings.Contains(rec.Body.String(), h.d.token) {
		t.Fatal("the session token reached the WebView")
	}

	// A failing session store answers without a session.
	h.d.tokenErr = errors.New("database is locked")
	if rec := h.do(t, http.MethodGet, "/api/session", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("session with a failing store: %d", rec.Code)
	}
}

func TestDesktopHostAndOrigin(t *testing.T) {
	t.Parallel()
	h := newDesktopHarness(t)
	h.d.setUp = true

	// Only wails.localhost is answered: not the configured host, not
	// localhost.
	for _, host := range []string{testHost, "localhost", "127.0.0.1", "evil.example"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+"/api/desktop", nil)
		rec := httptest.NewRecorder()
		h.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMisdirectedRequest {
			t.Errorf("host %s: %d, want 421", host, rec.Code)
		}
	}
	// Writes need the app's exact origin, and cross-site fetches are
	// refused before the session is touched.
	for _, origin := range []string{"https://" + DesktopHost, "http://evil.example", "null"} {
		hdr := h.csrf(t)
		hdr.Set("Origin", origin)
		rec := h.do(t, http.MethodPost, "/api/desktop/lock", "{}", hdr)
		if rec.Code != http.StatusForbidden {
			t.Errorf("origin %s: %d, want 403", origin, rec.Code)
		}
	}
	rec := h.do(t, http.MethodGet, "/api/session", "", http.Header{"Sec-Fetch-Site": {"cross-site"}})
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site fetch: %d, want 403", rec.Code)
	}
	if len(h.d.locks) != 0 {
		t.Fatalf("a refused request locked: %v", h.d.locks)
	}
}

func TestDesktopSetupRoute(t *testing.T) {
	t.Parallel()
	h := newDesktopHarness(t)

	rec := h.do(t, http.MethodGet, "/api/desktop", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"setupRequired":true`) {
		t.Fatalf("status: %d %s", rec.Code, rec.Body)
	}
	if rec := h.do(t, http.MethodPost, "/api/desktop/setup", `{"passphrase":"p","extra":1}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", rec.Code)
	}
	if rec := h.do(t, http.MethodPost, "/api/desktop/setup", `{"passphrase":"long enough passphrase","keychain":true}`,
		http.Header{"Content-Type": {"text/plain"}}); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("form post: %d", rec.Code)
	}
	rec = h.do(t, http.MethodPost, "/api/desktop/setup", `{"passphrase":"long enough passphrase","keychain":true}`, nil)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"keychainEnabled":true`) {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body)
	}
	if h.d.passphrase != "long enough passphrase" || !h.d.keychain {
		t.Fatalf("setup got %q, %t", h.d.passphrase, h.d.keychain)
	}
	if rec := h.do(t, http.MethodPost, "/api/desktop/setup", `{"passphrase":"long enough passphrase"}`, nil); rec.Code != http.StatusConflict {
		t.Fatalf("second setup: %d", rec.Code)
	}

	for _, tc := range []struct {
		err  error
		code int
		body string
	}{
		{vault.ErrWeakPassphrase, http.StatusBadRequest, "at least 12"},
		{vault.ErrPassphraseTooLong, http.StatusBadRequest, "at most"},
		{desktop.ErrKeychainUnavailable, http.StatusConflict, "Credential Manager"},
		{fmt.Errorf("%w: boom", desktop.ErrKeychainFailed), http.StatusCreated, "could not store"},
		{errors.New("disk full"), http.StatusInternalServerError, "went wrong"},
	} {
		h := newDesktopHarness(t)
		h.d.setupErr = tc.err
		rec := h.do(t, http.MethodPost, "/api/desktop/setup", `{"passphrase":"x"}`, nil)
		if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.body) {
			t.Errorf("%v: %d %s", tc.err, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), "disk full") || strings.Contains(rec.Body.String(), "boom") {
			t.Errorf("%v: the internal error reached the WebView", tc.err)
		}
	}
}

func TestDesktopLockAndKeychainRoutes(t *testing.T) {
	t.Parallel()
	h := newDesktopHarness(t)
	h.d.setUp = true

	// CSRF applies as on the server.
	if rec := h.do(t, http.MethodPost, "/api/desktop/lock", "{}", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("lock without CSRF: %d", rec.Code)
	}
	if rec := h.do(t, http.MethodPost, "/api/desktop/lock", "{}", h.csrf(t)); rec.Code != http.StatusNoContent {
		t.Fatalf("lock: %d %s", rec.Code, rec.Body)
	}
	if len(h.d.locks) != 1 || h.d.locks[0] != "u-local" {
		t.Fatalf("locks = %v", h.d.locks)
	}

	rec := h.do(t, http.MethodPut, "/api/desktop/keychain", `{"enabled":true,"passphrase":"secret pass"}`, h.csrf(t))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("keychain: %d %s", rec.Code, rec.Body)
	}
	if len(h.d.switches) != 1 || h.d.switches[0] != "u-local:true:secret pass" {
		t.Fatalf("switches = %v", h.d.switches)
	}
	for _, tc := range []struct {
		err  error
		code int
	}{
		{desktop.ErrWrongPassphrase, http.StatusBadRequest},
		{desktop.ErrTooSoon, http.StatusTooManyRequests},
		{vault.ErrSealed, http.StatusLocked},
		{vault.ErrSlotExists, http.StatusConflict},
		{desktop.ErrKeychainUnavailable, http.StatusConflict},
		{errors.New("credential manager broke"), http.StatusInternalServerError},
	} {
		h.d.keyErr = tc.err
		rec := h.do(t, http.MethodPut, "/api/desktop/keychain", `{"enabled":true,"passphrase":"x"}`, h.csrf(t))
		if rec.Code != tc.code {
			t.Errorf("%v: %d, want %d", tc.err, rec.Code, tc.code)
		}
	}

	// Without manage_vault, rbac refuses both.
	h2 := newDesktopHarness(t)
	h2.d.setUp = true
	h2.s.cfg.RBAC.(*fakeRBAC).grants = nil
	h2.h = NewServer(h2.s.cfg).Handler()
	if rec := h2.do(t, http.MethodPost, "/api/desktop/lock", "{}", h2.csrf(t)); rec.Code != http.StatusForbidden {
		t.Fatalf("lock without manage_vault: %d", rec.Code)
	}
}

func TestDesktopBodiesRedact(t *testing.T) {
	t.Parallel()
	for _, v := range []any{
		desktopSetupBody{Passphrase: "hunter2 hunter2", Keychain: true},
		desktopKeychainBody{Enabled: true, Passphrase: "hunter2 hunter2"},
	} {
		for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			if got := fmt.Sprintf(f, v); strings.Contains(got, "hunter2") {
				t.Errorf("%s shows the passphrase: %s", f, got)
			}
		}
	}
}

// TestNoCookieWriter covers the ways a header gets sent besides
// WriteHeader: a Flush through http.ResponseController and a handler that
// writes nothing (T60).
func TestNoCookieWriter(t *testing.T) {
	t.Parallel()
	setCookie := func(w http.ResponseWriter) {
		http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "leak", Secure: true, HttpOnly: true}) // #nosec G124 -- test
	}
	for name, h := range map[string]http.HandlerFunc{
		"no write": func(w http.ResponseWriter, _ *http.Request) { setCookie(w) },
		"flush": func(w http.ResponseWriter, _ *http.Request) {
			setCookie(w)
			_ = http.NewResponseController(w).Flush()
		},
		"write": func(w http.ResponseWriter, _ *http.Request) {
			setCookie(w)
			_, _ = w.Write([]byte("x"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rec := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+DesktopHost+"/", nil)
			desktopSession(&fakeDesktop{}, nil, h).ServeHTTP(rec, req)
			if got := rec.Result().Header.Values("Set-Cookie"); len(got) != 0 {
				t.Fatalf("Set-Cookie reached the WebView: %v", got)
			}
		})
	}
}

func TestSameOriginFetch(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		values  []string
		desktop bool
		want    bool
	}{
		{nil, false, false},
		{nil, true, true},
		{[]string{"same-origin"}, false, true},
		{[]string{"cross-site"}, true, false},
		{[]string{"same-origin", "same-origin"}, true, false},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		for _, v := range c.values {
			r.Header.Add("Sec-Fetch-Site", v)
		}
		if got := sameOriginFetch(r, c.desktop); got != c.want {
			t.Errorf("%v desktop=%t: got %t", c.values, c.desktop, got)
		}
	}
}

// A panic in a handler stops at the in-process handler, which Wails
// serves without a recover: the WebView gets a 500, and a panic other
// than http.ErrAbortHandler is logged without its value.
func TestDesktopRecover(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		v       any
		wantLog string
	}{
		"abort":         {v: http.ErrAbortHandler},
		"value":         {v: "secret-value", wantLog: "panic=string"},
		"runtime error": {v: runtimeError(), wantLog: "interface conversion"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newDesktopHarness(t)
			var logs bytes.Buffer
			cfg := h.s.cfg
			cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			h.h = NewServer(cfg).Handler()
			h.d.mu.Lock()
			h.d.statusPanic = tc.v
			h.d.mu.Unlock()
			rec := h.do(t, http.MethodGet, "/api/desktop", "", nil)
			if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "Something went wrong") {
				t.Fatalf("got %d %q", rec.Code, rec.Body)
			}
			got := logs.String()
			if strings.Contains(got, "secret-value") {
				t.Fatalf("the panic's value reached the log: %s", got)
			}
			if tc.wantLog == "" {
				if strings.Contains(got, "panic") {
					t.Fatalf("an abort was logged: %s", got)
				}
			} else if !strings.Contains(got, "panic serving request") || !strings.Contains(got, tc.wantLog) ||
				!strings.Contains(got, "path=/api/desktop") {
				t.Fatalf("log %s", got)
			}
		})
	}
}

func runtimeError() (v any) {
	defer func() { v = recover() }()
	var x any = 1
	_ = x.(string) //nolint:forcetypeassert // the panic is the point
	return nil
}

// The response is held until the handler returns: a panic midway through
// a body, after its header, is still a 500 without the body or the
// headers that described it, so the WebView sees a failed download and
// not a short file. A handler that returns gets its response as written,
// and Set-Cookie never reaches the WebView, even when added after the
// first write (Wails' Windows writer applies the header only at the end).
// The recorder's live Header() is what Wails reads.
func TestDesktopRecoverStarted(t *testing.T) {
	t.Parallel()
	const failed = `{"error":"Something went wrong. Try again."}` + "\n"
	setCookie := func(w http.ResponseWriter) {
		http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "leak", Secure: true, HttpOnly: true}) // #nosec G124 -- test
	}
	for name, tc := range map[string]struct {
		h          http.HandlerFunc
		wantCode   int
		wantLength string
		wantBody   string
	}{
		"short body": {h: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "10")
			w.Header().Set("Content-Disposition", "attachment")
			_, _ = w.Write([]byte("abcd"))
			panic(http.ErrAbortHandler)
		}, wantCode: http.StatusInternalServerError, wantBody: failed},
		"header only": {h: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "10")
			w.WriteHeader(http.StatusOK)
			panic(http.ErrAbortHandler)
		}, wantCode: http.StatusInternalServerError, wantBody: failed},
		"flushed": {h: func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("abcd"))
			_ = http.NewResponseController(w).Flush()
			panic("other")
		}, wantCode: http.StatusInternalServerError, wantBody: failed},
		"not started": {h: func(w http.ResponseWriter, _ *http.Request) {
			setCookie(w)
			w.Header().Set("Content-Length", "10")
			w.Header().Set("Content-Disposition", "attachment")
			panic(http.ErrAbortHandler)
		}, wantCode: http.StatusInternalServerError, wantBody: failed},
		"complete": {h: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "4")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("ab"))
			_ = http.NewResponseController(w).Flush()
			_, _ = w.Write([]byte("cd"))
			setCookie(w)
		}, wantCode: http.StatusCreated, wantLength: "4", wantBody: "abcd"},
		"nothing written": {h: func(w http.ResponseWriter, _ *http.Request) { setCookie(w) },
			wantCode: http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rec := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+DesktopHost+"/api/x", nil)
			desktopRecover(discardLogger(), desktopSession(&fakeDesktop{}, discardLogger(), tc.h)).ServeHTTP(rec, req)
			if rec.Code != tc.wantCode || rec.Header().Get("Content-Length") != tc.wantLength ||
				rec.Body.String() != tc.wantBody {
				t.Fatalf("got %d, length %q, body %q", rec.Code, rec.Header().Get("Content-Length"), rec.Body)
			}
			if v := rec.Header().Values("Set-Cookie"); len(v) != 0 {
				t.Fatalf("Set-Cookie reached the WebView: %v", v)
			}
			if tc.wantCode >= 500 && rec.Header().Get("Content-Disposition") != "" {
				t.Fatal("an error kept the body's Content-Disposition")
			}
		})
	}
}

// TestKeychainSharesTheLockout: turning the keychain on proves the passphrase,
// so it is no way around the limits of an unseal.
func TestKeychainSharesTheLockout(t *testing.T) {
	t.Parallel()
	clock := &testClock{t: time.Now()}
	h := newDesktopHarness(t, func(cfg *Config) { cfg.Now = clock.now })
	h.d.setUp, h.d.keyErr = true, desktop.ErrWrongPassphrase
	csrf := h.csrf(t)
	for i := range pairPolicy.lockAfter {
		if rec := h.do(t, "PUT", "/api/desktop/keychain", `{"enabled":true,"passphrase":"wrong"}`, csrf); rec.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d: %d %s", i, rec.Code, rec.Body)
		}
		clock.advance(3 * time.Second)
	}
	h.d.keyErr = nil
	if rec := h.do(t, "PUT", "/api/desktop/keychain", `{"enabled":true,"passphrase":"right"}`, csrf); rec.Code != http.StatusTooManyRequests {
		t.Errorf("keychain after the lockout: %d", rec.Code)
	}
	if rec := h.do(t, "POST", "/api/vault/unseal", `{"passphrase":"right"}`, csrf); rec.Code != http.StatusTooManyRequests {
		t.Errorf("unseal after the lockout: %d", rec.Code)
	}
	// Turning it off proves nothing and stays possible.
	if rec := h.do(t, "PUT", "/api/desktop/keychain", `{"enabled":false}`, csrf); rec.Code != http.StatusNoContent {
		t.Errorf("off: %d %s", rec.Code, rec.Body)
	}
}
