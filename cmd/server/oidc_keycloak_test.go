//go:build keycloak

package main

// The Keycloak acceptance harness for OIDC sign-in (T10.3c). It drives the
// real flow against a Keycloak in a container: Lumarack's real services and
// HTTPS server, a cookie-keeping HTTP client as the browser, Keycloak's login
// form and the callback. It needs `make keycloak-up` first and runs with
// `make test-keycloak`; plain `make test` and `make check` never build it.
//
// The tests share fixed ports (the realm registers the redirect URIs), so they
// run one after another.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- what authenticator apps use
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/oidc"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

// Test values, matching test/keycloak/realm-lumarack-test.json. None is a real
// secret.
const (
	kcIssuer     = "https://127.0.0.1:18444/realms/lumarack-test"
	kcClientID   = "lumarack"
	kcSecret     = "test-only-client-secret" // #nosec G101 -- test value
	kcPassword   = "test-only-password"      // #nosec G101 -- test value
	lumaListen   = "127.0.0.1:18443"
	lumaHost     = "localhost:18443"
	lumaBase     = "https://" + lumaHost
	localPW      = "a long local test password"
	adminPW      = "a long admin test password"
	subAlice     = "00000000-0000-4000-8000-0000000000a1"
	subBob       = "00000000-0000-4000-8000-0000000000b2"
	subCarol     = "00000000-0000-4000-8000-0000000000c3"
	subEve       = "00000000-0000-4000-8000-0000000000e5"
	subGrace     = "00000000-0000-4000-8000-000000000007"
	subIda       = "00000000-0000-4000-8000-000000000009"
	kcOTPSecret  = "test-only-otp-secret" // #nosec G101 -- test value
	subMallory   = "00000000-0000-4000-8000-000000000008"
	defaultCerts = "../../test/keycloak/.certs"
)

func kcCerts() string {
	if d := os.Getenv("LUMARACK_KEYCLOAK_CERTS"); d != "" {
		return d
	}
	return defaultCerts
}

// kcProvider is a provider configuration for the realm's client.
func kcProvider(id string, mods ...func(*oidc.ProviderConfig)) oidc.ProviderConfig {
	pc := oidc.ProviderConfig{ID: id, Name: "Keycloak " + id, Issuer: kcIssuer, ClientID: kcClientID,
		ClientSecret: kcSecret, Scopes: []string{"email", "profile"}}
	for _, m := range mods {
		m(&pc)
	}
	return pc
}

// stack is Lumarack, in-process, on the port the realm's redirect URIs name.
type stack struct {
	t       *testing.T
	db      *store.DB
	users   *auth.Service
	audit   *audit.Log
	authz   *rbac.Service
	roots   *x509.CertPool
	logs    *syncBuffer
	adminID string
	secrets []string // values that must never reach the server log
	skew    atomic.Int64
}

// tick moves the rate limiters' clock on a minute, so that the test's many
// sign-in starts from one address stay under the per-minute start limit
// without weakening it for the server under test. Sessions and tokens keep
// real time.
func (s *stack) tick() { s.skew.Add(int64(time.Minute)) }

func (s *stack) now() time.Time { return time.Now().Add(time.Duration(s.skew.Load())) }

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func startLumarack(t *testing.T, providers ...oidc.ProviderConfig) *stack {
	t.Helper()
	ctx := t.Context()
	caPEM, err := os.ReadFile(filepath.Join(kcCerts(), "ca.pem")) // #nosec G304 -- test fixture path
	if err != nil {
		t.Fatalf("the Keycloak CA is missing (run `make keycloak-up`): %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("ca.pem holds no certificate")
	}
	db, err := openStore(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	auditLog := audit.New(db.DB)
	vlt := vault.New(db.DB)
	users := auth.New(db.DB, vlt.SetupWithPassphrase, auditLog)
	admin, err := users.Setup(ctx, auth.SetupInput{Username: "admin", Password: []byte(adminPW),
		VaultPassphrase: []byte("a vault passphrase for tests")})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	for i := range providers {
		providers[i].RootCAs = roots
	}
	authz := rbac.New(db.DB, auditLog)
	logs := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	svc, err := oidc.New(oidc.Config{RedirectBase: lumaBase, Providers: providers}, users, auditLog, logger, oidc.WithGroups(authz))
	if err != nil {
		t.Fatalf("oidc: %v", err)
	}
	cert := certFor(t, "localhost")
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(leaf)

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", lumaListen)
	if err != nil {
		t.Fatalf("listening on %s (a previous run still holding it?): %v", lumaListen, err)
	}
	sctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s := &stack{t: t, db: db, users: users, audit: auditLog, authz: authz, roots: roots, logs: logs, adminID: admin.ID,
		secrets: []string{kcSecret, kcPassword, localPW, adminPW}}
	srv := api.NewServer(api.Config{Now: s.now, OIDC: svc, SSOProviders: svc, Addr: lumaListen, TLSCertificate: cert,
		AllowedHosts: []string{lumaHost}, Logger: logger, UI: fstest.MapFS{}, Auth: users,
		Vault: api.VaultService(vlt), RBAC: authz, Audit: auditLog, Users: users})
	go func() {
		defer close(done)
		_ = srv.Serve(sctx, ln)
	}()
	s.logs = logs
	t.Cleanup(func() {
		cancel()
		<-done
		// Nothing secret in the log, whatever happened (T10.3 decision 9).
		for _, v := range s.secrets {
			if strings.Contains(logs.String(), v) {
				t.Errorf("the server log holds a secret value %q...", v[:6])
			}
		}
	})
	return s
}

// addUser creates a local account with a known password and a live session
// token for it (the one-time password is changed at once).
func (s *stack) addUser(name string) (id, token string) {
	s.t.Helper()
	otp, u, err := s.users.AdminCreateUser(s.t.Context(), s.adminID, name)
	if err != nil {
		s.t.Fatalf("create %s: %v", name, err)
	}
	first, _, err := s.users.Login(s.t.Context(), name, []byte(otp), "127.0.0.1")
	if err != nil {
		s.t.Fatalf("one-time login of %s: %v", name, err)
	}
	token, _, err = s.users.ChangePassword(s.t.Context(), u.ID, refOf(first), []byte(otp), []byte(localPW), "127.0.0.1")
	if err != nil {
		s.t.Fatalf("password of %s: %v", name, err)
	}
	return u.ID, token
}

func (s *stack) link(userID, sub string) {
	s.t.Helper()
	err := s.users.LinkIdentity(s.t.Context(), s.adminID, userID,
		auth.Identity{Provider: "kc", Issuer: kcIssuer, Subject: sub}, false)
	if err != nil {
		s.t.Fatalf("link: %v", err)
	}
}

func (s *stack) wantEvent(reason, sub string) {
	s.t.Helper()
	match := map[string]string{"reason": reason}
	if reason == "" {
		match = map[string]string{}
	}
	if sub != "" {
		match["subject"] = sub
	}
	ok, err := s.audit.HasEvent(s.t.Context(), oidc.ActionLogin, match)
	if err != nil || !ok {
		s.t.Fatalf("no %s event with %v (%v)", oidc.ActionLogin, match, err)
	}
}

// browser is a client that keeps cookies and follows redirects only when told.
type browser struct {
	s   *stack
	t   *testing.T
	c   *http.Client
	jar *cookiejar.Jar
}

func (s *stack) browser() *browser {
	jar, _ := cookiejar.New(nil)
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: s.roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == lumaHost {
				addr = lumaListen
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}
	s.t.Cleanup(tr.CloseIdleConnections)
	return &browser{s: s, t: s.t, jar: jar, c: &http.Client{Transport: tr, Jar: jar, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

type answer struct {
	status int
	loc    string
	body   string
}

func (b *browser) do(method, target string, form url.Values, hdr map[string]string, jsonBody string) answer {
	b.t.Helper()
	var body io.Reader
	switch {
	case form != nil:
		body = strings.NewReader(form.Encode())
	case jsonBody != "":
		body = strings.NewReader(jsonBody)
	}
	req, err := http.NewRequestWithContext(b.t.Context(), method, target, body)
	if err != nil {
		b.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if jsonBody != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, redact(target), err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	loc := ""
	if l, err := resp.Location(); err == nil {
		loc = l.String()
	}
	return answer{status: resp.StatusCode, loc: loc, body: string(raw)}
}

// redact keeps codes and states out of failure messages.
func redact(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i] + "?..."
	}
	return u
}

var loginAction = regexp.MustCompile(`action="([^"]*login-actions/authenticate[^"]*)"`)

// keycloakLogin opens the authorization URL, submits the login form as user
// and returns Keycloak's answer: a redirect to the callback on success, or the
// form again (status 200) when Keycloak refuses.
func (b *browser) keycloakLogin(authURL, user, password string) answer {
	b.t.Helper()
	page := b.do(http.MethodGet, authURL, nil, nil, "")
	if page.status/100 == 3 {
		return page // a Keycloak session exists: straight to the callback
	}
	m := loginAction.FindStringSubmatch(page.body)
	if page.status != http.StatusOK || m == nil {
		b.t.Fatalf("no Keycloak login form: %d", page.status)
	}
	return b.do(http.MethodPost, html.UnescapeString(m[1]),
		url.Values{"username": {user}, "password": {password}, "credentialId": {""}}, nil, "")
}

// start begins a sign-in at provider id and returns the authorization URL.
func (b *browser) start(id string) string {
	b.t.Helper()
	b.s.tick()
	a := b.do(http.MethodGet, lumaBase+"/auth/oidc/"+id+"/start", nil, nil, "")
	if a.status != http.StatusSeeOther || !strings.HasPrefix(a.loc, kcIssuer+"/protocol/openid-connect/auth?") {
		b.t.Fatalf("start %s = %d %q", id, a.status, redact(a.loc))
	}
	return a.loc
}

// authorize runs start and the Keycloak login for user, and returns the
// callback URL Keycloak sent the browser to.
func (b *browser) authorize(id, user string) string {
	b.t.Helper()
	a := b.keycloakLogin(b.start(id), user, kcPassword)
	if a.status/100 != 3 || !strings.HasPrefix(a.loc, lumaBase+"/auth/oidc/"+id+"/callback?") {
		b.t.Fatalf("Keycloak login of %s = %d %q", user, a.status, redact(a.loc))
	}
	return a.loc
}

// callback is the provider's cross-site navigation back to Lumarack.
func (b *browser) callback(target string) answer {
	b.t.Helper()
	return b.do(http.MethodGet, target, nil, map[string]string{"Sec-Fetch-Site": "cross-site"}, "")
}

func (b *browser) sessionCookie() string {
	u, _ := url.Parse(lumaBase)
	for _, c := range b.jar.Cookies(u) {
		if c.Name == api.SessionCookie {
			return c.Value
		}
	}
	return ""
}

func (b *browser) setSession(token string) {
	u, _ := url.Parse(lumaBase)
	b.jar.SetCookies(u, []*http.Cookie{{Name: api.SessionCookie, Value: token, Path: "/", Secure: true}}) // #nosec G124 -- request side
}

func (b *browser) attemptCookie() string {
	u, _ := url.Parse(lumaBase)
	for _, c := range b.jar.Cookies(u) {
		if c.Name == api.OIDCCookie {
			return c.Value
		}
	}
	return ""
}

var sameOrigin = map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": lumaBase}

// session reads /api/session as the browser: the status, and the user name
// and CSRF token when signed in.
func (b *browser) session() (status int, username, csrf string) {
	a := b.do(http.MethodGet, lumaBase+"/api/session", nil, map[string]string{"Sec-Fetch-Site": "same-origin"}, "")
	var v struct {
		CSRFToken string `json:"csrfToken"`
		User      struct {
			Username string `json:"username"`
		} `json:"user"`
	}
	_ = json.Unmarshal([]byte(a.body), &v)
	return a.status, v.User.Username, v.CSRFToken
}

func (b *browser) post(path, csrf, jsonBody string) answer {
	h := map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": lumaBase, "X-CSRF-Token": csrf}
	return b.do(http.MethodPost, lumaBase+path, nil, h, jsonBody)
}

// wantSignedIn checks a callback answer made a session for username.
func (b *browser) wantSignedIn(a answer, username string) {
	b.t.Helper()
	if a.status != http.StatusOK || !strings.Contains(a.body, `http-equiv="refresh"`) || b.sessionCookie() == "" {
		b.t.Fatalf("callback = %d, session cookie %t: %s", a.status, b.sessionCookie() != "", a.body)
	}
	if st, name, _ := b.session(); st != http.StatusOK || name != username {
		b.t.Fatalf("session = %d %q, want %q", st, name, username)
	}
}

// wantRefused checks a callback answer is a refusal with reason and left no
// session.
func (s *stack) wantRefused(b *browser, a answer, reason, sub string) {
	s.t.Helper()
	if a.status != http.StatusForbidden || !strings.Contains(a.body, "Reason: "+reason+".") || b.sessionCookie() != "" {
		s.t.Fatalf("callback = %d (want 403 %s), session cookie %t: %s", a.status, reason, b.sessionCookie() != "", a.body)
	}
	s.wantEvent(reason, sub)
}

func query(t *testing.T, raw, key string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get(key)
}

// Checklist 1 and 2: a user linked by an admin signs in and gets the session a
// password login gives; a user links themself in link mode; logout ends the
// session.
func TestKeycloakLoginLinkAndLogout(t *testing.T) {
	s := startLumarack(t, kcProvider("kc"))
	aliceID, _ := s.addUser("alice")
	s.link(aliceID, subAlice)

	b := s.browser()
	b.wantSignedIn(b.callback(b.authorize("kc", "alice")), "alice")
	s.wantEvent("", subAlice)
	if ok, _ := s.audit.HasEvent(t.Context(), oidc.ActionLogin, map[string]string{"provider": "kc", "subject": subAlice, "reason": "state_mismatch"}); ok {
		t.Fatal("a refusal was recorded for a good sign-in")
	}

	// Logout ends the session at once, also for a copy of the token.
	token := b.sessionCookie()
	_, _, csrf := b.session()
	if a := b.post("/api/logout", csrf, "{}"); a.status/100 != 2 {
		t.Fatalf("logout = %d %s", a.status, a.body)
	}
	other := s.browser()
	other.setSession(token)
	if st, _, _ := other.session(); st != http.StatusUnauthorized {
		t.Fatalf("session after logout = %d", st)
	}
	// Keycloak keeps its own session: single logout is out of scope (T10.3),
	// so the next sign-in needs no password. Informational.
	again := b.keycloakLogin(b.start("kc"), "alice", kcPassword)
	t.Logf("sign-in after logout, Keycloak session alive: redirect=%t", again.status/100 == 3)

	// Link mode: bob, signed in locally, links his Keycloak account.
	bobID, bobToken := s.addUser("bob")
	lb := s.browser()
	lb.setSession(bobToken)
	_, _, csrf = lb.session()
	if a := lb.post("/api/auth/oidc/kc/link", csrf, `{"password":"wrong password"}`); a.status != http.StatusForbidden {
		t.Fatalf("link with a wrong password = %d", a.status)
	}
	a := lb.post("/api/auth/oidc/kc/link", csrf, `{"password":"`+localPW+`"}`)
	var started struct{ URL string }
	_ = json.Unmarshal([]byte(a.body), &started)
	if a.status != http.StatusOK || !strings.Contains(started.URL, "prompt=login") || !strings.Contains(started.URL, "max_age=0") {
		t.Fatalf("link start = %d %s", a.status, redact(a.body))
	}
	cb := lb.keycloakLogin(started.URL, "bob", kcPassword)
	if cb.status/100 != 3 {
		t.Fatalf("Keycloak login for the link = %d", cb.status)
	}
	if got := lb.callback(cb.loc); got.status != http.StatusOK || !strings.Contains(got.body, "oidc=link") {
		t.Fatalf("link callback = %d %s", got.status, got.body)
	}
	// Nothing is written until bob confirms with his session and CSRF token.
	if _, _, err := s.users.LoginExternal(t.Context(), auth.Identity{Provider: "kc", Issuer: kcIssuer, Subject: subBob}, "127.0.0.1"); err == nil {
		t.Fatal("the callback alone linked the identity")
	}
	if p := lb.do(http.MethodGet, lumaBase+"/api/auth/oidc/link/pending", nil, map[string]string{"Sec-Fetch-Site": "same-origin"}, ""); p.status != http.StatusOK || !strings.Contains(p.body, subBob) {
		t.Fatalf("pending = %d %s", p.status, p.body)
	}
	if c := lb.post("/api/auth/oidc/link/confirm", csrf, "{}"); c.status != http.StatusNoContent {
		t.Fatalf("confirm = %d %s", c.status, c.body)
	}
	nb := s.browser()
	nb.wantSignedIn(nb.callback(nb.authorize("kc", "bob")), "bob")
	var linked string
	if err := s.db.QueryRowContext(t.Context(), `SELECT id FROM users WHERE external_subject = ?`, subBob).Scan(&linked); err != nil || linked != bobID {
		t.Fatalf("linked user = %q, %v", linked, err)
	}
}

// Checklist 6 and the hostile cases: unknown users, tampered state, replays,
// a nonce mismatch, a disabled user at the IdP, a user disabled in Lumarack.
func TestKeycloakRefusals(t *testing.T) {
	s := startLumarack(t, kcProvider("kc"))
	aliceID, _ := s.addUser("alice")
	s.link(aliceID, subAlice)
	graceID, _ := s.addUser("grace")
	s.link(graceID, subGrace)

	t.Run("unknown user with provisioning off", func(t *testing.T) {
		b := s.browser()
		s.wantRefused(b, b.callback(b.authorize("kc", "eve")), "unknown_identity", subEve)
		var n int
		_ = s.db.QueryRowContext(t.Context(), `SELECT count(*) FROM users WHERE username = 'eve'`).Scan(&n)
		if n != 0 {
			t.Fatal("eve was created")
		}
	})

	t.Run("tampered state then replay", func(t *testing.T) {
		b := s.browser()
		good := b.authorize("kc", "alice")
		handle := b.attemptCookie()
		bad := strings.Replace(good, "state="+query(t, good, "state"), "state=tampered", 1)
		s.wantRefused(b, b.callback(bad), "state_mismatch", "")
		// The refusal did not use up the attempt (review L2): the real
		// callback still works.
		b.wantSignedIn(b.callback(good), "alice")
		// A replay of the same callback: the attempt is gone.
		replay := s.browser()
		a := replay.callback(good)
		if a.status != http.StatusForbidden || replay.sessionCookie() != "" {
			t.Fatalf("replay without a cookie = %d", a.status)
		}
		// Even with the old attempt cookie put back.
		u, _ := url.Parse(lumaBase)
		replay.jar.SetCookies(u, []*http.Cookie{{Name: api.OIDCCookie, Value: handle, Path: "/", Secure: true}}) // #nosec G124 -- request side
		a = replay.callback(good)
		if a.status != http.StatusForbidden || !strings.Contains(a.body, "state_mismatch") || replay.sessionCookie() != "" {
			t.Fatalf("replay with the old cookie = %d %s", a.status, a.body)
		}
		// The used code on a fresh attempt: Keycloak refuses it.
		fresh := s.browser()
		state := query(t, fresh.start("kc"), "state")
		fresh2 := fresh.callback(lumaBase + "/auth/oidc/kc/callback?code=" + url.QueryEscape(query(t, good, "code")) + "&state=" + url.QueryEscape(state))
		s.wantRefused(fresh, fresh2, "idp_error", "")
		s.secrets = append(s.secrets, query(t, good, "code"))
	})

	t.Run("state from another browser", func(t *testing.T) {
		victim, attacker := s.browser(), s.browser()
		victim.start("kc")
		cb := attacker.authorize("kc", "alice") // the attacker's own code and state
		s.wantRefused(victim, victim.callback(cb), "state_mismatch", "")
	})

	t.Run("nonce mismatch", func(t *testing.T) {
		b := s.browser()
		u, _ := url.Parse(b.start("kc"))
		q := u.Query()
		q.Set("nonce", "an-attacker-chosen-nonce")
		u.RawQuery = q.Encode()
		a := b.keycloakLogin(u.String(), "alice", kcPassword)
		if a.status/100 != 3 {
			t.Fatalf("Keycloak login = %d", a.status)
		}
		s.wantRefused(b, b.callback(a.loc), "token_invalid", "")
	})

	t.Run("disabled at the IdP", func(t *testing.T) {
		b := s.browser()
		a := b.keycloakLogin(b.start("kc"), "frank", kcPassword)
		if a.status/100 == 3 || strings.Contains(a.loc, "code=") || b.sessionCookie() != "" {
			t.Fatalf("Keycloak let a disabled user through: %d", a.status)
		}
		// And a wrong password.
		w := s.browser()
		a = w.keycloakLogin(w.start("kc"), "alice", "not the password")
		if a.status/100 == 3 {
			t.Fatalf("Keycloak accepted a wrong password: %d", a.status)
		}
	})

	t.Run("disabled in Lumarack", func(t *testing.T) {
		b := s.browser()
		b.wantSignedIn(b.callback(b.authorize("kc", "grace")), "grace")
		if err := s.users.SetDisabled(t.Context(), s.adminID, graceID, true); err != nil {
			t.Fatal(err)
		}
		if st, _, _ := b.session(); st != http.StatusUnauthorized {
			t.Fatalf("session of a disabled user = %d", st)
		}
		n := s.browser()
		s.wantRefused(n, n.callback(n.authorize("kc", "grace")), "disabled", subGrace)
	})
}

// Checklist 6: provisioning.
func TestKeycloakProvisioning(t *testing.T) {
	s := startLumarack(t, kcProvider("kcprov", func(p *oidc.ProviderConfig) {
		p.Provision, p.RequiredClaim, p.RequiredClaimValues = true, "groups", []string{"ops"}
	}))
	s.addUser("dave") // not linked: Keycloak's dave must never become this account

	b := s.browser()
	b.wantSignedIn(b.callback(b.authorize("kcprov", "carol")), "carol")
	var admin, members int
	if err := s.db.QueryRowContext(t.Context(), `SELECT instance_admin, (SELECT count(*) FROM memberships m WHERE m.user_id = u.id)
		FROM users u WHERE username = 'carol' AND external_subject = ?`, subCarol).Scan(&admin, &members); err != nil {
		t.Fatalf("provisioned user: %v", err)
	}
	if admin != 0 || members != 0 {
		t.Fatalf("provisioned user has admin=%d memberships=%d", admin, members)
	}

	c := s.browser()
	s.wantRefused(c, c.callback(c.authorize("kcprov", "dave")), "username_taken", "")
	var linked int
	_ = s.db.QueryRowContext(t.Context(), `SELECT count(*) FROM users WHERE username = 'dave' AND external_subject IS NOT NULL`).Scan(&linked)
	if linked != 0 {
		t.Fatal("dave's account was linked by username")
	}

	m := s.browser()
	s.wantRefused(m, m.callback(m.authorize("kcprov", "mallory")), "token_invalid", "")
	var n int
	_ = s.db.QueryRowContext(t.Context(), `SELECT count(*) FROM users WHERE username = 'mallory'`).Scan(&n)
	if n != 0 {
		t.Fatal("mallory, outside required_claim, was created")
	}
}

// Checklist 3: a wrong client secret fails with a constant reason and logs
// nothing but it (the cleanup checks the log for the secrets).
func TestKeycloakWrongClientSecret(t *testing.T) {
	s := startLumarack(t, kcProvider("kcsecret", func(p *oidc.ProviderConfig) { p.ClientSecret = "test-only-the-wrong-secret" }))
	s.secrets = append(s.secrets, "test-only-the-wrong-secret")
	b := s.browser()
	s.wantRefused(b, b.callback(b.authorize("kcsecret", "alice")), "idp_error", "")
}

// Checklist 5, the refusal half: with required_acr set to a level the
// password login does not reach, the sign-in is refused. A step-up (MFA) flow
// in the realm for the positive half stays manual.
func TestKeycloakRequiredACR(t *testing.T) {
	s := startLumarack(t,
		kcProvider("kcacr", func(p *oidc.ProviderConfig) { p.RequiredACR = "2" }),
		kcProvider("kc", func(p *oidc.ProviderConfig) { p.RequiredACR = "1" }))
	aliceID, _ := s.addUser("alice")
	if err := s.users.LinkIdentity(t.Context(), s.adminID, aliceID,
		auth.Identity{Provider: "kcacr", Issuer: kcIssuer, Subject: subAlice}, false); err != nil {
		t.Fatal(err)
	}
	b := s.browser()
	s.wantRefused(b, b.callback(b.authorize("kcacr", "alice")), "token_invalid", "")
	// The control: the level a password login does reach is accepted, so the
	// refusal above is about the level and not a missing claim.
	bobID, _ := s.addUser("bob")
	s.link(bobID, subBob)
	c := s.browser()
	c.wantSignedIn(c.callback(c.authorize("kc", "bob")), "bob")
}

// The issuer is pinned: a discovery document that names another issuer than
// the configured one makes the provider unavailable, and nothing starts.
func TestKeycloakIssuerPinned(t *testing.T) {
	for name, issuer := range map[string]string{
		"another host name for the same realm": strings.Replace(kcIssuer, "127.0.0.1", "localhost", 1),
		"a trailing slash":                     kcIssuer + "/",
		"a realm that does not exist":          "https://127.0.0.1:18444/realms/no-such-realm",
	} {
		t.Run(name, func(t *testing.T) {
			s := startLumarack(t, kcProvider("kcissuer", func(p *oidc.ProviderConfig) { p.Issuer = issuer }))
			b := s.browser()
			a := b.do(http.MethodGet, lumaBase+"/auth/oidc/kcissuer/start", nil, nil, "")
			if a.status != http.StatusBadGateway || b.attemptCookie() != "" || a.loc != "" {
				t.Fatalf("start = %d %q", a.status, a.loc)
			}
		})
	}
}

// otpCode is the code an authenticator app shows for the realm's test secret.
func otpCode(t time.Time) string {
	h := hmac.New(sha1.New, []byte(kcOTPSecret))
	var step [8]byte
	binary.BigEndian.PutUint64(step[:], uint64(t.Unix()/30)) // #nosec G115 -- positive
	h.Write(step[:])
	sum := h.Sum(nil)
	at := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[at:])&0x7fffffff)%1_000_000)
}

// TestKeycloakSecondFactor is the positive half of the check of required_acr
// (T10.3, item 5): Lumarack asks for the level, Keycloak asks for the code of
// an authenticator app, and the sign-in that passes it is accepted.
func TestKeycloakSecondFactor(t *testing.T) {
	mfa := func(acr string) func(*oidc.ProviderConfig) {
		return func(p *oidc.ProviderConfig) { p.ClientID, p.RequiredACR = "lumarack-mfa", acr }
	}
	s := startLumarack(t, kcProvider("kcmfa", mfa("2")))
	idaID, _ := s.addUser("ida")
	if err := s.users.LinkIdentity(t.Context(), s.adminID, idaID,
		auth.Identity{Provider: "kcmfa", Issuer: kcIssuer, Subject: subIda}, false); err != nil {
		t.Fatal(err)
	}
	b := s.browser()
	start := b.start("kcmfa")
	page := b.keycloakLogin(start, "ida", kcPassword)
	m := loginAction.FindStringSubmatch(page.body)
	if page.status != http.StatusOK || m == nil || !strings.Contains(page.body, `name="otp"`) {
		t.Fatalf("Keycloak did not ask for the code after the password: %d", page.status)
	}
	code := func(v string) answer {
		return b.do(http.MethodPost, html.UnescapeString(m[1]), url.Values{"otp": {v}}, nil, "")
	}
	wrong := "000000"
	if otpCode(time.Now()) == wrong {
		wrong = "000001"
	}
	if page = code(wrong); page.status != http.StatusOK {
		t.Fatalf("Keycloak took a wrong code: %d", page.status)
	}
	if m = loginAction.FindStringSubmatch(page.body); m == nil {
		t.Fatal("no form after a wrong code")
	}
	a := code(otpCode(time.Now()))
	if a.status/100 != 3 || !strings.HasPrefix(a.loc, lumaBase+"/auth/oidc/kcmfa/callback?") {
		t.Fatalf("after the right code = %d %q", a.status, redact(a.loc))
	}
	b.wantSignedIn(b.callback(a.loc), "ida")

	// The same user in another browser, whose request for the level was taken
	// out on the way: Keycloak is content with the password, Lumarack is not.
	c := s.browser()
	u, err := url.Parse(c.start("kcmfa"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("acr_values") != "2" {
		t.Fatalf("Lumarack asked for level %q", q.Get("acr_values"))
	}
	q.Del("acr_values")
	u.RawQuery = q.Encode()
	a = c.keycloakLogin(u.String(), "ida", kcPassword)
	if a.status/100 != 3 {
		t.Fatalf("a password login without a level = %d", a.status)
	}
	s.wantRefused(c, c.callback(a.loc), "token_invalid", "")
}

// TestKeycloakGroupRoles: the groups in Keycloak's token give a role while
// the user is in them (R0.13).
func TestKeycloakGroupRoles(t *testing.T) {
	s := startLumarack(t, kcProvider("kc", func(p *oidc.ProviderConfig) { p.GroupsClaim = "groups" }))
	const ws = "operations"
	if _, err := s.db.ExecContext(t.Context(), `INSERT INTO workspaces (id, name) VALUES (?, ?)`, ws, ws); err != nil {
		t.Fatal(err)
	}
	if _, err := s.authz.CreateMapping(t.Context(), s.adminID, rbac.Mapping{Provider: "kc", Issuer: kcIssuer, GroupKey: "ops", GroupName: "ops",
		WorkspaceID: ws, Role: rbac.RoleOperator}); err != nil {
		t.Fatal(err)
	}
	for name, u := range map[string]struct {
		sub string
		in  bool
	}{"alice": {subAlice, true}, "mallory": {subMallory, false}} {
		id, _ := s.addUser(name)
		s.link(id, u.sub)
		b := s.browser()
		b.wantSignedIn(b.callback(b.authorize("kc", name)), name)
		if err := s.authz.Authorize(t.Context(), id, rbac.PermConnect, ws); (err == nil) != u.in {
			t.Errorf("%s may connect: %v, want %t", name, err, u.in)
		}
		if err := s.authz.Authorize(t.Context(), id, rbac.PermManageCredentials, ws); err == nil {
			t.Errorf("%s may manage credentials", name)
		}
	}
}
