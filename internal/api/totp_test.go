package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // an independent RFC 6238 client for the tests
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/core/vaultkeys"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

const (
	totpPassword   = "a long enough password"
	totpPassphrase = "an unseal passphrase" // #nosec G101 -- test value
)

type totpHarness struct {
	harness
	db    *store.DB
	users *auth.Service
	vault *vault.Service
	authz *rbac.Service
	logs  *bytes.Buffer
	ws    string
	srv   *Server
	creds *credential.Service
	ids   map[string]string
}

// newTOTPHarness serves the real auth, vault and rbac services with an
// instance admin "root" (workspace admin of one workspace) and an operator
// "alice".
func newTOTPHarness(t *testing.T, enrolment bool, more ...func(*Config)) totpHarness {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	log := audit.New(db.DB)
	vlt := vault.New(db.DB)
	if err := vlt.Initialize(t.Context(), vault.InitOptions{Passphrase: []byte(totpPassphrase)}); err != nil {
		t.Fatal(err)
	}
	users := auth.New(db.DB, vlt.SetupWithPassphrase, log, auth.WithVault(vlt))
	authz := rbac.New(db.DB, log)
	h := totpHarness{db: db, users: users, vault: vlt, authz: authz, logs: &bytes.Buffer{}, ids: map[string]string{}}
	for name, admin := range map[string]bool{"root": true, "alice": false} {
		u, err := users.CreateUser(t.Context(), auth.NewUser{Username: name, Password: []byte(totpPassword), InstanceAdmin: admin})
		if err != nil {
			t.Fatal(err)
		}
		h.ids[name] = u.ID
	}
	o := org.New(db.DB, log, authz)
	ws, err := o.CreateWorkspace(t.Context(), h.ids["root"], "A", "")
	if err != nil {
		t.Fatal(err)
	}
	h.ws = ws.ID
	for name, role := range map[string]rbac.Role{"root": rbac.RoleAdmin, "alice": rbac.RoleOperator} {
		if err := authz.SetMembership(t.Context(), h.ids["root"], h.ids[name], ws.ID, role); err != nil {
			t.Fatal(err)
		}
	}
	cfg := testConfig(fstest.MapFS{})
	cfg.Logger = slog.New(slog.NewTextHandler(h.logs, nil))
	cfg.Auth, cfg.TwoFactor, cfg.Users = users, users, users
	cfg.RBAC, cfg.TOTPPolicy, cfg.Members = authz, authz, authz
	cfg.Org, cfg.Audit, cfg.Vault = o, log, VaultService(vlt)
	h.creds = credential.NewForTests(db.DB, log, vlt, authz)
	cfg.Credentials, cfg.VaultKeys = h.creds, vaultkeys.New(vlt, log)
	cfg.TOTPEnrolment = enrolment
	for _, m := range more {
		m(&cfg)
	}
	h.srv = NewServer(cfg)
	h.harness = harness{h: h.srv.Handler()}
	return h
}

func totpCode(t *testing.T, secret string, offset int64) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha1.New, key)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(time.Now().Unix()/30+offset)) // #nosec G115 -- positive
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	o := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[o:o+4])&0x7fffffff)%1_000_000)
}

func (h totpHarness) password(t *testing.T, user, password string) *httptest.ResponseRecorder {
	t.Helper()
	return h.do(t, req{method: "POST", path: "/api/login",
		body: fmt.Sprintf(`{"username":%q,"password":%q}`, user, password)})
}

// session logs a user without a second factor in.
func (h totpHarness) session(t *testing.T, user string) string {
	t.Helper()
	rec := h.password(t, user, totpPassword)
	if rec.Code != 200 {
		t.Fatalf("login %s: %d %s", user, rec.Code, rec.Body)
	}
	return sessionCookie(t, rec).Value
}

// pending is the password step of an enrolled user; it returns the pending
// cookie's header.
func (h totpHarness) pending(t *testing.T, user string) http.Header {
	t.Helper()
	rec := h.password(t, user, totpPassword)
	if rec.Code != http.StatusAccepted || sessionCookie(t, rec) != nil {
		t.Fatalf("password step %s: %d %s", user, rec.Code, rec.Body)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == TOTPCookie {
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.MaxAge != 300 {
				t.Fatalf("cookie %+v", c)
			}
			return http.Header{"Cookie": {c.Name + "=" + c.Value}}
		}
	}
	t.Fatal("no pending cookie")
	return nil
}

func (h totpHarness) code(t *testing.T, cookie http.Header, code string) *httptest.ResponseRecorder {
	t.Helper()
	return h.do(t, req{method: "POST", path: "/api/login/totp", header: cookie, body: `{"code":"` + code + `"}`})
}

// enrol enrols user and returns the secret, the recovery codes and the new
// session.
func (h totpHarness) enrol(t *testing.T, user string) (string, []string, string) {
	t.Helper()
	cookie := h.session(t, user)
	rec := h.do(t, req{method: "POST", path: "/api/totp/enrol", cookie: cookie, body: `{"password":"` + totpPassword + `"}`})
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("enrol: %d %s", rec.Code, rec.Body)
	}
	secret := decodeInto[struct{ Secret, URI string }](t, rec.Body.Bytes()).Secret
	rec = h.do(t, req{method: "POST", path: "/api/totp/confirm", cookie: cookie, body: `{"code":"` + totpCode(t, secret, 0) + `"}`})
	if rec.Code != 200 {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
	}
	done := decodeInto[enrolledJSON](t, rec.Body.Bytes())
	next := sessionCookie(t, rec).Value
	if done.Session.CSRFToken != csrfToken(next) {
		t.Fatal("CSRF token is not the new session's")
	}
	if rec := h.do(t, req{method: "GET", path: "/api/session", cookie: cookie}); rec.Code != 401 {
		t.Fatalf("old session: %d", rec.Code)
	}
	return secret, done.RecoveryCodes, next
}

func wantCode(t *testing.T, what string, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status || (code != "" && !strings.Contains(rec.Body.String(), `"code":"`+code+`"`)) {
		t.Errorf("%s: %d %s, want %d %s", what, rec.Code, rec.Body, status, code)
	}
}

func TestTOTPLoginRoutes(t *testing.T) {
	t.Parallel()
	h := newTOTPHarness(t, true)
	secret, recovery, _ := h.enrol(t, "alice")

	p := h.pending(t, "alice")
	wantCode(t, "no cookie", h.code(t, nil, "000000"), 401, codeLoginExpired)
	// The pending handle is no session.
	handle := strings.TrimPrefix(p.Get("Cookie"), TOTPCookie+"=")
	wantCode(t, "handle as session", h.do(t, req{method: "GET", path: "/api/session", cookie: handle}), 401, "")
	wantCode(t, "cross-site", h.do(t, req{method: "POST", path: "/api/login/totp", header: p,
		origin: "https://evil.example", body: `{"code":"000000"}`}), 403, "")
	wantCode(t, "wrong", h.code(t, p, "abc"), 401, "")
	rec := h.code(t, p, totpCode(t, secret, 1))
	wantCode(t, "right", rec, 200, "")
	if sessionCookie(t, rec) == nil || strings.Contains(rec.Body.String(), "recoveryCodesLeft") {
		t.Fatalf("login: %s", rec.Body)
	}
	rec = h.code(t, h.pending(t, "alice"), recovery[0])
	wantCode(t, "recovery", rec, 200, "")
	if !strings.Contains(rec.Body.String(), `"recoveryCodesLeft":9`) {
		t.Fatalf("recovery: %s", rec.Body)
	}
	cookie := sessionCookie(t, rec).Value

	// The account routes.
	rec = h.do(t, req{method: "GET", path: "/api/totp", cookie: cookie})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"enabled":true,"available":true,"recoveryCodesLeft":9`) {
		t.Fatalf("status: %d %s", rec.Code, rec.Body)
	}
	body := func(password, code string) string { return fmt.Sprintf(`{"password":%q,"code":%q}`, password, code) }
	wantCode(t, "no csrf", h.do(t, req{method: "POST", path: "/api/totp/disable", cookie: cookie, csrf: "-",
		body: body(totpPassword, recovery[1])}), 403, "")
	wantCode(t, "wrong password", h.do(t, req{method: "POST", path: "/api/totp/disable", cookie: cookie,
		body: body("wrong password here", recovery[1])}), 403, codeWrongPassword)
	wantCode(t, "wrong code", h.do(t, req{method: "POST", path: "/api/totp/recovery-codes", cookie: cookie,
		body: body(totpPassword, "nope")}), 403, codeWrongCode)
	wantCode(t, "enrol again", h.do(t, req{method: "POST", path: "/api/totp/enrol", cookie: cookie,
		body: `{"password":"` + totpPassword + `"}`}), 409, codeAlreadyEnabled)
	rec = h.do(t, req{method: "POST", path: "/api/totp/recovery-codes", cookie: cookie, body: body(totpPassword, recovery[1])})
	wantCode(t, "new codes", rec, 200, "")
	fresh := decodeInto[struct{ RecoveryCodes []string }](t, rec.Body.Bytes()).RecoveryCodes
	wantCode(t, "disable", h.do(t, req{method: "POST", path: "/api/totp/disable", cookie: cookie,
		body: body(totpPassword, fresh[0])}), 204, "")
	h.session(t, "alice")

	// Nothing secret reaches the server log or the audit log.
	var audited string
	if err := h.db.QueryRowContext(t.Context(), `SELECT group_concat(action || result || details || target, char(10))
		FROM audit_events`).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	for _, s := range append(append([]string{secret, handle, totpPassword}, recovery...), fresh...) {
		if strings.Contains(h.logs.String(), s) || strings.Contains(audited, s) {
			t.Errorf("a secret is logged")
		}
	}
	for _, want := range []string{"auth.loginsecond_factor_required", "auth.totpfailure", "auth.totpsuccess",
		"auth.totp_disablefailure", "auth.totp_recovery_codesfailure"} {
		if !strings.Contains(audited, want) {
			t.Errorf("no %s event", want)
		}
	}
}

// Wrong codes are counted per user across password steps, which do not
// reset them (T96).
func TestTOTPThrottling(t *testing.T) {
	t.Parallel()
	// The clock stands still: the first delay is 1 s, which a slow password
	// step would otherwise outlast.
	start := time.Now()
	h := newTOTPHarness(t, true, func(c *Config) { c.Now = func() time.Time { return start } })
	secret, _, _ := h.enrol(t, "alice")
	var throttled *httptest.ResponseRecorder
	for range pairPolicy.lockAfter + 1 {
		rec := h.code(t, h.pending(t, "alice"), "wrong")
		if rec.Code == http.StatusTooManyRequests {
			throttled = rec
			break
		}
		wantCode(t, "wrong", rec, 401, "")
	}
	if throttled == nil || throttled.Header().Get("Retry-After") == "" {
		t.Fatal("wrong codes were not throttled across password steps")
	}
	// Still refused with the right code.
	wantCode(t, "right code", h.code(t, h.pending(t, "alice"), totpCode(t, secret, 1)), 429, "")
}

// Wrong codes are also counted per user across clients, so spreading guesses
// over addresses does not help (T96).
func TestTOTPThrottlingAcrossClients(t *testing.T) {
	t.Parallel()
	start := time.Now()
	h := newTOTPHarness(t, true, func(c *Config) { c.Now = func() time.Time { return start } })
	secret, _, _ := h.enrol(t, "alice")
	from := func(ip, code string) *httptest.ResponseRecorder {
		return h.do(t, req{method: "POST", path: "/api/login/totp", remote: ip + ":1000",
			header: h.pending(t, "alice"), body: `{"code":"` + code + `"}`})
	}
	// No client goes past its own free failures.
	for i := range userPolicy.free + 1 {
		ip := fmt.Sprintf("192.0.2.%d", 1+i/pairPolicy.free)
		wantCode(t, "wrong from "+ip, from(ip, "wrong"), 401, "")
	}
	wantCode(t, "right code from a new client", from("198.51.100.1", totpCode(t, secret, 1)), 429, "")
}

func TestTOTPSealed(t *testing.T) {
	t.Parallel()
	h := newTOTPHarness(t, true)
	rootSecret, _, _ := h.enrol(t, "root")
	h.enrol(t, "alice")
	h.vault.Seal()

	rec := h.password(t, "alice", totpPassword)
	if !strings.Contains(rec.Body.String(), `"vaultSealed":true,"canUnseal":false`) {
		t.Fatalf("alice: %d %s", rec.Code, rec.Body)
	}
	unseal := func(p http.Header, passphrase string) *httptest.ResponseRecorder {
		return h.do(t, req{method: "POST", path: "/api/login/totp/unseal", header: p, body: `{"passphrase":"` + passphrase + `"}`})
	}
	wantCode(t, "non-admin unseal", unseal(h.pending(t, "alice"), totpPassphrase), 403, "")
	wantCode(t, "no pending login", unseal(nil, totpPassphrase), 401, codeLoginExpired)

	rec = h.password(t, "root", totpPassword)
	if !strings.Contains(rec.Body.String(), `"canUnseal":true`) {
		t.Fatalf("root: %d %s", rec.Code, rec.Body)
	}
	p := h.pending(t, "root")
	wantCode(t, "sealed code", h.code(t, p, totpCode(t, rootSecret, 1)), 423, codeVaultSealed)
	wantCode(t, "wrong passphrase", unseal(p, "not the passphrase"), 400, "")
	rec = unseal(p, totpPassphrase)
	wantCode(t, "unseal", rec, 204, "")
	if sessionCookie(t, rec) != nil {
		t.Fatal("unsealing started a session")
	}
	wantCode(t, "code after unseal", h.code(t, p, totpCode(t, rootSecret, 1)), 200, "")

	var via, denied int
	if err := h.db.QueryRowContext(t.Context(), `SELECT
		(SELECT count(*) FROM audit_events WHERE action = 'vault.unseal' AND result = 'success' AND details LIKE '%pending_login%'),
		(SELECT count(*) FROM audit_events WHERE action = 'vault.unseal' AND result = 'denied')`).Scan(&via, &denied); err != nil ||
		via != 1 || denied != 1 {
		t.Errorf("unseal events: %d %d %v", via, denied, err)
	}

	// A pending login voided meanwhile unseals nothing.
	h.vault.Seal()
	p = h.pending(t, "root")
	if _, err := h.users.ResetTOTP(t.Context(), "root"); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "voided", unseal(p, totpPassphrase), 401, codeLoginExpired)

	// Nor one of an account that must change its password first.
	if _, err := h.db.ExecContext(t.Context(), `UPDATE users SET password_change_required = 1 WHERE id = ?`, h.ids["root"]); err != nil {
		t.Fatal(err)
	}
	rec = h.password(t, "root", totpPassword)
	if strings.Contains(rec.Body.String(), `"canUnseal":true`) {
		t.Fatalf("offered: %s", rec.Body)
	}
}

func TestTOTPAdminResetAndRequirement(t *testing.T) {
	t.Parallel()
	h := newTOTPHarness(t, true)
	root := h.session(t, "root")
	alice := h.session(t, "alice")
	require := "/api/workspaces/" + h.ws + "/require-totp"
	adminRequire := "/api/admin/workspaces/" + h.ws + "/require-totp"
	reset := "/api/admin/users/" + h.ids["alice"] + "/totp"
	on := `{"required":true}`

	wantCode(t, "operator sets", h.do(t, req{method: "PUT", path: require, cookie: alice, body: on}), 403, "")
	wantCode(t, "operator sets as admin", h.do(t, req{method: "PUT", path: adminRequire, cookie: alice, body: on}), 403, "")
	wantCode(t, "operator resets", h.do(t, req{method: "DELETE", path: reset, cookie: alice}), 403, "")
	wantCode(t, "not enrolled", h.do(t, req{method: "DELETE", path: reset, cookie: root}), 409, codeNotEnabled)
	wantCode(t, "enrol first", h.do(t, req{method: "PUT", path: require, cookie: root, body: on}), 409, codeEnrolFirst)
	wantCode(t, "empty", h.do(t, req{method: "PUT", path: adminRequire, cookie: root, body: `{}`}), 400, "")

	_, _, root = h.enrol(t, "root")
	wantCode(t, "require", h.do(t, req{method: "PUT", path: require, cookie: root, body: on}), 200, "")
	rec := h.do(t, req{method: "GET", path: adminRequire, cookie: root})
	if !strings.Contains(rec.Body.String(), `"required":true`) {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	folders := "/api/workspaces/" + h.ws + "/folders"
	wantCode(t, "enrolled admin", h.do(t, req{method: "GET", path: folders, cookie: root}), 200, "")
	wantCode(t, "not enrolled", h.do(t, req{method: "GET", path: folders, cookie: alice}), 403, codeTOTPRequired)
	var filed int
	if err := h.db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE action = 'access.denied'
		AND workspace_id = ? AND details LIKE '%totp_required%'`, h.ws).Scan(&filed); err != nil || filed != 1 {
		t.Errorf("denial under the workspace: %d %v", filed, err)
	}
	rec = h.do(t, req{method: "GET", path: "/api/totp", cookie: alice})
	if !strings.Contains(rec.Body.String(), `"requiredBy":[{"id":"`+h.ws+`"`) {
		t.Fatalf("required by: %s", rec.Body)
	}
	// Alice can still enrol, and then gets in.
	_, _, alice = h.enrol(t, "alice")
	wantCode(t, "after enrolling", h.do(t, req{method: "GET", path: folders, cookie: alice}), 200, "")

	rec = h.do(t, req{method: "GET", path: "/api/admin/users", cookie: root})
	if strings.Count(rec.Body.String(), `"totpEnabled":true`) != 2 {
		t.Fatalf("users: %s", rec.Body)
	}
	wantCode(t, "own reset", h.do(t, req{method: "DELETE", path: "/api/admin/users/" + h.ids["root"] + "/totp", cookie: root}), 409, "")
	wantCode(t, "reset", h.do(t, req{method: "DELETE", path: reset, cookie: root}), 204, "")
	wantCode(t, "session after reset", h.do(t, req{method: "GET", path: "/api/session", cookie: alice}), 401, "")
}

// Until the web UI can complete a two-factor login, nothing can turn it on
// (T1.8 Decision 15).
func TestTOTPEnrolmentOff(t *testing.T) {
	t.Parallel()
	h := newTOTPHarness(t, false)
	root := h.session(t, "root")
	wantCode(t, "enrol", h.do(t, req{method: "POST", path: "/api/totp/enrol", cookie: root,
		body: `{"password":"` + totpPassword + `"}`}), 404, codeTOTPUnavailable)
	wantCode(t, "confirm", h.do(t, req{method: "POST", path: "/api/totp/confirm", cookie: root,
		body: `{"code":"000000"}`}), 404, codeTOTPUnavailable)
	wantCode(t, "require", h.do(t, req{method: "PUT", path: "/api/workspaces/" + h.ws + "/require-totp", cookie: root,
		body: `{"required":true}`}), 404, codeTOTPUnavailable)
	rec := h.do(t, req{method: "GET", path: "/api/totp", cookie: root})
	if !strings.Contains(rec.Body.String(), `"available":false`) {
		t.Fatalf("status: %s", rec.Body)
	}
}

func TestTOTPNotOnDesktop(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"POST /api/login/totp", "POST /api/login/totp/unseal", "GET /api/totp", "POST /api/totp/enrol",
		"POST /api/totp/confirm", "POST /api/totp/disable", "POST /api/totp/recovery-codes",
		"PUT /api/workspaces/{workspace}/require-totp", "PUT /api/admin/workspaces/{id}/require-totp",
		"DELETE /api/admin/users/{id}/totp"} {
		if !refusedOnDesktop(p) {
			t.Errorf("%s is served on desktop", p)
		}
	}
}

// The second step's error events are gated: a caller with only a password
// cannot fill the audit log with them (T96).
func TestTOTPErrorEventsAreBounded(t *testing.T) {
	t.Parallel()
	h := newTOTPHarness(t, true)
	secret, _, _ := h.enrol(t, "alice")
	p := h.pending(t, "alice")
	// A secret that no longer opens makes every attempt a server error.
	if _, err := h.db.ExecContext(t.Context(), `UPDATE secrets SET ciphertext = x'00'`); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		wantCode(t, "broken secret", h.code(t, p, totpCode(t, secret, 1)), 500, "")
	}
	var n int
	if err := h.db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events
		WHERE action = 'auth.totp' AND result = 'error'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d error events, %v", n, err)
	}
}

// Linking an identity adds a way in without the second factor, so an
// enrolled user proves theirs first (T99).
func TestTOTPRequiredToLink(t *testing.T) {
	t.Parallel()
	fo := &fakeOIDC{linkPassword: totpPassword}
	h := newTOTPHarness(t, true, func(cfg *Config) { cfg.OIDC, cfg.SSOProviders = fo, fakeProviders{"corp": "https://idp.example.com"} })
	_, recovery, cookie := h.enrol(t, "alice")
	link := func(cookie, code string) *httptest.ResponseRecorder {
		return h.do(t, req{method: "POST", path: "/api/auth/oidc/corp/link", cookie: cookie,
			body: fmt.Sprintf(`{"password":%q,"code":%q}`, totpPassword, code)})
	}
	wantCode(t, "no code", link(cookie, ""), 403, codeWrongCode)
	wantCode(t, "wrong code", link(cookie, "nope"), 403, codeWrongCode)
	rec := link(cookie, "")
	if strings.Contains(rec.Body.String(), "authorize") || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("link attempt released without the second factor: %s", rec.Body)
	}
	wantCode(t, "with a code", link(cookie, recovery[0]), 200, "")
	wantCode(t, "used code", link(cookie, recovery[0]), 403, codeWrongCode)
	// Without a second factor the password is enough.
	wantCode(t, "not enrolled", link(h.session(t, "root"), ""), 200, "")

	// The admin route adds no way in without the factor either.
	_, _, root := h.enrol(t, "root")
	wantCode(t, "own account by the admin route", h.do(t, req{method: "PUT", path: "/api/admin/users/" + h.ids["root"] + "/identity",
		cookie: root, body: `{"provider":"corp","subject":"s1"}`}), 409, "")
}
