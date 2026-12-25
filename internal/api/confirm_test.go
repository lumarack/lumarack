package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/credential"
	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/oidc"
	"github.com/lumarack/lumarack/internal/core/vaultkeys"
)

// revealHarness is a TOTP harness with a credential to reveal.
func revealHarness(t *testing.T, more ...func(*Config)) (h totpHarness, path string, clock *testClock) {
	t.Helper()
	clock = &testClock{t: time.Now()}
	h = newTOTPHarness(t, true, append(more, func(cfg *Config) { cfg.Now = clock.now })...)
	creds := h.creds
	p, err := creds.CreateProfile(t.Context(), h.ids["root"], h.ws, credential.NewProfile{Name: "p", Kind: credential.KindSSH,
		SecretType: credential.SecretPassword, Username: "root", Secret: []byte("stored-secret")})
	if err != nil {
		t.Fatal(err)
	}
	return h, "/api/workspaces/" + h.ws + "/credential-profiles/" + p.ID + "/reveal", clock
}

func (h totpHarness) events(t *testing.T, action, result string) int {
	t.Helper()
	var n int
	if err := h.db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE action = ? AND result = ?`,
		action, result).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRevealNeedsPassword(t *testing.T) {
	t.Parallel()
	h, path, clock := revealHarness(t)
	root := h.session(t, "root")
	post := func(cookie, body string) *httptest.ResponseRecorder {
		return h.do(t, req{method: "POST", path: path, cookie: cookie, body: body})
	}
	rec := post(root, `{}`)
	wantCode(t, "no proof", rec, http.StatusForbidden, codeConfirmRequired)
	if !strings.Contains(rec.Body.String(), `"method":"password"`) || strings.Contains(rec.Body.String(), "stored-secret") {
		t.Fatalf("no proof: %s", rec.Body)
	}
	if h.events(t, credential.ActionReveal, "failure") != 0 {
		t.Error("the question was recorded as a refusal")
	}
	wantCode(t, "wrong password", post(root, `{"password":"not the password"}`), http.StatusForbidden, codeWrongPassword)
	if h.events(t, "auth."+actionRevealConfirm, "failure") != 1 {
		t.Error("the wrong password was not recorded")
	}
	// The vault passphrase is the desktop's way, not a server's.
	wantCode(t, "passphrase on a server", post(root, `{"passphrase":"`+totpPassphrase+`"}`), http.StatusForbidden, codeWrongPassword)

	rec = post(root, `{"password":"`+totpPassword+`"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "stored-secret") || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("right password: %d %s", rec.Code, rec.Body)
	}
	// A few minutes in this session, not in another one of the same user.
	if rec := post(root, `{}`); rec.Code != http.StatusOK {
		t.Fatalf("within the grace: %d %s", rec.Code, rec.Body)
	}
	other := h.session(t, "root")
	wantCode(t, "another session", post(other, `{}`), http.StatusForbidden, codeConfirmRequired)
	clock.advance(confirmGrace)
	wantCode(t, "after the grace", post(root, `{}`), http.StatusForbidden, codeConfirmRequired)

	// Nobody without the right is asked, or helped by a right password.
	alice := h.session(t, "alice")
	for _, body := range []string{`{}`, `{"password":"` + totpPassword + `"}`} {
		if rec := post(alice, body); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), codeConfirmRequired) {
			t.Errorf("an operator with %s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if n := h.events(t, credential.ActionReveal, "failure"); n != 2 {
		t.Errorf("%d refusals recorded, want 2", n)
	}
	// Signing out ends it.
	if rec := post(other, `{"password":"`+totpPassword+`"}`); rec.Code != http.StatusOK {
		t.Fatal(rec.Body)
	}
	if h.srv.confirmed.valid(sessionRef(other)) != true {
		t.Fatal("not remembered")
	}
	h.do(t, req{method: "POST", path: "/api/logout", cookie: other, body: `{}`})
	if h.srv.confirmed.valid(sessionRef(other)) {
		t.Error("remembered after sign-out")
	}
	if strings.Contains(h.logs.String(), "stored-secret") || strings.Contains(h.logs.String(), totpPassword) {
		t.Error("the server log has a secret")
	}
}

func TestRevealThrottles(t *testing.T) {
	t.Parallel()
	h, path, _ := revealHarness(t)
	root := h.session(t, "root")
	var last *httptest.ResponseRecorder
	for range 6 {
		last = h.do(t, req{method: "POST", path: path, cookie: root, body: `{"password":"not the password"}`})
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("after many wrong passwords: %d", last.Code)
	}
	if rec := h.do(t, req{method: "POST", path: path, cookie: root, body: `{"password":"` + totpPassword + `"}`}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("the right password while locked: %d", rec.Code)
	}
}

func TestRevealNeedsCode(t *testing.T) {
	t.Parallel()
	h, path, _ := revealHarness(t)
	secret, _, root := h.enrol(t, "root")
	rec := h.do(t, req{method: "POST", path: path, cookie: root, body: `{}`})
	if !strings.Contains(rec.Body.String(), `"method":"password_code"`) {
		t.Fatalf("no proof: %s", rec.Body)
	}
	try := func(password, code string) *httptest.ResponseRecorder {
		return h.do(t, req{method: "POST", path: path, cookie: root, body: fmt.Sprintf(`{"password":%q,"code":%q}`, password, code)})
	}
	wantCode(t, "no code", try(totpPassword, ""), http.StatusForbidden, codeWrongCode)
	wantCode(t, "wrong password", try("not the password", totpCode(t, secret, 1)), http.StatusForbidden, codeWrongPassword)
	code := totpCode(t, secret, 1) // kept: a slow run would compute the next step's
	if rec := try(totpPassword, code); rec.Code != http.StatusOK {
		t.Fatalf("password and code: %d %s", rec.Code, rec.Body)
	}
	h.srv.confirmed.drop(sessionRef(root))
	wantCode(t, "the same code again", try(totpPassword, code), http.StatusForbidden, codeWrongCode)
}

func TestRevealAtProvider(t *testing.T) {
	t.Parallel()
	fo := &fakeOIDC{}
	h, path, _ := revealHarness(t, func(cfg *Config) { cfg.OIDC = fo })
	root := h.session(t, "root")
	wantCode(t, "a user with a password", h.do(t, req{method: "POST", path: "/api/confirm/provider", cookie: root, body: `{}`}),
		http.StatusConflict, codeWrongAnswer)
	if _, err := h.db.ExecContext(t.Context(), `UPDATE users SET password_hash = '', external_provider = 'corp',
		external_issuer = 'https://idp', external_subject = 's' WHERE id = ?`, h.ids["root"]); err != nil {
		t.Fatal(err)
	}
	rec := h.do(t, req{method: "POST", path: path, cookie: root, body: `{}`})
	if !strings.Contains(rec.Body.String(), `"method":"provider","provider":"corp","providerName":"Corp SSO"`) {
		t.Fatalf("no proof: %s", rec.Body)
	}
	wantCode(t, "a password", h.do(t, req{method: "POST", path: path, cookie: root, body: `{"password":"x"}`}),
		http.StatusConflict, codeWrongAnswer)
	rec = h.do(t, req{method: "POST", path: "/api/confirm/provider", cookie: root, body: `{}`})
	if rec.Code != http.StatusOK || fo.gotSession != sessionRef(root) || cookieNamed(rec, OIDCCookie) == nil {
		t.Fatalf("start: %d %s, session %q", rec.Code, rec.Body, fo.gotSession)
	}
	fo.outcome = oidc.Outcome{ConfirmedSession: sessionRef(root), Session: auth.Session{}}
	rec = h.do(t, req{method: "GET", path: "/auth/oidc/corp/callback?state=s&code=c"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `url=/credentials"`) || sessionCookie(t, rec) != nil {
		t.Fatalf("callback: %d %s", rec.Code, rec.Body)
	}
	if rec := h.do(t, req{method: "POST", path: path, cookie: root, body: `{}`}); rec.Code != http.StatusOK {
		t.Fatalf("reveal after the provider: %d %s", rec.Code, rec.Body)
	}
	// For a backup it comes back to the backups; the browser names no path.
	wantStatus := func(body string, want int) {
		t.Helper()
		if rec := h.do(t, req{method: "POST", path: "/api/confirm/provider", cookie: root, body: body}); rec.Code != want {
			t.Fatalf("start with %s: %d %s", body, rec.Code, rec.Body)
		}
	}
	wantStatus(`{"for":"/evil"}`, http.StatusBadRequest)
	wantStatus(`{"for":"backup"}`, http.StatusOK)
	if fo.gotPurpose != "backup" {
		t.Fatalf("purpose %q", fo.gotPurpose)
	}
	for purpose, page := range map[string]string{"backup": "/admin", "//evil": "/credentials"} {
		fo.outcome.ConfirmedFor = purpose
		rec = h.do(t, req{method: "GET", path: "/auth/oidc/corp/callback?state=s&code=c"})
		if !strings.Contains(rec.Body.String(), `url=`+page+`"`) {
			t.Fatalf("callback for %q: %s", purpose, rec.Body)
		}
	}
}

// TestRevealWithoutPasswordLogin: a password the policy does not let the user
// sign in with proves nothing.
func TestRevealWithoutPasswordLogin(t *testing.T) {
	t.Parallel()
	h, path, _ := revealHarness(t, func(cfg *Config) { cfg.OIDC = &fakeOIDC{} })
	if err := h.authz.SetMembership(t.Context(), h.ids["root"], h.ids["alice"], h.ws, "admin"); err != nil {
		t.Fatal(err)
	}
	alice := h.session(t, "alice")
	if _, err := h.db.ExecContext(t.Context(), `UPDATE users SET external_provider = 'corp', external_issuer = 'https://idp',
		external_subject = 's' WHERE id = ?`, h.ids["alice"]); err != nil {
		t.Fatal(err)
	}
	if err := h.users.SetPasswordLogin(t.Context(), h.ids["root"], auth.PasswordLoginAdminsOnly); err != nil {
		t.Fatal(err)
	}
	rec := h.do(t, req{method: "POST", path: path, cookie: alice, body: `{}`})
	if !strings.Contains(rec.Body.String(), `"method":"provider"`) {
		t.Fatalf("asked for %s", rec.Body)
	}
	wantCode(t, "the old password", h.do(t, req{method: "POST", path: path, cookie: alice, body: `{"password":"` + totpPassword + `"}`}),
		http.StatusConflict, codeWrongAnswer)
}

// TestVaultLockoutIsShared: wrong passphrases on any route lock all of them.
func TestVaultLockoutIsShared(t *testing.T) {
	t.Parallel()
	clock := &testClock{t: time.Now()}
	h := newTOTPHarness(t, true, func(cfg *Config) { cfg.Now = clock.now })
	root := h.session(t, "root")
	routes := []string{"passphrase", "recovery-key", "recovery-key/revoke", "recovery-key", "passphrase"}
	for i, p := range routes {
		body := `{"passphrase":"a wrong passphrase"}`
		if p == "passphrase" {
			body = `{"passphrase":"a wrong passphrase","newPassphrase":"another passphrase"}`
		}
		if rec := h.do(t, req{method: "POST", path: "/api/vault/" + p, cookie: root, body: body}); rec.Code != http.StatusForbidden {
			t.Fatalf("attempt %d on %s: %d %s", i, p, rec.Code, rec.Body)
		}
		clock.advance(3 * time.Second)
	}
	h.vault.Seal()
	for _, p := range []string{"unseal", "recovery-key", "recovery-key/revoke"} {
		if rec := h.do(t, req{method: "POST", path: "/api/vault/" + p, cookie: root, body: `{"passphrase":"` + totpPassphrase + `"}`}); rec.Code != http.StatusTooManyRequests {
			t.Errorf("%s after the lockout: %d", p, rec.Code)
		}
	}
}

func TestVaultKeyRoutes(t *testing.T) {
	t.Parallel()
	h := newTOTPHarness(t, true)
	root, alice := h.session(t, "root"), h.session(t, "alice")
	post := func(cookie, path, body string) *httptest.ResponseRecorder {
		return h.do(t, req{method: "POST", path: "/api/vault/" + path, cookie: cookie, body: body})
	}
	for _, p := range []string{"passphrase", "recovery-key", "recovery-key/revoke", "data-key", "data-key/result", "data-key/shown"} {
		if rec := post(alice, p, `{"passphrase":"`+totpPassphrase+`","newPassphrase":"another passphrase"}`); rec.Code != http.StatusForbidden {
			t.Errorf("an operator on %s: %d", p, rec.Code)
		}
	}
	wantCode(t, "wrong passphrase", post(root, "recovery-key", `{"passphrase":"a wrong passphrase"}`), http.StatusForbidden, codeWrongPassphrase)
	if h.events(t, vaultkeys.ActionRecoveryCreate, "failure") != 1 {
		t.Error("the wrong passphrase was not recorded")
	}
	rec := post(root, "recovery-key", `{"passphrase":"`+totpPassphrase+`"}`)
	key := decodeInto[map[string]string](t, rec.Body.Bytes())["secret"]
	if rec.Code != http.StatusOK || !strings.HasPrefix(key, "LRK1-") || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if rec := h.do(t, req{method: "GET", path: "/api/vault/recovery-key", cookie: root}); !strings.Contains(rec.Body.String(), `"exists":true`) {
		t.Fatalf("status: %s", rec.Body)
	}

	const next = "a new unseal passphrase"
	wantCode(t, "both secrets", post(root, "passphrase", `{"passphrase":"x","recoveryKey":"y","newPassphrase":"`+next+`"}`), http.StatusBadRequest, "")
	wantCode(t, "short", post(root, "passphrase", `{"passphrase":"`+totpPassphrase+`","newPassphrase":"short"}`), http.StatusBadRequest, "")
	wantCode(t, "same", post(root, "passphrase", `{"passphrase":"`+totpPassphrase+`","newPassphrase":"`+totpPassphrase+`"}`), http.StatusBadRequest, "")
	wantCode(t, "change", post(root, "passphrase", `{"passphrase":"`+totpPassphrase+`","newPassphrase":"`+next+`"}`), http.StatusNoContent, "")

	// Unseal with the recovery key, then set another passphrase with it.
	h.vault.Seal()
	wantCode(t, "a typing error", post(root, "unseal", `{"recoveryKey":"`+key[:len(key)-1]+`"}`), http.StatusBadRequest, codeInvalidRecoveryKey)
	wantCode(t, "both at once", post(root, "unseal", `{"recoveryKey":"`+key+`","passphrase":"x"}`), http.StatusBadRequest, "")
	wantCode(t, "change while sealed", post(root, "passphrase", `{"recoveryKey":"`+key+`","newPassphrase":"yet another passphrase"}`), http.StatusLocked, codeVaultSealed)
	wantCode(t, "unseal", post(root, "unseal", `{"recoveryKey":"`+strings.ToLower(key)+`"}`), http.StatusNoContent, "")
	wantCode(t, "reset", post(root, "passphrase", `{"recoveryKey":"`+key+`","newPassphrase":"yet another passphrase"}`), http.StatusNoContent, "")
	wantCode(t, "revoke", post(root, "recovery-key/revoke", `{"passphrase":"yet another passphrase"}`), http.StatusNoContent, "")
	h.vault.Seal()
	wantCode(t, "a revoked key", post(root, "unseal", `{"recoveryKey":"`+key+`"}`), http.StatusConflict, "")

	for _, action := range []string{vaultkeys.ActionPassphrase, vaultkeys.ActionRecoveryCreate, vaultkeys.ActionRecoveryRevoke, ActionVaultUnseal} {
		if h.events(t, action, "success") == 0 {
			t.Errorf("no %s event", action)
		}
	}
	var leaked int
	if err := h.db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE details LIKE '%LRK1%' OR details LIKE '%passphrase%unseal%'
		OR instr(details, ?) > 0`, next).Scan(&leaked); err != nil || leaked != 0 {
		t.Errorf("%d events hold a secret, %v", leaked, err)
	}
	if s := h.logs.String(); strings.Contains(s, key) || strings.Contains(s, next) || strings.Contains(s, totpPassphrase) {
		t.Error("the server log has a secret")
	}
}

// stubBackups refuses like the service and records how each was confirmed.
type stubBackups struct {
	Backups
	by []string
}

func (s *stubBackups) CreateEncrypted(_ context.Context, _ string, _ []byte, confirmedBy string) (ie.BackupEntry, error) {
	if confirmedBy == "" {
		return ie.BackupEntry{}, ie.ErrBackupUnconfirmed
	}
	s.by = append(s.by, confirmedBy)
	return ie.BackupEntry{Name: "b", Kind: ie.BackupKindEncrypted}, nil
}

// TestEncryptedBackupNeedsConfirmation: a session alone does not get every
// stored password out in a file of its own passphrase (T189).
func TestEncryptedBackupNeedsConfirmation(t *testing.T) {
	t.Parallel()
	stub := &stubBackups{}
	h, _, clock := revealHarness(t, func(cfg *Config) { cfg.Backups = stub })
	root := h.session(t, "root")
	post := func(confirm string) *httptest.ResponseRecorder {
		return h.do(t, req{method: "POST", path: "/api/admin/backups", cookie: root,
			body: `{"kind":"encrypted","passphrase":"` + apiExport + `"` + confirm + `}`})
	}
	rec := post("")
	wantCode(t, "no proof", rec, http.StatusForbidden, codeConfirmRequired)
	if !strings.Contains(rec.Body.String(), `"method":"password"`) {
		t.Fatalf("no proof: %s", rec.Body)
	}
	wantCode(t, "wrong password", post(`,"confirm":{"password":"not the password"}`), http.StatusForbidden, codeWrongPassword)
	// The export passphrase is no proof.
	wantCode(t, "export passphrase", post(`,"confirm":{"passphrase":"`+apiExport+`"}`), http.StatusForbidden, codeWrongPassword)
	if len(stub.by) != 0 {
		t.Fatalf("made unconfirmed: %v", stub.by)
	}
	right := `,"confirm":{"password":"` + totpPassword + `"}`
	if rec := post(right); rec.Code != http.StatusCreated {
		t.Fatalf("right password: %d %s", rec.Code, rec.Body)
	}
	if rec := post(""); rec.Code != http.StatusCreated {
		t.Fatalf("within the grace: %d %s", rec.Code, rec.Body)
	}
	clock.advance(confirmGrace)
	wantCode(t, "after the grace", post(""), http.StatusForbidden, codeConfirmRequired)
	if want := []string{string(credential.ConfirmedPassword), string(credential.ConfirmedEarlier)}; !slices.Equal(stub.by, want) {
		t.Errorf("confirmed by %v, want %v", stub.by, want)
	}
	if h.events(t, "auth."+actionRevealConfirm, "failure") != 2 || h.events(t, "auth."+actionRevealConfirm, "success") != 1 {
		t.Error("the proofs were not recorded")
	}
	for _, s := range []string{apiExport, totpPassword} {
		if strings.Contains(h.logs.String(), s) {
			t.Error("the server log has a secret")
		}
	}
}

// TestConfirmationDroppedMeanwhile: a proof still being checked when the
// session is locked or signed out is not remembered afterwards.
func TestConfirmationDroppedMeanwhile(t *testing.T) {
	t.Parallel()
	c := newConfirmations(time.Now)
	begun := c.begin()
	c.drop("a")
	c.grantSince("a", begun)
	if c.valid("a") {
		t.Error("remembered after the drop")
	}
	if c.grantSince("a", c.begin()); !c.valid("a") {
		t.Error("a later proof is not remembered")
	}
}
