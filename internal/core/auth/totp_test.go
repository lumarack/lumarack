package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault/vaulttest"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// RFC 6238 appendix B, SHA-1 rows (8 digits).
func TestTOTPVectors(t *testing.T) {
	t.Parallel()
	secret := []byte("12345678901234567890")
	for _, c := range []struct {
		unix int64
		want string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	} {
		if got := hotp(secret, uint64(totpStep(time.Unix(c.unix, 0))), 8); got != c.want { // #nosec G115 -- positive
			t.Errorf("at %d: %s, want %s", c.unix, got, c.want)
		}
	}
}

func TestMatchTOTPDriftAndReplay(t *testing.T) {
	t.Parallel()
	secret := []byte("12345678901234567890")
	now := time.Unix(1111111111, 0)
	step := totpStep(now)
	code := func(s int64) string { return hotp(secret, uint64(s), totpDigits) } // #nosec G115 -- positive
	for offset := int64(-3); offset <= 3; offset++ {
		got, ok := matchTOTP(secret, code(step+offset), now, 0)
		if want := offset >= -1 && offset <= 1; ok != want || (ok && got != step+offset) {
			t.Errorf("offset %d: %d %t", offset, got, ok)
		}
	}
	if _, ok := matchTOTP(secret, code(step), now, step); ok {
		t.Error("the same step was accepted again")
	}
	if _, ok := matchTOTP(secret, code(step-1), now, step); ok {
		t.Error("an older step was accepted")
	}
	if _, ok := matchTOTP(secret, code(step+1), now, step); !ok {
		t.Error("a newer step was refused")
	}
}

func TestRecoveryCodeForm(t *testing.T) {
	t.Parallel()
	codes, hashes := newRecoveryCodes("u")
	if len(codes) != recoveryCodeCount || len(hashes) != recoveryCodeCount {
		t.Fatalf("%d codes", len(codes))
	}
	seen := map[string]bool{}
	for i, c := range codes {
		n, ok := normalizeRecoveryCode(strings.ToLower(c))
		if !ok || recoveryHash("u", n) != hashes[i] || seen[c] || recoveryHash("other", n) == hashes[i] {
			t.Fatalf("code %d", i)
		}
		seen[c] = true
	}
	for _, bad := range []string{"", "123456", "ABCD", strings.Repeat("A", 100), "0000-0000-0000-0000"} {
		if _, ok := normalizeRecoveryCode(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

const passphrase = "an unseal passphrase" // #nosec G101 -- test value

type totpEnv struct {
	env
	v *vault.Service
}

func newTOTPEnv(t *testing.T) totpEnv {
	t.Helper()
	e := newEnv(t)
	v := vault.New(e.db.DB)
	if err := v.Initialize(t.Context(), vault.InitOptions{Passphrase: []byte(passphrase)}); err != nil {
		t.Fatal(err)
	}
	e.s.vault = v
	return totpEnv{env: e, v: v}
}

// code is the authenticator's code for secret, offset steps from now.
func (e totpEnv) code(secret string, offset int64) string {
	raw, err := totpEncoding.DecodeString(secret)
	if err != nil {
		panic(err)
	}
	return hotp(raw, uint64(totpStep(e.clock.now())+offset), totpDigits) // #nosec G115 -- positive
}

// next moves to a fresh step, whose code has not been used.
func (e totpEnv) next() { e.clock.advance(totpPeriod * time.Second) }

// session starts a password session of u and returns its reference.
func (e totpEnv) session(t *testing.T, u User) string {
	t.Helper()
	token, _, err := e.s.Login(t.Context(), u.Username, pw, "ip")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	return tokenHash(token)
}

func (e totpEnv) enrol(t *testing.T, u User) (secret string, codes []string) {
	t.Helper()
	ctx := t.Context()
	ref := e.session(t, u)
	s, err := e.s.BeginTOTPEnrolment(ctx, u.ID, ref, pw)
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}
	done, err := e.s.ConfirmTOTPEnrolment(ctx, u.ID, ref, e.code(s.Secret, 0), "ip")
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	e.next()
	vaulttest.Owns(t, e.db.DB, e.v, StoredSecrets, 1)
	return s.Secret, done.RecoveryCodes
}

func (e totpEnv) pendingLogin(t *testing.T, name string) string {
	t.Helper()
	res, err := e.s.LoginStep(t.Context(), name, pw, "ip")
	if err != nil || res.Challenge == nil || res.Token != "" {
		t.Fatalf("login step: %v %v", res, err)
	}
	return res.Challenge.Token
}

func (e totpEnv) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e totpEnv) sessions(t *testing.T) int { return e.count(t, `SELECT count(*) FROM sessions`) }

// A confirmation whose session was logged out meanwhile starts no session
// and turns nothing on (T4, T99).
func TestConfirmAfterLogout(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	ctx := t.Context()
	u := mustUser(t, e.env, "alice", false)
	token, _, err := e.s.Login(ctx, "alice", pw, "ip")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := e.s.BeginTOTPEnrolment(ctx, u.ID, tokenHash(token), pw)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.Logout(ctx, token, "ip"); err != nil {
		t.Fatal(err)
	}
	_, err = e.s.ConfirmTOTPEnrolment(ctx, u.ID, tokenHash(token), e.code(secret.Secret, 0), "ip")
	if !errors.Is(err, ErrEnrolmentExpired) {
		t.Fatalf("confirm after logout: %v", err)
	}
	if st, err := e.s.TOTPStatus(ctx, u.ID); err != nil || st.Enabled || e.sessions(t) != 0 {
		t.Fatalf("status %+v %v, %d sessions", st, err, e.sessions(t))
	}
}

func TestEnrolment(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	ctx := t.Context()
	u := mustUser(t, e.env, "alice", false)
	old, _, err := e.s.Login(ctx, "alice", pw, "ip")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := e.s.BeginTOTPEnrolment(ctx, u.ID, "ref", []byte("wrong password here")); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	ref := tokenHash(old)
	secret, err := e.s.BeginTOTPEnrolment(ctx, u.ID, ref, pw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret.URI, "otpauth://totp/Lumarack:alice?") || !strings.Contains(secret.URI, "secret="+secret.Secret) {
		t.Fatalf("uri %q", secret.URI)
	}
	// Not active until a valid code.
	if _, _, err := e.s.Login(ctx, "alice", pw, "ip"); err != nil {
		t.Fatalf("before confirm: %v", err)
	}
	if _, err := e.s.ConfirmTOTPEnrolment(ctx, u.ID, "other-session", e.code(secret.Secret, 0), "ip"); !errors.Is(err, ErrEnrolmentExpired) {
		t.Fatalf("another session: %v", err)
	}
	if _, err := e.s.ConfirmTOTPEnrolment(ctx, u.ID, ref, e.code(secret.Secret, 5), "ip"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong code: %v", err)
	}
	done, err := e.s.ConfirmTOTPEnrolment(ctx, u.ID, ref, e.code(secret.Secret, 0), "ip")
	if err != nil {
		t.Fatal(err)
	}
	// Every earlier session is gone; only the new one remains.
	if _, err := e.s.Authenticate(ctx, old); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("old session: %v", err)
	}
	if sess, err := e.s.Authenticate(ctx, done.Token); err != nil || !sess.User.TOTPEnabled || e.sessions(t) != 1 {
		t.Errorf("new session: %v", err)
	}
	if _, err := e.s.BeginTOTPEnrolment(ctx, u.ID, "ref", pw); !errors.Is(err, ErrTOTPEnabled) {
		t.Errorf("enrolling twice: %v", err)
	}
	// Login alone no longer gives a session.
	if _, _, err := e.s.Login(ctx, "alice", pw, "ip"); !errors.Is(err, ErrSecondFactorRequired) {
		t.Errorf("password alone: %v", err)
	}
	if e.sessions(t) != 1 {
		t.Error("password alone started a session")
	}
	st, err := e.s.TOTPStatus(ctx, u.ID)
	if err != nil || !st.Enabled || st.RecoveryLeft != recoveryCodeCount {
		t.Errorf("status %+v %v", st, err)
	}
	// Nothing secret in the database in the clear or in the audit log.
	all := strings.Join(auditRows(t, e.env), "\n")
	for _, s := range append([]string{secret.Secret, secret.URI}, done.RecoveryCodes...) {
		if strings.Contains(all, s) || strings.Contains(all, strings.ReplaceAll(s, "-", "")) {
			t.Error("a secret is in the audit log")
		}
		if e.count(t, `SELECT count(*) FROM totp_recovery_codes WHERE code_hash = ?`, s) != 0 {
			t.Error("a recovery code is stored as is")
		}
	}
	for _, v := range []any{secret, done, &done, LoginResult{Token: done.Token}, Challenge{Token: done.Token}} {
		j, err := json.Marshal(v)
		if err != nil || strings.Contains(string(j), done.Token) || strings.Contains(string(j), secret.Secret) ||
			strings.Contains(string(j), done.RecoveryCodes[0]) {
			t.Errorf("JSON leaks: %s %v", j, err)
		}
		if s := fmt.Sprintf("%v %+v %#v %s", v, v, v, v); strings.Contains(s, secret.Secret) || strings.Contains(s, done.Token) ||
			strings.Contains(s, done.RecoveryCodes[0]) {
			t.Errorf("formatted output leaks: %s", s)
		}
	}
}

func TestSecondStep(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	ctx := t.Context()
	u := mustUser(t, e.env, "alice", false)
	secret, _ := e.enrol(t, u)

	h := e.pendingLogin(t, "alice")
	if _, err := e.s.Authenticate(ctx, h); !errors.Is(err, ErrSessionInvalid) {
		t.Fatal("a pending login authenticates")
	}
	code := e.code(secret, 0)
	token, _, res, err := e.s.CompleteLogin(ctx, h, code, "ip")
	if err != nil || res.Method != MethodTOTP {
		t.Fatalf("complete: %v", err)
	}
	if _, err := e.s.Authenticate(ctx, token); err != nil {
		t.Fatal(err)
	}
	// The pending login is single use, and the code is too.
	if _, _, _, err := e.s.CompleteLogin(ctx, h, e.code(secret, 1), "ip"); !errors.Is(err, ErrPendingLogin) {
		t.Errorf("reused pending login: %v", err)
	}
	if _, _, _, err := e.s.CompleteLogin(ctx, e.pendingLogin(t, "alice"), code, "ip"); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("replayed code: %v", err)
	}
	for _, bad := range []string{"", "bad handle", strings.Repeat("A", 43)} {
		if _, _, _, err := e.s.CompleteLogin(ctx, bad, code, "ip"); !errors.Is(err, ErrPendingLogin) {
			t.Errorf("handle %q: %v", bad, err)
		}
	}

	// Expiry.
	e.next()
	h = e.pendingLogin(t, "alice")
	e.clock.advance(PendingLoginLifetime)
	if _, _, _, err := e.s.CompleteLogin(ctx, h, e.code(secret, 0), "ip"); !errors.Is(err, ErrPendingLogin) {
		t.Errorf("expired: %v", err)
	}

	// Wrong codes end the pending login.
	h = e.pendingLogin(t, "alice")
	for range maxCodeFailures {
		if _, _, _, err := e.s.CompleteLogin(ctx, h, "000000x", "ip"); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("wrong: %v", err)
		}
	}
	if _, _, _, err := e.s.CompleteLogin(ctx, h, e.code(secret, 0), "ip"); !errors.Is(err, ErrPendingLogin) {
		t.Errorf("after %d wrong codes: %v", maxCodeFailures, err)
	}

	// At most a few per user.
	first := e.pendingLogin(t, "alice")
	e.clock.advance(time.Second)
	for range maxPendingPerUser {
		e.pendingLogin(t, "alice")
	}
	if _, err := e.s.PendingLogin(ctx, first); !errors.Is(err, ErrPendingLogin) {
		t.Errorf("oldest kept: %v", err)
	}
	if _, _, err := e.s.Login(ctx, "alice", []byte("wrong password here"), "ip"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong password says more: %v", err)
	}
}

func TestPendingLoginVoided(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	ctx := t.Context()
	admin := mustUser(t, e.env, "root", true)
	for name, change := range map[string]func(u User) error{
		"password": func(u User) error { return e.s.SetPassword(ctx, u.ID, []byte("another long password")) },
		"disable":  func(u User) error { return e.s.SetDisabled(ctx, admin.ID, u.ID, true) },
		"reset":    func(u User) error { return e.s.AdminResetTOTP(ctx, admin.ID, u.ID) },
		"policy":   func(User) error { return e.s.SetPasswordLogin(ctx, admin.ID, PasswordLoginAdminsOnly) },
	} {
		u := mustUser(t, e.env, name, false)
		secret, _ := e.enrol(t, u)
		h := e.pendingLogin(t, name)
		h2 := e.pendingLogin(t, name)
		if err := change(u); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, _, _, err := e.s.CompleteLogin(ctx, h, e.code(secret, 0), "ip"); !errors.Is(err, ErrPendingLogin) {
			t.Errorf("%s: %v", name, err)
		}
		// Voided for the unseal route too, without a code being tried.
		if _, err := e.s.PendingLogin(ctx, h2); !errors.Is(err, ErrPendingLogin) {
			t.Errorf("%s, lookup: %v", name, err)
		}
		if err := e.s.SetPasswordLogin(ctx, admin.ID, PasswordLoginAll); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEnrolmentDuringLogin(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	u := mustUser(t, e.env, "alice", false)
	e.s.afterLoginVerify = func() {
		e.s.afterLoginVerify = nil
		e.enrol(t, u)
	}
	if res, err := e.s.LoginStep(t.Context(), "alice", pw, "ip"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("a session started around the enrolment: %v %v", res, err)
	}
}

func TestConcurrentUseOfOneCode(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	u := mustUser(t, e.env, "alice", false)
	secret, codes := e.enrol(t, u)
	for name, code := range map[string]string{"totp": e.code(secret, 0), "recovery": codes[0]} {
		// Older pending logins than these are evicted first.
		e.clock.advance(time.Second)
		var handles []string
		for range maxPendingPerUser {
			handles = append(handles, e.pendingLogin(t, "alice"))
		}
		var (
			wg sync.WaitGroup
			mu sync.Mutex
			ok int
		)
		for _, h := range handles {
			wg.Go(func() {
				if _, _, _, err := e.s.CompleteLogin(context.Background(), h, code, "ip"); err == nil {
					mu.Lock()
					ok++
					mu.Unlock()
				} else if !errors.Is(err, ErrInvalidCode) {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if ok != 1 {
			t.Errorf("%s: %d logins from one code", name, ok)
		}
	}
}

func TestSealedVault(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	ctx := t.Context()
	admin := mustUser(t, e.env, "root", true)
	u := mustUser(t, e.env, "alice", false)
	bob := mustUser(t, e.env, "bob", false)
	secret, codes := e.enrol(t, u)
	e.enrol(t, bob)
	e.v.Seal()

	if _, _, err := e.s.Login(ctx, "alice", pw, "ip"); !errors.Is(err, ErrSecondFactorRequired) {
		t.Fatalf("sealed password step: %v", err)
	}
	h := e.pendingLogin(t, "alice")
	for range maxCodeFailures + 1 {
		if _, _, _, err := e.s.CompleteLogin(ctx, h, e.code(secret, 0), "ip"); !errors.Is(err, vault.ErrSealed) {
			t.Fatalf("sealed code: %v", err)
		}
	}
	// A recovery code works, once.
	_, _, res, err := e.s.CompleteLogin(ctx, h, codes[0], "ip")
	if err != nil || res.Method != MethodRecovery || res.RecoveryLeft != recoveryCodeCount-1 {
		t.Fatalf("recovery: %+v %v", res, err)
	}
	if _, _, _, err := e.s.CompleteLogin(ctx, e.pendingLogin(t, "alice"), codes[0], "ip"); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("recovery code reused: %v", err)
	}
	// Another user's code does not work.
	if _, _, _, err := e.s.CompleteLogin(ctx, e.pendingLogin(t, "bob"), codes[1], "ip"); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("another user's recovery code: %v", err)
	}
	carol := mustUser(t, e.env, "carol", false)
	if _, err := e.s.BeginTOTPEnrolment(ctx, carol.ID, "ref", pw); !errors.Is(err, vault.ErrSealed) {
		t.Errorf("sealed enrolment: %v", err)
	}
	// Resets work sealed, and remove the secret.
	before := e.count(t, `SELECT count(*) FROM secrets`)
	if err := e.s.AdminResetTOTP(ctx, admin.ID, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.ResetTOTP(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	if got := e.count(t, `SELECT count(*) FROM secrets`); got != before-2 {
		t.Errorf("secrets %d, want %d", got, before-2)
	}
	if e.count(t, `SELECT count(*) FROM totp_recovery_codes`) != 0 {
		t.Error("recovery codes left")
	}
	if _, _, err := e.s.Login(ctx, "bob", pw, "ip"); err != nil {
		t.Errorf("after reset: %v", err)
	}
}

func TestAccountChanges(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	ctx := t.Context()
	u := mustUser(t, e.env, "alice", false)
	secret, codes := e.enrol(t, u)
	bad := []byte("wrong password here")

	if err := e.s.DisableTOTP(ctx, u.ID, bad, e.code(secret, 0), "ip"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("disable, wrong password: %v", err)
	}
	if err := e.s.DisableTOTP(ctx, u.ID, pw, "000000x", "ip"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("disable, wrong code: %v", err)
	}
	fresh, err := e.s.RegenerateRecoveryCodes(ctx, u.ID, pw, e.code(secret, 0), "ip")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.DisableTOTP(ctx, u.ID, pw, codes[0], "ip"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("an old recovery code: %v", err)
	}
	before := e.count(t, `SELECT count(*) FROM secrets`)
	if err := e.s.DisableTOTP(ctx, u.ID, pw, fresh[0], "ip"); err != nil {
		t.Fatal(err)
	}
	if got := e.count(t, `SELECT count(*) FROM secrets`); got != before-1 {
		t.Errorf("secrets %d, want %d", got, before-1)
	}
	if err := e.s.DisableTOTP(ctx, u.ID, pw, fresh[1], "ip"); !errors.Is(err, ErrTOTPNotEnabled) {
		t.Errorf("disable twice: %v", err)
	}
	if _, _, err := e.s.Login(ctx, "alice", pw, "ip"); err != nil {
		t.Errorf("after disable: %v", err)
	}
	log := strings.Join(auditRows(t, e.env), "\n")
	for _, want := range []string{ActionTOTPEnrol + " success", ActionTOTPRecoveryCodes + " success",
		ActionTOTPRecoveryUsed + " success", ActionTOTPDisable + " success"} {
		if !strings.Contains(log, want) {
			t.Errorf("no %q event", want)
		}
	}
}

func TestResetTOTPRefusals(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	ctx := t.Context()
	admin := mustUser(t, e.env, "root", true)
	u := mustUser(t, e.env, "alice", false)
	if err := e.s.AdminResetTOTP(ctx, admin.ID, admin.ID); !errors.Is(err, ErrSelf) {
		t.Errorf("self: %v", err)
	}
	if err := e.s.AdminResetTOTP(ctx, admin.ID, u.ID); !errors.Is(err, ErrTOTPNotEnabled) {
		t.Errorf("not enrolled: %v", err)
	}
	if err := e.s.AdminResetTOTP(ctx, admin.ID, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
	secret, _ := e.enrol(t, u)
	token, _, _, err := e.s.CompleteLogin(ctx, e.pendingLogin(t, "alice"), e.code(secret, 0), "ip")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.AdminResetTOTP(ctx, admin.ID, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Authenticate(ctx, token); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("session after reset: %v", err)
	}
}

func TestExternalSignInAndSSOOnly(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	ctx := t.Context()
	admin := mustUser(t, e.env, "root", true)
	u := mustUser(t, e.env, "alice", false)
	e.enrol(t, u)
	id := Identity{Provider: "corp", Issuer: "https://idp.example", Subject: "s1"}
	if err := e.s.LinkIdentity(ctx, admin.ID, u.ID, id, false); err != nil {
		t.Fatal(err)
	}
	// The identity provider owns the second factor of its sign-ins.
	if _, _, err := e.s.LoginExternal(ctx, id, "ip"); err != nil {
		t.Fatalf("sso: %v", err)
	}
	if _, _, err := e.s.Login(ctx, "alice", pw, "ip"); !errors.Is(err, ErrSecondFactorRequired) {
		t.Fatalf("password door: %v", err)
	}
	if err := e.s.LinkIdentity(ctx, admin.ID, u.ID, id, true); err != nil {
		t.Fatal(err)
	}
	if got, err := e.s.User(ctx, u.ID); err != nil || got.TOTPEnabled || got.HasPassword {
		t.Fatalf("SSO only: %+v %v", got, err)
	}
	if e.count(t, `SELECT count(*) FROM totp_recovery_codes`) != 0 {
		t.Error("recovery codes left")
	}
	if _, err := e.s.BeginTOTPEnrolment(ctx, u.ID, "ref", pw); !errors.Is(err, ErrNoPassword) {
		t.Errorf("enrol without password: %v", err)
	}
}

func TestDeletingAUserRemovesTheSecret(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	u := mustUser(t, e.env, "alice", false)
	e.enrol(t, u)
	if _, err := e.db.ExecContext(t.Context(), `DELETE FROM users WHERE id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT (SELECT count(*) FROM secrets) + (SELECT count(*) FROM totp_recovery_codes)`); n != 0 {
		t.Errorf("%d rows left", n)
	}
}

func TestSecondFactorWithoutVault(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	u := mustUser(t, e.env, "alice", false)
	secret, _ := e.enrol(t, u)
	other := New(e.db.DB, noVaultInit, audit.New(e.db.DB))
	other.cost, other.floor, other.now = testCost, testCost, e.clock.now
	res, err := other.LoginStep(t.Context(), "alice", pw, "ip")
	if err != nil || res.Challenge == nil {
		t.Fatal(err)
	}
	if _, _, _, err := other.CompleteLogin(t.Context(), res.Challenge.Token, e.code(secret, 0), "ip"); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("without a vault: %v", err)
	}
}

func noVaultInit(context.Context, []byte) error { return nil }

// Single sign-on skips the second factor, so nothing adds it to an enrolled
// account without that factor, and an enrolment ends what was under way.
func TestEnrolmentBeatsLinkAndPasswordChange(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	ctx := t.Context()
	admin := mustUser(t, e.env, "root", true)
	id := Identity{Provider: "corp", Issuer: "https://idp.example", Subject: "s1"}

	ref := refOf(t, e.env, "root")
	e.enrol(t, admin)
	if err := e.s.LinkOwnIdentity(ctx, admin.ID, ref, id); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("link from a session the enrolment ended: %v", err)
	}
	if err := e.s.LinkIdentity(ctx, admin.ID, admin.ID, id, false); !errors.Is(err, ErrSelfLinkSecondFactor) {
		t.Errorf("enrolled admin linking themself: %v", err)
	}
	if u, err := e.s.User(ctx, admin.ID); err != nil || u.External != nil {
		t.Fatalf("linked: %v", err)
	}

	u := mustUser(t, e.env, "alice", false)
	before, _, err := e.s.Login(ctx, "alice", pw, "")
	if err != nil {
		t.Fatal(err)
	}
	e.s.afterVerify = func() {
		e.s.afterVerify = nil
		e.enrol(t, u)
	}
	token, _, err := e.s.ChangePassword(ctx, u.ID, tokenHash(before), pw, []byte("another long password"), "ip")
	if !errors.Is(err, ErrPasswordChanged) || token != "" {
		t.Fatalf("password change around an enrolment: %v", err)
	}
	if e.count(t, `SELECT count(*) FROM sessions WHERE user_id = ?`, u.ID) != 1 {
		t.Error("a session without the second factor")
	}
}
