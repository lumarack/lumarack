package auth

// Two-factor login with TOTP (T1.8; T95-T99). A user is enrolled while
// users.totp_secret_ref is set. The secret lives in the vault, so a code
// can only be checked while it is unsealed; recovery codes are stored as
// hashes and work sealed. Pending logins and enrolments are held in memory
// only, so a restart voids them.

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// SecretVault is what the second factor needs from the vault.
type SecretVault interface {
	Status(ctx context.Context) (vault.Status, error)
	PutBoundSecretTx(ctx context.Context, tx *sql.Tx, binding, plaintext []byte) (string, error)
	BoundSecret(ctx context.Context, q vault.Querier, secretID string, binding []byte) ([]byte, error)
}

// Option configures a Service.
type Option func(*Service)

// WithVault gives the service the vault that holds TOTP secrets. Without
// it every TOTP code and enrolment is refused as sealed; recovery codes and
// resets still work.
func WithVault(v SecretVault) Option { return func(s *Service) { s.vault = v } }

// Audit actions of the second factor.
const (
	// ActionTOTPLogin: a login completed with the second factor.
	ActionTOTPLogin         = "auth.totp"
	ActionTOTPEnrol         = "user.totp_enrol"
	ActionTOTPDisable       = "user.totp_disable"
	ActionTOTPRecoveryCodes = "user.totp_recovery_codes"
	ActionTOTPRecoveryUsed  = "user.totp_recovery_used"
	ActionTOTPReset         = "user.totp_reset"
	ActionTOTPVerify        = "user.totp_verify"
)

// Second factor methods, as audited.
const (
	MethodTOTP     = "totp"
	MethodRecovery = "recovery"
)

var (
	// ErrSecondFactorRequired means the password is right but the account needs
	// its second factor; no session was started.
	ErrSecondFactorRequired = errors.New("a second factor is required")
	// ErrPendingLogin means the pending login is unknown, expired, used or voided.
	ErrPendingLogin = errors.New("the pending login is invalid or expired")
	// ErrInvalidCode means a wrong, replayed or malformed TOTP or recovery code.
	ErrInvalidCode = errors.New("invalid code")
	// ErrTOTPEnabled means the account is enrolled already.
	ErrTOTPEnabled = errors.New("two-factor login is already enabled")
	// ErrTOTPNotEnabled means the account is not enrolled.
	ErrTOTPNotEnabled = errors.New("two-factor login is not enabled")
	// ErrNoPassword means the account has no password, here or in the
	// directory, so it has no second factor.
	ErrNoPassword = errors.New("the account has no password")
	// ErrEnrolmentExpired means no enrolment of this session is waiting.
	ErrEnrolmentExpired = errors.New("the enrolment is invalid or expired")
	// ErrTooManyPending means too many logins wait for their second factor.
	ErrTooManyPending = errors.New("too many pending logins")
)

const (
	// PendingLoginLifetime is how long the second step may take.
	PendingLoginLifetime = 5 * time.Minute
	enrolmentLifetime    = 10 * time.Minute
	maxPendingPerUser    = 5
	maxPendingLogins     = 1000
	// maxCodeFailures wrong codes end a pending login or enrolment.
	maxCodeFailures = 5
)

// secondFactor is the in-memory state of the second factor.
type secondFactor struct {
	// verify serializes every check of a code, so that a pending login or
	// enrolment cannot be used twice at once.
	verify sync.Mutex
	// mu guards the maps.
	mu         sync.Mutex
	pending    map[string]*pendingLogin // by tokenHash of the handle
	enrolments map[string]*enrolment    // by user ID
}

type pendingLogin struct {
	userID, passwordHash, secretRef string
	instanceAdmin                   bool
	username                        string
	expires                         time.Time
	failures                        int
	// open is how the session will start. For one through the directory,
	// passwordHash names the directory account.
	open opening
}

type enrolment struct {
	sessionRef, passwordHash string
	secret                   []byte
	expires                  time.Time
	failures                 int
}

// Challenge is a login waiting for its second factor. Token goes to the
// browser only; it formats redacted.
type Challenge struct {
	Token         string
	UserID        string
	InstanceAdmin bool
	// PasswordChangeRequired is as in PendingInfo.
	PasswordChangeRequired bool
}

func (c Challenge) String() string {
	return fmt.Sprintf("auth.Challenge{Token:%s UserID:%q InstanceAdmin:%t}", redacted, c.UserID, c.InstanceAdmin)
}

// Format writes the redacted form for every verb.
func (c Challenge) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// GoString redacts for %#v.
func (c Challenge) GoString() string { return c.String() }

// LogValue redacts for slog.
func (c Challenge) LogValue() slog.Value { return slog.StringValue(c.String()) }

// MarshalJSON redacts for JSON.
func (c Challenge) MarshalJSON() ([]byte, error) { return json.Marshal(c.String()) }

// LoginResult is the outcome of a right password: a session (Token and
// Session), or a Challenge for the second factor.
type LoginResult struct {
	Token     string
	Session   Session
	Challenge *Challenge
}

func (r LoginResult) String() string {
	return fmt.Sprintf("auth.LoginResult{Token:%s Challenge:%t}", redacted, r.Challenge != nil)
}

// Format writes the redacted form for every verb.
func (r LoginResult) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, r.String()) }

// GoString redacts for %#v.
func (r LoginResult) GoString() string { return r.String() }

// LogValue redacts for slog.
func (r LoginResult) LogValue() slog.Value { return slog.StringValue(r.String()) }

// MarshalJSON redacts for JSON.
func (r LoginResult) MarshalJSON() ([]byte, error) { return json.Marshal(r.String()) }

// PendingInfo describes a pending login to the caller that holds its handle.
type PendingInfo struct {
	UserID, Username string
	InstanceAdmin    bool
	// PasswordChangeRequired: the session would be restricted to changing
	// the password.
	PasswordChangeRequired bool
}

// CodeResult says how a second step was satisfied.
type CodeResult struct {
	Method string // MethodTOTP or MethodRecovery
	// RecoveryLeft is the number of unused recovery codes after a recovery
	// code was used.
	RecoveryLeft int
}

func totpBinding(userID string) []byte { return []byte("auth/totp/" + userID) }

func (s *Service) sealed(ctx context.Context) (bool, error) {
	if s.vault == nil {
		return true, nil
	}
	st, err := s.vault.Status(ctx)
	if err != nil {
		return false, fmt.Errorf("reading vault status: %w", err)
	}
	return st.State != vault.StateUnsealed, nil
}

// VaultSealed reports whether TOTP codes cannot be checked now.
func (s *Service) VaultSealed(ctx context.Context) (bool, error) { return s.sealed(ctx) }

// dropEnrolment forgets userID's enrolment and clears its secret. The
// caller holds f.mu.
func (f *secondFactor) dropEnrolment(userID string) {
	if e, ok := f.enrolments[userID]; ok {
		clear(e.secret)
		delete(f.enrolments, userID)
	}
}

// purge drops expired pending logins and enrolments.
func (f *secondFactor) purge(now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, p := range f.pending {
		if !now.Before(p.expires) {
			delete(f.pending, k)
		}
	}
	for k, e := range f.enrolments {
		if !now.Before(e.expires) {
			f.dropEnrolment(k)
		}
	}
}

// --- Pending logins ---

// addPending creates the pending login of an enrolled user whose password
// was just verified, here or, with directory, by the directory.
func (s *Service) addPending(ctx context.Context, user User, hash string, directory *opening) (*Challenge, error) {
	open := opening{via: ViaPassword}
	if directory != nil {
		open = *directory
		hash = credential(user, "")
	}
	var ref sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT totp_secret_ref FROM users WHERE id = ?`, user.ID).Scan(&ref); err != nil {
		return nil, fmt.Errorf("starting second factor: %w", err)
	}
	if !ref.Valid {
		return nil, ErrInvalidCredentials // reset during the login: sign in again
	}
	raw := make([]byte, tokenSize)
	_, _ = rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := s.now()

	f := &s.factor
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pending == nil {
		f.pending = map[string]*pendingLogin{}
	}
	var (
		oldest string
		mine   int
	)
	for k, p := range f.pending {
		if !now.Before(p.expires) {
			delete(f.pending, k)
			continue
		}
		if p.userID == user.ID {
			mine++
			if oldest == "" || p.expires.Before(f.pending[oldest].expires) {
				oldest = k
			}
		}
	}
	if mine >= maxPendingPerUser {
		delete(f.pending, oldest)
	}
	if len(f.pending) >= maxPendingLogins {
		return nil, ErrTooManyPending
	}
	f.pending[tokenHash(token)] = &pendingLogin{userID: user.ID, username: user.Username, instanceAdmin: user.InstanceAdmin,
		passwordHash: hash, secretRef: ref.String, expires: now.Add(PendingLoginLifetime), open: open}
	return &Challenge{Token: token, UserID: user.ID, InstanceAdmin: user.InstanceAdmin,
		PasswordChangeRequired: user.PasswordChangeRequired}, nil
}

// pendingFor returns a copy of the live pending login of token.
func (s *Service) pendingFor(token string) (string, pendingLogin, bool) {
	if !validTokenFormat(token) {
		return "", pendingLogin{}, false
	}
	key := tokenHash(token)
	f := &s.factor
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.pending[key]
	if !ok {
		return "", pendingLogin{}, false
	}
	if !s.now().Before(p.expires) {
		delete(f.pending, key)
		return "", pendingLogin{}, false
	}
	return key, *p, true
}

func (s *Service) dropPending(key string) {
	s.factor.mu.Lock()
	defer s.factor.mu.Unlock()
	delete(s.factor.pending, key)
}

func (s *Service) pendingFailed(key string) {
	f := &s.factor
	f.mu.Lock()
	defer f.mu.Unlock()
	if p, ok := f.pending[key]; ok {
		if p.failures++; p.failures >= maxCodeFailures {
			delete(f.pending, key)
		}
	}
}

// pendingState reads the user of a pending login through q and voids it
// (ErrPendingLogin) if a password reset or change, a disable, a TOTP reset
// or a policy change happened since the password was verified.
func (s *Service) pendingState(ctx context.Context, q queryRower, key string, p pendingLogin) (factorState, error) {
	state, err := s.factorState(ctx, q, p.userID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return factorState{}, err
	}
	mode, merr := passwordLogin(ctx, q)
	if merr != nil {
		return factorState{}, merr
	}
	proof, refused := state.hash, mode == PasswordLoginAdminsOnly && !state.user.InstanceAdmin
	if p.open.via == ViaDirectory {
		proof, refused = credential(state.user, ""), false
	}
	if err != nil || state.user.Disabled || state.secretRef != p.secretRef || !sameCredential(proof, p.passwordHash) || refused {
		s.dropPending(key)
		return factorState{}, ErrPendingLogin
	}
	return state, nil
}

// PendingLogin describes the pending login of token, or ErrPendingLogin,
// also for one that was voided meanwhile.
func (s *Service) PendingLogin(ctx context.Context, token string) (PendingInfo, error) {
	key, p, ok := s.pendingFor(token)
	if !ok {
		return PendingInfo{}, ErrPendingLogin
	}
	state, err := s.pendingState(ctx, s.db, key, p)
	if err != nil {
		return PendingInfo{}, err
	}
	return PendingInfo{UserID: p.userID, Username: p.username, InstanceAdmin: p.instanceAdmin,
		PasswordChangeRequired: state.user.PasswordChangeRequired}, nil
}

// CompleteLogin checks the second factor of a pending login and starts its
// session. The session, the consumption of the code and the auth.totp event
// commit together. A wrong code returns ErrInvalidCode; a TOTP code while
// sealed, vault.ErrSealed, which does not count against the pending login.
func (s *Service) CompleteLogin(ctx context.Context, token, code, ip string) (string, Session, CodeResult, error) {
	s.factor.verify.Lock()
	defer s.factor.verify.Unlock()
	key, p, ok := s.pendingFor(token)
	if !ok {
		return "", Session{}, CodeResult{}, ErrPendingLogin
	}
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return "", Session{}, CodeResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", Session{}, CodeResult{}, fmt.Errorf("completing login: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	state, err := s.pendingState(ctx, tx, key, p)
	if err != nil {
		return "", Session{}, CodeResult{}, err
	}
	res, err := s.useCode(ctx, tx, state, code)
	if errors.Is(err, ErrInvalidCode) {
		s.pendingFailed(key)
	}
	if err != nil {
		return "", Session{}, CodeResult{}, err
	}
	sessionToken, sess, err := s.insertSession(ctx, tx, policy, state.user, ip, p.open)
	if err != nil {
		return "", Session{}, CodeResult{}, err
	}
	ev := audit.Event{UserID: p.userID, Target: "user:" + p.userID, Action: ActionTOTPLogin, Result: "success",
		Details: map[string]any{"ip": truncate(ip, 64), "method": res.Method}}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return "", Session{}, CodeResult{}, err
	}
	if err := s.auditRecoveryUse(ctx, tx, p.userID, res, "login"); err != nil {
		return "", Session{}, CodeResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", Session{}, CodeResult{}, fmt.Errorf("completing login: %w", err)
	}
	s.dropPending(key)
	return sessionToken, sess, res, nil
}

// --- Codes ---

type factorState struct {
	user      User
	hash      string
	secretRef string // empty when not enrolled
	lastStep  int64
}

func (s *Service) factorState(ctx context.Context, q queryRower, userID string) (factorState, error) {
	var (
		st  factorState
		ref sql.NullString
		err error
	)
	st.user, err = scanUser(q.QueryRowContext(ctx, `SELECT `+userColumns+`, u.password_hash, u.totp_secret_ref,
		u.totp_last_step FROM users u WHERE u.id = ?`, userID).Scan, &st.hash, &ref, &st.lastStep)
	if errors.Is(err, sql.ErrNoRows) {
		return factorState{}, ErrNotFound
	}
	if err != nil {
		return factorState{}, fmt.Errorf("reading user: %w", err)
	}
	st.secretRef = ref.String
	return st, nil
}

// useCode consumes a TOTP code or recovery code of an enrolled user inside
// tx: a TOTP step is recorded so that it and older ones are refused, a
// recovery code is deleted.
func (s *Service) useCode(ctx context.Context, tx *sql.Tx, st factorState, code string) (CodeResult, error) {
	if isTOTPCode(code) {
		if s.vault == nil {
			return CodeResult{}, vault.ErrSealed
		}
		secret, err := s.vault.BoundSecret(ctx, tx, st.secretRef, totpBinding(st.user.ID))
		if err != nil {
			return CodeResult{}, fmt.Errorf("reading TOTP secret: %w", err)
		}
		defer clear(secret)
		step, ok := matchTOTP(secret, code, s.now(), st.lastStep)
		if !ok {
			return CodeResult{}, ErrInvalidCode
		}
		n, err := execRows(ctx, tx, `UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?`,
			step, st.user.ID, step)
		if err != nil {
			return CodeResult{}, fmt.Errorf("recording code: %w", err)
		}
		if n != 1 {
			return CodeResult{}, ErrInvalidCode
		}
		return CodeResult{Method: MethodTOTP}, nil
	}
	recovery, ok := normalizeRecoveryCode(code)
	if !ok {
		return CodeResult{}, ErrInvalidCode
	}
	n, err := execRows(ctx, tx, `DELETE FROM totp_recovery_codes WHERE user_id = ? AND code_hash = ?`,
		st.user.ID, recoveryHash(st.user.ID, recovery))
	if err != nil {
		return CodeResult{}, fmt.Errorf("using recovery code: %w", err)
	}
	if n != 1 {
		return CodeResult{}, ErrInvalidCode
	}
	res := CodeResult{Method: MethodRecovery}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM totp_recovery_codes WHERE user_id = ?`, st.user.ID).
		Scan(&res.RecoveryLeft); err != nil {
		return CodeResult{}, fmt.Errorf("counting recovery codes: %w", err)
	}
	return res, nil
}

func execRows(ctx context.Context, tx *sql.Tx, query string, args ...any) (int64, error) {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Service) auditRecoveryUse(ctx context.Context, tx *sql.Tx, userID string, res CodeResult, use string) error {
	if res.Method != MethodRecovery {
		return nil
	}
	return s.audit.AppendTx(ctx, tx, audit.Event{UserID: userID, Target: "user:" + userID, Action: ActionTOTPRecoveryUsed,
		Result: "success", Details: map[string]any{"for": use, "left": res.RecoveryLeft}})
}

// --- Account ---

// TOTPStatus is a user's own view of their second factor.
type TOTPStatus struct {
	Enabled      bool
	HasPassword  bool
	RecoveryLeft int
	// DirectoryPassword: the password asked for is the directory's.
	DirectoryPassword bool
}

// TOTPStatus returns userID's status.
func (s *Service) TOTPStatus(ctx context.Context, userID string) (TOTPStatus, error) {
	var st TOTPStatus
	var enabled, password int
	err := s.db.QueryRowContext(ctx, `SELECT totp_secret_ref IS NOT NULL, password_hash <> '',
		(SELECT count(*) FROM totp_recovery_codes c WHERE c.user_id = u.id) FROM users u WHERE u.id = ?`, userID).
		Scan(&enabled, &password, &st.RecoveryLeft)
	if errors.Is(err, sql.ErrNoRows) {
		return TOTPStatus{}, ErrNotFound
	}
	if err != nil {
		return TOTPStatus{}, fmt.Errorf("reading two-factor status: %w", err)
	}
	st.Enabled, st.HasPassword = enabled == 1, password == 1
	if !st.HasPassword && s.directory != nil {
		user, _, err := s.userWhere(ctx, `id = ?`, userID)
		if err != nil {
			return TOTPStatus{}, err
		}
		st.HasPassword = isDirectory(user.External)
		st.DirectoryPassword = st.HasPassword
	}
	return st, nil
}

// reauthenticate checks userID's current password and returns the hash it
// matched, so that the change can require it to be unchanged. For an account
// that has only the directory's password it asks the directory, and returns
// what names the account there.
func (s *Service) reauthenticate(ctx context.Context, userID string, password []byte) (User, string, error) {
	user, hash, err := s.userWhere(ctx, `id = ?`, userID)
	if errors.Is(err, ErrNotFound) {
		return User{}, "", ErrInvalidCredentials
	}
	if err != nil {
		return User{}, "", err
	}
	if !user.HasPassword {
		if s.directory == nil || !isDirectory(user.External) {
			return User{}, "", ErrNoPassword
		}
		if err := s.directory(ctx, user, password); err != nil {
			return User{}, "", err
		}
		return user, credential(user, ""), nil
	}
	if len(password) > MaxPasswordLen {
		return User{}, "", ErrInvalidCredentials
	}
	ok, err := s.verifyPassword(ctx, hash, password)
	if err != nil {
		return User{}, "", err
	}
	if !ok {
		return User{}, "", ErrInvalidCredentials
	}
	return user, hash, nil
}

// Reauthenticate checks userID's current password again, the directory's for
// an account that has only that one, without starting a session (R0.15,
// T189). An account with a second factor is refused with ErrTOTPEnabled:
// VerifySecondFactor checks both. The caller throttles it like a login.
func (s *Service) Reauthenticate(ctx context.Context, userID string, password []byte) error {
	user, _, err := s.reauthenticate(ctx, userID, password)
	switch {
	case err != nil:
		return err
	case user.Disabled:
		return ErrInvalidCredentials
	case user.TOTPEnabled:
		return ErrTOTPEnabled
	}
	return nil
}

// MayUsePassword reports whether userID's own password still signs them in:
// under admins_only it does not for anyone else, and then proves nothing.
func (s *Service) MayUsePassword(ctx context.Context, userID string) (bool, error) {
	mode, err := s.PasswordLogin(ctx)
	if err != nil {
		return false, err
	}
	user, _, err := s.userWhere(ctx, `id = ?`, userID)
	if err != nil {
		return false, err
	}
	return user.HasPassword && !user.Disabled && (mode != PasswordLoginAdminsOnly || user.InstanceAdmin), nil
}

// TOTPSecret is a new secret, shown once to its user.
type TOTPSecret struct {
	Secret string // base32
	URI    string // otpauth URI
}

func (t TOTPSecret) String() string { return "auth.TOTPSecret{" + redacted + "}" }

// Format writes the redacted form for every verb.
func (t TOTPSecret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, t.String()) }

// GoString redacts for %#v.
func (t TOTPSecret) GoString() string { return t.String() }

// LogValue redacts for slog.
func (t TOTPSecret) LogValue() slog.Value { return slog.StringValue(t.String()) }

// MarshalJSON redacts for JSON.
func (t TOTPSecret) MarshalJSON() ([]byte, error) { return json.Marshal(t.String()) }

// BeginTOTPEnrolment checks the password and makes a new secret for userID,
// held in memory for the session named by sessionRef until it is confirmed.
// It replaces an earlier unconfirmed one.
func (s *Service) BeginTOTPEnrolment(ctx context.Context, userID, sessionRef string, password []byte) (TOTPSecret, error) {
	user, hash, err := s.reauthenticate(ctx, userID, password)
	if err != nil {
		return TOTPSecret{}, err
	}
	if user.TOTPEnabled {
		return TOTPSecret{}, ErrTOTPEnabled
	}
	if sealed, err := s.sealed(ctx); err != nil {
		return TOTPSecret{}, err
	} else if sealed {
		return TOTPSecret{}, vault.ErrSealed
	}
	secret := make([]byte, totpSecretSize)
	_, _ = rand.Read(secret)
	encoded := totpEncoding.EncodeToString(secret)

	f := &s.factor
	f.mu.Lock()
	if f.enrolments == nil {
		f.enrolments = map[string]*enrolment{}
	}
	now := s.now()
	for k, e := range f.enrolments {
		if !now.Before(e.expires) {
			f.dropEnrolment(k)
		}
	}
	f.dropEnrolment(userID)
	f.enrolments[userID] = &enrolment{sessionRef: sessionRef, passwordHash: hash, secret: secret,
		expires: now.Add(enrolmentLifetime)}
	f.mu.Unlock()

	return TOTPSecret{Secret: encoded, URI: totpURI(user.Username, encoded)}, nil
}

// Enrolled is a confirmed enrolment: the recovery codes, shown once, and the
// new session that replaces every earlier one. It formats redacted.
type Enrolled struct {
	Token         string
	Session       Session
	RecoveryCodes []string
}

func (e Enrolled) String() string { return "auth.Enrolled{" + redacted + "}" }

// Format writes the redacted form for every verb.
func (e Enrolled) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, e.String()) }

// GoString redacts for %#v.
func (e Enrolled) GoString() string { return e.String() }

// LogValue redacts for slog.
func (e Enrolled) LogValue() slog.Value { return slog.StringValue(e.String()) }

// MarshalJSON redacts for JSON.
func (e Enrolled) MarshalJSON() ([]byte, error) { return json.Marshal(e.String()) }

// ConfirmTOTPEnrolment activates the secret of sessionRef's enrolment if
// code is one of it. In one transaction it stores the secret in the vault
// and the recovery codes, ends every session of the user, starts a new one
// and writes user.totp_enrol, so every password session of an enrolled user
// has passed the second factor.
func (s *Service) ConfirmTOTPEnrolment(ctx context.Context, userID, sessionRef, code, ip string) (Enrolled, error) {
	s.factor.verify.Lock()
	defer s.factor.verify.Unlock()

	f := &s.factor
	f.mu.Lock()
	e, ok := f.enrolments[userID]
	if ok && !s.now().Before(e.expires) {
		f.dropEnrolment(userID)
		ok = false
	}
	var cur enrolment
	if ok {
		cur = *e
		cur.secret = bytes.Clone(e.secret)
		defer clear(cur.secret)
	}
	f.mu.Unlock()
	if !ok || cur.sessionRef != sessionRef {
		return Enrolled{}, ErrEnrolmentExpired
	}
	step, matched := int64(0), false
	if isTOTPCode(code) {
		step, matched = matchTOTP(cur.secret, code, s.now(), 0)
	}
	if !matched {
		f.mu.Lock()
		// e may have been replaced by a new enrolment since.
		if f.enrolments[userID] == e {
			if e.failures++; e.failures >= maxCodeFailures {
				f.dropEnrolment(userID)
			}
		}
		f.mu.Unlock()
		return Enrolled{}, ErrInvalidCode
	}

	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return Enrolled{}, err
	}
	if s.vault == nil {
		return Enrolled{}, vault.ErrSealed
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Enrolled{}, fmt.Errorf("enabling two-factor login: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	st, err := s.factorState(ctx, tx, userID)
	if err != nil {
		return Enrolled{}, err
	}
	if st.secretRef != "" {
		return Enrolled{}, ErrTOTPEnabled
	}
	if st.user.Disabled || !sameCredential(credential(st.user, st.hash), cur.passwordHash) {
		return Enrolled{}, ErrEnrolmentExpired
	}
	// The session that asks must still exist: a logout that committed since
	// the request was let in must not be answered with a new session (T4).
	open, live, err := sessionOpening(ctx, tx, sessionRef, userID)
	if err != nil {
		return Enrolled{}, err
	}
	if !live {
		return Enrolled{}, ErrEnrolmentExpired
	}
	ref, err := s.vault.PutBoundSecretTx(ctx, tx, totpBinding(userID), cur.secret)
	if err != nil {
		return Enrolled{}, fmt.Errorf("storing TOTP secret: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret_ref = ?, totp_last_step = ? WHERE id = ?`,
		ref, step, userID); err != nil {
		return Enrolled{}, fmt.Errorf("enabling two-factor login: %w", err)
	}
	codes, err := replaceRecoveryCodes(ctx, tx, userID)
	if err != nil {
		return Enrolled{}, err
	}
	ev := audit.Event{UserID: userID, Target: "user:" + userID, Action: ActionTOTPEnrol, Result: "success",
		Details: map[string]any{"ip": truncate(ip, 64)}}
	if err := endSessions(ctx, tx, &ev, userID); err != nil {
		return Enrolled{}, err
	}
	st.user.TOTPEnabled = true
	token, sess, err := s.insertSession(ctx, tx, policy, st.user, ip, open)
	if err != nil {
		return Enrolled{}, err
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return Enrolled{}, err
	}
	if err := tx.Commit(); err != nil {
		return Enrolled{}, fmt.Errorf("enabling two-factor login: %w", err)
	}
	f.mu.Lock()
	f.dropEnrolment(userID)
	f.mu.Unlock()
	return Enrolled{Token: token, Session: sess, RecoveryCodes: codes}, nil
}

func replaceRecoveryCodes(ctx context.Context, tx *sql.Tx, userID string) ([]string, error) {
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return nil, fmt.Errorf("replacing recovery codes: %w", err)
	}
	codes, hashes := newRecoveryCodes(userID)
	for _, h := range hashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO totp_recovery_codes (user_id, code_hash) VALUES (?, ?)`,
			userID, h); err != nil {
			return nil, fmt.Errorf("replacing recovery codes: %w", err)
		}
	}
	return codes, nil
}

// removeTOTP clears userID's second factor; the schema's trigger deletes
// the secret, sealed or not.
func removeTOTP(ctx context.Context, tx *sql.Tx, userID string) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET totp_secret_ref = NULL, totp_last_step = 0 WHERE id = ?`, userID); err != nil {
		return fmt.Errorf("removing two-factor login: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("removing recovery codes: %w", err)
	}
	return nil
}

// withSecondFactor runs change for an enrolled user after their password and
// a current code or recovery code, in the transaction that consumes the
// code and audits action.
func (s *Service) withSecondFactor(ctx context.Context, userID string, password []byte, code, ip, action string,
	change func(tx *sql.Tx) error,
) error {
	_, hash, err := s.reauthenticate(ctx, userID, password)
	if err != nil {
		return err
	}
	s.factor.verify.Lock()
	defer s.factor.verify.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("changing two-factor login: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	st, err := s.factorState(ctx, tx, userID)
	if err != nil {
		return err
	}
	if st.user.Disabled || !sameCredential(credential(st.user, st.hash), hash) {
		return ErrInvalidCredentials
	}
	if st.secretRef == "" {
		return ErrTOTPNotEnabled
	}
	res, err := s.useCode(ctx, tx, st, code)
	if err != nil {
		return err
	}
	// Audited before change, so that the count of codes left is the one
	// after using this one.
	if err := s.auditRecoveryUse(ctx, tx, userID, res, action); err != nil {
		return err
	}
	if err := change(tx); err != nil {
		return err
	}
	if err := s.audit.AppendTx(ctx, tx, audit.Event{UserID: userID, Target: "user:" + userID, Action: action,
		Result: "success", Details: map[string]any{"ip": truncate(ip, 64), "method": res.Method}}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("changing two-factor login: %w", err)
	}
	return nil
}

// VerifySecondFactor checks the password and consumes a code or recovery
// code of an enrolled user, for an action that opens another way into the
// account (linking an identity).
func (s *Service) VerifySecondFactor(ctx context.Context, userID string, password []byte, code, ip string) error {
	return s.withSecondFactor(ctx, userID, password, code, ip, ActionTOTPVerify, func(*sql.Tx) error { return nil })
}

// DisableTOTP removes userID's own second factor. Sessions stay.
func (s *Service) DisableTOTP(ctx context.Context, userID string, password []byte, code, ip string) error {
	return s.withSecondFactor(ctx, userID, password, code, ip, ActionTOTPDisable, func(tx *sql.Tx) error {
		return removeTOTP(ctx, tx, userID)
	})
}

// RegenerateRecoveryCodes replaces userID's recovery codes and returns the
// new ones, to be shown once.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, userID string, password []byte, code, ip string) ([]string, error) {
	var codes []string
	err := s.withSecondFactor(ctx, userID, password, code, ip, ActionTOTPRecoveryCodes, func(tx *sql.Tx) error {
		var err error
		codes, err = replaceRecoveryCodes(ctx, tx, userID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// --- Resets ---

// AdminResetTOTP removes userID's second factor on behalf of actorID, an
// instance admin the caller has authorized, and ends the user's sessions:
// a lost device may be a stolen one. Admins disable their own with a code
// (ErrSelf). It works while the vault is sealed.
func (s *Service) AdminResetTOTP(ctx context.Context, actorID, userID string) error {
	ev := userEvent(ActionTOTPReset, actorID, userID)
	if actorID == userID {
		return s.failed(ctx, ev, "self", ErrSelf)
	}
	_, err := s.resetTOTP(ctx, &ev, `id = ?`, userID)
	switch {
	case errors.Is(err, ErrNotFound):
		return s.failed(ctx, ev, "not_found", err)
	case errors.Is(err, ErrTOTPNotEnabled):
		return s.failed(ctx, ev, "not_enabled", err)
	case err != nil:
		return s.failed(ctx, ev, "internal", err)
	}
	return nil
}

// ResetTOTP is AdminResetTOTP by username for the local admin CLI (boundary
// B6): it does no authorization, and the event has no acting user.
func (s *Service) ResetTOTP(ctx context.Context, username string) (User, error) {
	ev := audit.Event{Target: "user", Action: ActionTOTPReset, Result: "success",
		Details: map[string]any{"actor": "cli"}}
	if !usernamePattern.MatchString(username) {
		return User{}, s.failed(ctx, ev, "invalid_username", ErrInvalidUsername)
	}
	user, err := s.resetTOTP(ctx, &ev, `username = ?`, username)
	switch {
	case errors.Is(err, ErrNotFound):
		return User{}, s.failed(ctx, ev, "not_found", err)
	case errors.Is(err, ErrTOTPNotEnabled):
		return User{}, s.failed(ctx, ev, "not_enabled", err)
	case err != nil:
		return User{}, s.failed(ctx, ev, "internal", err)
	}
	return user, nil
}

// resetTOTP removes the second factor of the user matching cond (a
// constant) and arg, ends their sessions and writes ev, in one transaction.
func (s *Service) resetTOTP(ctx context.Context, ev *audit.Event, cond, arg string) (User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, fmt.Errorf("resetting two-factor login: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users u WHERE u.`+cond, arg).Scan) // #nosec G202 -- cond is a constant from this package
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("resetting two-factor login: %w", err)
	}
	if !u.TOTPEnabled {
		return User{}, ErrTOTPNotEnabled
	}
	if err := removeTOTP(ctx, tx, u.ID); err != nil {
		return User{}, err
	}
	ev.Target = "user:" + u.ID
	if err := endSessions(ctx, tx, ev, u.ID); err != nil {
		return User{}, err
	}
	if err := s.audit.AppendTx(ctx, tx, *ev); err != nil {
		return User{}, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("resetting two-factor login: %w", err)
	}
	u.TOTPEnabled = false
	return u, nil
}
