package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/id"
)

// User is an account. It never carries the password hash.
type User struct {
	ID            string
	Username      string
	InstanceAdmin bool
	// PasswordChangeRequired is set after an admin reset: the user's
	// sessions may only change the password until it is changed.
	PasswordChangeRequired bool
	// Disabled accounts cannot log in and have no sessions (T10.3a).
	Disabled bool
	// HasPassword is false for an account that can only sign in through
	// its external identity (or not at all, as the desktop's local user).
	HasPassword bool
	// TOTPEnabled: a password login needs a second factor (T1.8).
	TOTPEnabled bool
	// External is the linked identity provider account, or nil.
	External *Identity
}

// Identity is an account at an OpenID Connect provider: the configured
// provider ID, its issuer when linked, and the subject (T10.3). Users are
// matched by these, never by email or username.
type Identity struct {
	Provider string
	Issuer   string
	Subject  string
}

// userColumns are the users columns scanUser reads, in order, with the
// table alias u.
const userColumns = `u.id, u.username, u.instance_admin, u.password_change_required, u.disabled,
	u.password_hash <> '', u.totp_secret_ref IS NOT NULL, u.external_provider, u.external_issuer, u.external_subject`

// scanUser scans userColumns into a User, followed by extra destinations.
func scanUser(scan func(dest ...any) error, extra ...any) (User, error) {
	var (
		u                         User
		admin, change, off, pass  int
		totp                      int
		provider, issuer, subject sql.NullString
	)
	dest := append([]any{&u.ID, &u.Username, &admin, &change, &off, &pass, &totp, &provider, &issuer, &subject}, extra...)
	if err := scan(dest...); err != nil {
		return User{}, err
	}
	u.InstanceAdmin, u.PasswordChangeRequired, u.Disabled, u.HasPassword = admin == 1, change == 1, off == 1, pass == 1
	u.TOTPEnabled = totp == 1
	if provider.Valid {
		u.External = &Identity{Provider: provider.String, Issuer: issuer.String, Subject: subject.String}
	}
	return u, nil
}

// Session is an authenticated login, as seen by callers. The token itself is
// returned only once, by Login or CompleteSetup.
type Session struct {
	User User
	// Via is how it was opened: ViaPassword, ViaOIDC or ViaDirectory.
	Via       string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// VaultSetup initializes the vault with the unseal passphrase during
// first-run setup. If the vault is already initialized (an earlier attempt
// stopped before the user was created), it must verify the passphrase
// instead and leave the vault unsealed.
type VaultSetup func(ctx context.Context, passphrase []byte) error

const (
	tokenSize = 32
	// lastSeenInterval limits session writes: last_seen is updated at most
	// this often.
	lastSeenInterval = time.Minute
	// hashConcurrency bounds parallel Argon2id runs (64 MiB each).
	hashConcurrency = 4
)

var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// Service manages users, sessions and first-run setup. It is safe for
// concurrent use. Password and token slices passed in stay owned by the
// caller.
type Service struct {
	db         *sql.DB
	audit      *audit.Log
	vaultSetup VaultSetup
	cost       hashCost
	floor      hashCost
	now        func() time.Time
	hashSem    chan struct{}

	dummy parsedHash // verified for unknown users, so timing is uniform

	// afterVerify, if set, runs in ChangePassword between checking the
	// current password and storing the new one. Tests use it to race a reset.
	afterVerify func()
	// afterLoginVerify, if set, runs in Login between checking the password
	// and starting the session. Tests use it to race a change of the user.
	afterLoginVerify func()

	vault  SecretVault // holds TOTP secrets; nil refuses codes
	factor secondFactor
	// directory checks a directory account's password; nil refuses.
	directory DirectoryVerifier

	// setupRun serializes CompleteSetup end to end, so two attempts cannot
	// interleave the vault and user steps.
	// grants are the desktop sign-in approvals waiting (grant.go).
	grantMu sync.Mutex
	grants  map[string]grant

	setupRun     sync.Mutex
	setupDone    atomic.Bool // cached: setup never becomes incomplete again
	setupMu      sync.Mutex
	setupHash    []byte    // SHA-256 of the current setup token; nil if none
	setupExpires time.Time // when setupHash stops being accepted
}

// New returns the auth service backed by db. It computes one Argon2id hash
// up front, so the first login for an unknown user costs the same as any
// other.
func New(db *sql.DB, vaultSetup VaultSetup, log *audit.Log, opts ...Option) *Service {
	s := &Service{
		db:         db,
		audit:      log,
		vaultSetup: vaultSetup,
		cost:       defaultCost,
		floor:      minCost,
		now:        time.Now,
		hashSem:    make(chan struct{}, hashConcurrency),
		dummy:      newDummyHash(),
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

// String and GoString keep internal state out of formatted output.
func (s *Service) String() string { return "auth.Service" }

// GoString implements fmt.GoStringer for %#v.
func (s *Service) GoString() string { return "auth.Service" }

func (s *Service) acquireHash(ctx context.Context) (func(), error) {
	select {
	case s.hashSem <- struct{}{}:
		return func() { <-s.hashSem }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("waiting for password hashing: %w", ctx.Err())
	}
}

func (s *Service) hash(ctx context.Context, password []byte) (string, error) {
	release, err := s.acquireHash(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	return hashPassword(password, s.cost), nil
}

// verifyPassword checks password against encoded. A malformed hash runs the
// dummy verification so the timing matches a real one.
func (s *Service) verifyPassword(ctx context.Context, encoded string, password []byte) (bool, error) {
	release, err := s.acquireHash(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	h, err := parseHash(encoded, s.floor)
	if err != nil {
		s.dummy.verify(password)
		return false, nil
	}
	return h.verify(password), nil
}

// newDummyHash returns a hash of a random password at the default cost.
func newDummyHash() parsedHash {
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	h, err := parseHash(hashPassword(random, defaultCost), minCost)
	if err != nil {
		panic("auth: dummy hash does not parse: " + err.Error())
	}
	return h
}

// --- Users ---

// NewUser describes an account to create.
type NewUser struct {
	Username      string
	Password      []byte
	InstanceAdmin bool
	// passwordless stores no password hash, so the account can never log
	// in by password (SetupLocal).
	passwordless bool
}

// CreateUser creates an account.
func (s *Service) CreateUser(ctx context.Context, u NewUser) (User, error) {
	return s.createUser(ctx, u, false, "")
}

// ActionFirstAdmin is the audit action for creating the first admin during
// setup (web or CLI).
const ActionFirstAdmin = "user.create_first_admin"

// createUser inserts the user. With onlyFirst, it fails with ErrSetupDone if
// any user exists or setup is recorded as complete, and otherwise records
// setup as complete; the check and both inserts are one transaction. A
// non-empty actor is added to the first-admin audit event.
func (s *Service) createUser(ctx context.Context, u NewUser, onlyFirst bool, actor string) (User, error) {
	if !usernamePattern.MatchString(u.Username) {
		return User{}, ErrInvalidUsername
	}
	var hash string // empty for a passwordless account: no hash parses, so no login succeeds
	if !u.passwordless {
		if err := checkPassword(u.Password); err != nil {
			return User{}, err
		}
		var err error
		if hash, err = s.hash(ctx, u.Password); err != nil {
			return User{}, err
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, fmt.Errorf("creating user: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if onlyFirst {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM users) +
			(SELECT count(*) FROM instance_settings WHERE key = ?)`, setupCompleteKey).Scan(&n); err != nil {
			return User{}, fmt.Errorf("creating user: %w", err)
		}
		if n > 0 {
			return User{}, ErrSetupDone
		}
	}
	var taken int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE username = ?`, u.Username).Scan(&taken); err != nil {
		return User{}, fmt.Errorf("creating user: %w", err)
	}
	if taken > 0 {
		return User{}, ErrUsernameTaken
	}

	user := User{ID: id.New(), Username: u.Username, InstanceAdmin: u.InstanceAdmin, HasPassword: hash != ""}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO users (id, username, password_hash, instance_admin) VALUES (?, ?, ?, ?)`,
		user.ID, user.Username, hash, boolInt(user.InstanceAdmin)); err != nil {
		return User{}, fmt.Errorf("creating user: %w", err)
	}
	if onlyFirst {
		// Plain INSERT: the primary key makes a second completion fail, even
		// from another process sharing the database.
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO instance_settings (key, value) VALUES (?, json_object('user_id', ?, 'at', ?))`,
			setupCompleteKey, user.ID, formatTime(s.now())); err != nil {
			return User{}, fmt.Errorf("recording setup completion: %w", err)
		}
		// The first admin and its audit event commit together; if the
		// event cannot be written, setup rolls back and can be retried.
		details := map[string]any{"instance_admin": user.InstanceAdmin}
		if actor != "" {
			details["actor"] = actor
		}
		if err := s.audit.AppendTx(ctx, tx, audit.Event{Target: "user:" + user.ID, Action: ActionFirstAdmin,
			Result: "success", Details: details}); err != nil {
			return User{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("creating user: %w", err)
	}
	return user, nil
}

// SetPassword replaces a user's password and ends all of their sessions.
func (s *Service) SetPassword(ctx context.Context, userID string, password []byte) error {
	if err := checkPassword(password); err != nil {
		return err
	}
	hash, err := s.hash(ctx, password)
	if err != nil {
		return err
	}
	// The new password and the end of all sessions commit together, so an
	// attacker's session cannot survive a password change.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("setting password: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, userID)
	if err != nil {
		return fmt.Errorf("setting password: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("setting password: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("ending sessions: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("setting password: %w", err)
	}
	return nil
}

// User returns the account with id.
func (s *Service) User(ctx context.Context, userID string) (User, error) {
	u, _, err := s.userWhere(ctx, `id = ?`, userID)
	return u, err
}

// userWhere loads a user and its password hash.
func (s *Service) userWhere(ctx context.Context, cond string, arg any) (User, string, error) {
	var hash string
	row := s.db.QueryRowContext(ctx,
		`SELECT `+userColumns+`, u.password_hash FROM users u WHERE u.`+cond, arg) // #nosec G202 -- cond is a constant from this file
	u, err := scanUser(row.Scan, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, "", ErrNotFound
	}
	if err != nil {
		return User{}, "", fmt.Errorf("reading user: %w", err)
	}
	return u, hash, nil
}

// HasUsers reports whether any account exists; without one, first-run setup
// is required.
func (s *Service) HasUsers(ctx context.Context) (bool, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
		return false, fmt.Errorf("counting users: %w", err)
	}
	return n > 0, nil
}

// --- Sessions ---

// Login checks the password and starts a session. It returns the session
// token, which is shown to the caller once and stored only as a hash. For
// an account with a second factor it starts nothing and returns
// ErrSecondFactorRequired: use LoginStep.
func (s *Service) Login(ctx context.Context, username string, password []byte, ip string) (string, Session, error) {
	res, err := s.LoginStep(ctx, username, password, ip)
	if err != nil {
		return "", Session{}, err
	}
	if res.Challenge != nil {
		s.dropPending(tokenHash(res.Challenge.Token))
		return "", Session{}, ErrSecondFactorRequired
	}
	return res.Token, res.Session, nil
}

// LoginStep is the password step of a login: it starts a session, or for an
// account with a second factor a pending login for CompleteLogin.
func (s *Service) LoginStep(ctx context.Context, username string, password []byte, ip string) (LoginResult, error) {
	if len(password) > MaxPasswordLen || !usernamePattern.MatchString(username) {
		// Same cost as a real attempt, under the same concurrency limit.
		if _, err := s.verifyPassword(ctx, "", password[:min(len(password), MaxPasswordLen)]); err != nil {
			return LoginResult{}, err
		}
		return LoginResult{}, ErrInvalidCredentials
	}
	// Read for every attempt, so that the policy costs the same whatever
	// the account (T10.3 review L3).
	mode, err := s.PasswordLogin(ctx)
	if err != nil {
		return LoginResult{}, err
	}
	user, hash, err := s.userWhere(ctx, `username = ?`, username)
	if errors.Is(err, ErrNotFound) {
		hash = "" // verifyPassword runs the dummy for an empty hash
	} else if err != nil {
		return LoginResult{}, err
	}
	// An account without a password (external or desktop) has an empty
	// hash, which never parses: the dummy runs and the answer is the same
	// as for a wrong password (T2).
	ok, err := s.verifyPassword(ctx, hash, password)
	if err != nil {
		return LoginResult{}, err
	}
	// Refusals after the hash: a disabled account and a non-admin under
	// admins_only get the answer and timing of a wrong password, so
	// neither state leaks (T10.3 decision 4, 5).
	if !ok || user.ID == "" || user.Disabled || (mode == PasswordLoginAdminsOnly && !user.InstanceAdmin) {
		return LoginResult{}, ErrInvalidCredentials
	}
	if s.afterLoginVerify != nil {
		s.afterLoginVerify()
	}
	if user.TOTPEnabled {
		challenge, err := s.addPending(ctx, user, hash, nil)
		if err != nil {
			return LoginResult{}, err
		}
		return LoginResult{Challenge: challenge}, nil
	}
	token, sess, err := s.startPasswordSession(ctx, user, hash, ip)
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Token: token, Session: sess}, nil
}

// startPasswordSession starts the session of a password login only if,
// inside the transaction, the user still has the verified hash, is still
// enabled and still passes the policy: a reset, an SSO-only switch, a
// disable or a policy change that committed during Argon2id wins (T4,
// T10.3a review M1).
func (s *Service) startPasswordSession(ctx context.Context, user User, hash, ip string) (string, Session, error) {
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return "", Session{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", Session{}, fmt.Errorf("starting session: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	mode, err := passwordLogin(ctx, tx)
	if err != nil {
		return "", Session{}, err
	}
	var (
		current    string
		off, admin int
		enrolled   int
	)
	err = tx.QueryRowContext(ctx, `SELECT password_hash, disabled, instance_admin, totp_secret_ref IS NOT NULL
		FROM users WHERE id = ?`, user.ID).Scan(&current, &off, &admin, &enrolled)
	if errors.Is(err, sql.ErrNoRows) {
		return "", Session{}, ErrInvalidCredentials
	}
	if err != nil {
		return "", Session{}, fmt.Errorf("starting session: %w", err)
	}
	// An enrolment confirmed during Argon2id wins too: no session without
	// its second factor (T95).
	if subtle.ConstantTimeCompare([]byte(current), []byte(hash)) != 1 || off == 1 || enrolled == 1 ||
		(mode == PasswordLoginAdminsOnly && admin != 1) {
		return "", Session{}, ErrInvalidCredentials
	}
	user.InstanceAdmin = admin == 1
	token, sess, err := s.insertSession(ctx, tx, policy, user, ip, opening{via: ViaPassword})
	if err != nil {
		return "", Session{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", Session{}, fmt.Errorf("starting session: %w", err)
	}
	return token, sess, nil
}

func (s *Service) startSession(ctx context.Context, user User, ip string) (string, Session, error) {
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return "", Session{}, err
	}
	return s.insertSession(ctx, s.db, policy, user, ip, opening{via: ViaPassword})
}

// execer is a *sql.DB or a *sql.Tx.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// insertSession creates a session for user under policy through q.
func (s *Service) insertSession(ctx context.Context, q execer, policy SessionPolicy, user User, ip string, open opening) (string, Session, error) {
	raw := make([]byte, tokenSize)
	_, _ = rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)

	now := s.now().UTC()
	sess := Session{User: user, Via: open.via, CreatedAt: now, ExpiresAt: now.Add(policy.Max)}
	if !open.until.IsZero() && open.until.Before(sess.ExpiresAt) {
		sess.ExpiresAt = open.until.UTC()
	}
	var recheck any
	if !open.recheckBy.IsZero() {
		recheck = formatTime(open.recheckBy)
	}
	if _, err := q.ExecContext(ctx,
		`INSERT INTO sessions (id, user_id, created_at, last_seen, expires_at, ip, via, recheck_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		tokenHash(token), user.ID, formatTime(now), formatTime(now), formatTime(sess.ExpiresAt), truncate(ip, 64),
		open.via, recheck); err != nil {
		return "", Session{}, fmt.Errorf("starting session: %w", err)
	}
	return token, sess, nil
}

// Authenticate returns the session for token, or ErrSessionInvalid. Expired
// sessions are deleted. The session counts as active: its idle time starts
// again.
func (s *Service) Authenticate(ctx context.Context, token string) (Session, error) {
	return s.authenticate(ctx, token, true)
}

// Check is Authenticate without marking the session active, for a
// long-lived connection that rechecks its session while the user is idle
// (T4). Expired sessions are deleted.
func (s *Service) Check(ctx context.Context, token string) (Session, error) {
	return s.authenticate(ctx, token, false)
}

func (s *Service) authenticate(ctx context.Context, token string, active bool) (Session, error) {
	if !validTokenFormat(token) {
		return Session{}, ErrSessionInvalid
	}
	key := tokenHash(token)
	var (
		created, lastSeen, expires string
		recheck                    sql.NullString
		sess                       Session
		err                        error
	)
	row := s.db.QueryRowContext(ctx, `
		SELECT `+userColumns+`, s.created_at, s.last_seen, s.expires_at, s.via, s.recheck_by
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?`, key)
	sess.User, err = scanUser(row.Scan, &created, &lastSeen, &expires, &sess.Via, &recheck)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrSessionInvalid
	}
	if err != nil {
		return Session{}, fmt.Errorf("reading session: %w", err)
	}
	// Disabling ends the sessions in the same transaction; this refuses one
	// that survived anyway, at once (T14, T10.3 decision 5).
	if sess.User.Disabled {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, key)
		return Session{}, ErrSessionInvalid
	}

	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return Session{}, err
	}
	var seen time.Time
	sess.CreatedAt, err = parseTime(created)
	if err == nil {
		seen, err = parseTime(lastSeen)
	}
	if err == nil {
		sess.ExpiresAt, err = parseTime(expires)
	}
	// Without a new answer from the directory the session ends here, also
	// when nothing is left running that would ask (T169).
	unconfirmed := false
	if err == nil && recheck.Valid {
		var by time.Time
		by, err = parseTime(recheck.String)
		unconfirmed = !s.now().Before(by)
	}
	if err != nil {
		return Session{}, fmt.Errorf("reading session: %w", err)
	}
	// The current policy also applies to sessions created under an older,
	// looser one.
	if limit := sess.CreatedAt.Add(policy.Max); limit.Before(sess.ExpiresAt) {
		sess.ExpiresAt = limit
	}

	now := s.now().UTC()
	if unconfirmed || !now.Before(sess.ExpiresAt) || now.Sub(seen) >= policy.Idle {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, key)
		return Session{}, ErrSessionInvalid
	}
	if active && now.Sub(seen) >= lastSeenInterval {
		if _, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_seen = ? WHERE id = ?`, formatTime(now), key); err != nil {
			return Session{}, fmt.Errorf("updating session: %w", err)
		}
	}
	return sess, nil
}

// ActionLogout is the audit action for a logout.
const ActionLogout = "auth.logout"

// Logout ends the session for token and audits it, with the client's ip.
// The session always ends: if the audit event cannot be written, Logout
// returns an error wrapping ErrNotAudited after the session is gone. Unknown
// tokens are ignored and not audited, since no session ended.
func (s *Service) Logout(ctx context.Context, token, ip string) error {
	if !validTokenFormat(token) {
		return nil
	}
	return s.endSession(ctx, tokenHash(token), ip, "")
}

// ReasonReplacedByLogin is the reason of the auth.logout event of a session
// that a new login in the same browser ended.
const ReasonReplacedByLogin = "replaced_by_login"

// LogoutReplaced is Logout for the session a browser held when it signed in
// again: the event carries ReasonReplacedByLogin.
func (s *Service) LogoutReplaced(ctx context.Context, token, ip string) error {
	if !validTokenFormat(token) {
		return nil
	}
	return s.endSession(ctx, tokenHash(token), ip, ReasonReplacedByLogin)
}

// LogoutReplacedRef is LogoutReplaced by the session reference (the hex
// SHA-256 of the token, which the API calls a session reference). It is how an
// OIDC sign-in ends the session the browser held at its start: the callback is
// cross-site, so the Strict session cookie is not there. Unknown or malformed
// references are ignored; a reference is only ever one a browser's own cookie
// produced (see oidc.Service.Start). The reference is never logged.
func (s *Service) LogoutReplacedRef(ctx context.Context, ref, ip string) error {
	if !validSessionRef(ref) {
		return nil
	}
	return s.endSession(ctx, ref, ip, ReasonReplacedByLogin)
}

// endSession deletes the session stored under id and audits it as auth.logout,
// with reason when not empty. Unknown sessions are not audited, and neither,
// when there is a reason, is one that had already expired: nothing replaced it.
// Logout's callers have checked that with Authenticate.
func (s *Service) endSession(ctx context.Context, id, ip, reason string) error {
	// Neither a disconnecting client nor a failing audit write may keep the
	// session alive.
	ctx = context.WithoutCancel(ctx)
	dctx, cancel := context.WithTimeout(ctx, endSessionTimeout)
	defer cancel()
	var userID, created, lastSeen, expires string
	err := s.db.QueryRowContext(dctx, `DELETE FROM sessions WHERE id = ?
		RETURNING user_id, created_at, last_seen, expires_at`, id).Scan(&userID, &created, &lastSeen, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("ending session: %w", err)
	}
	details := map[string]any{"ip": truncate(ip, 64)}
	if reason != "" {
		if s.expired(dctx, created, lastSeen, expires) {
			return nil
		}
		details["reason"] = reason
	}
	actx, acancel := context.WithTimeout(ctx, endSessionTimeout)
	defer acancel()
	if err := s.audit.Append(actx, audit.Event{UserID: userID, Target: "user:" + userID,
		Action: ActionLogout, Result: "success", Details: details}); err != nil {
		return fmt.Errorf("%w: %w", ErrNotAudited, err)
	}
	return nil
}

// endSessionTimeout bounds the delete and, separately, the audit write of an
// ended session, which outlive the caller's context.
const endSessionTimeout = 5 * time.Second

// expired reports whether a session with these stored times was already over
// under the current policy. What cannot be read counts as live, so that the
// event is written.
func (s *Service) expired(ctx context.Context, created, lastSeen, expires string) bool {
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return false
	}
	c, cerr := parseTime(created)
	seen, serr := parseTime(lastSeen)
	end, eerr := parseTime(expires)
	if cerr != nil || serr != nil || eerr != nil {
		return false
	}
	if limit := c.Add(policy.Max); limit.Before(end) {
		end = limit
	}
	now := s.now().UTC()
	return !now.Before(end) || now.Sub(seen) >= policy.Idle
}

// Revoke ends the session for token without an audit event. It undoes a
// login or setup whose audit event could not be written, so that the
// unrecorded session is never used. Unknown tokens are ignored.
func (s *Service) Revoke(ctx context.Context, token string) error {
	if !validTokenFormat(token) {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, tokenHash(token)); err != nil {
		return fmt.Errorf("revoking session: %w", err)
	}
	return nil
}

// validSessionRef reports whether ref has the form tokenHash returns.
func validSessionRef(ref string) bool {
	raw, err := hex.DecodeString(ref)
	return err == nil && len(raw) == sha256.Size && ref == strings.ToLower(ref)
}

// LogoutAll ends every session of a user.
func (s *Service) LogoutAll(ctx context.Context, userID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("ending sessions: %w", err)
	}
	return nil
}

// PurgeExpired deletes sessions that can no longer authenticate: past their
// absolute expiry, idle too long, or older than the current maximum. The
// server calls it periodically.
func (s *Service) PurgeExpired(ctx context.Context) error {
	s.factor.purge(s.now())
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM sessions WHERE expires_at <= ? OR recheck_by <= ? OR last_seen <= ? OR created_at <= ?`,
		formatTime(now), formatTime(now), formatTime(now.Add(-policy.Idle)), formatTime(now.Add(-policy.Max))); err != nil {
		return fmt.Errorf("purging sessions: %w", err)
	}
	return nil
}

func validTokenFormat(token string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	return err == nil && len(raw) == tokenSize
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// --- First-run setup ---

// SetupTokenLifetime is how long a setup token is valid after it is issued.
const SetupTokenLifetime = time.Hour

// setupCompleteKey in instance_settings marks setup as complete. It is
// inserted in the same transaction as the first admin.
const setupCompleteKey = "setup_complete"

// SetupComplete reports whether first-run setup has finished. Once it has,
// it stays finished, so the answer is cached.
func (s *Service) SetupComplete(ctx context.Context) (bool, error) {
	if s.setupDone.Load() {
		return true, nil
	}
	var n int
	if err := s.db.QueryRowContext(ctx,
		`SELECT count(*) FROM instance_settings WHERE key = ?`, setupCompleteKey).Scan(&n); err != nil {
		return false, fmt.Errorf("checking setup state: %w", err)
	}
	if n > 0 {
		s.setupDone.Store(true)
		s.clearSetupToken()
	}
	return n > 0, nil
}

// IssueSetupToken creates a new setup token, valid for SetupTokenLifetime,
// and invalidates any earlier one. Only its hash is kept. The caller shows
// the token to the operator once and must not log or store it. It fails
// with ErrSetupDone once setup is complete.
func (s *Service) IssueSetupToken(ctx context.Context) (token string, expires time.Time, err error) {
	if done, err := s.SetupComplete(ctx); err != nil {
		return "", time.Time{}, err
	} else if done {
		return "", time.Time{}, ErrSetupDone
	}
	raw := make([]byte, tokenSize)
	_, _ = rand.Read(raw)
	token = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	// Stored with its monotonic reading (see checkSetupToken); returned in
	// UTC for display.
	expires = s.now().Add(SetupTokenLifetime)

	s.setupMu.Lock()
	s.setupHash, s.setupExpires = sum[:], expires
	s.setupMu.Unlock()
	return token, expires.UTC(), nil
}

// SetupInput describes the first admin and the vault passphrase.
type SetupInput struct {
	Username        string
	Password        []byte
	VaultPassphrase []byte
}

// SetupRequest is the web setup input: SetupInput plus the setup token.
type SetupRequest struct {
	Token string
	SetupInput
	IP string
}

// Setup initializes the vault and creates the first instance admin, without
// a setup token. It is for local callers that the operator runs directly
// (lumarack admin setup, boundary B6); the first-admin event records the
// actor "cli". It works once.
func (s *Service) Setup(ctx context.Context, in SetupInput) (User, error) {
	s.setupRun.Lock()
	defer s.setupRun.Unlock()
	return s.setup(ctx, in, "cli")
}

// CompleteSetup checks the setup token, then runs Setup and starts a
// session for the new admin. A successful setup invalidates the token;
// rejected input does not, so a typo does not need a server restart.
func (s *Service) CompleteSetup(ctx context.Context, req SetupRequest) (string, Session, error) {
	s.setupRun.Lock()
	defer s.setupRun.Unlock()

	if done, err := s.SetupComplete(ctx); err != nil {
		return "", Session{}, err
	} else if done {
		return "", Session{}, ErrSetupDone
	}
	if !s.checkSetupToken(req.Token) {
		return "", Session{}, ErrInvalidSetupCode
	}
	user, err := s.setup(ctx, req.SetupInput, "")
	if err != nil {
		return "", Session{}, err
	}
	return s.startSession(ctx, user, req.IP)
}

// setup runs with setupRun held. A non-empty actor goes into the
// first-admin event.
func (s *Service) setup(ctx context.Context, in SetupInput, actor string) (User, error) {
	if done, err := s.SetupComplete(ctx); err != nil {
		return User{}, err
	} else if done {
		return User{}, ErrSetupDone
	}
	if !usernamePattern.MatchString(in.Username) {
		return User{}, ErrInvalidUsername
	}
	if err := checkPassword(in.Password); err != nil {
		return User{}, err
	}
	// The vault step is idempotent (see VaultSetup), so a setup that fails
	// after it can be retried.
	if err := s.vaultSetup(ctx, in.VaultPassphrase); err != nil {
		return User{}, fmt.Errorf("initializing vault: %w", err)
	}
	user, err := s.createUser(ctx, NewUser{Username: in.Username, Password: in.Password, InstanceAdmin: true}, true, actor)
	if err != nil {
		return User{}, err
	}
	s.setupDone.Store(true)
	s.clearSetupToken()
	return user, nil
}

// CheckSetupToken reports whether token is the current, unexpired setup
// token. It is cheap (one hash, a constant-time compare), so callers can
// check it before throttling.
func (s *Service) CheckSetupToken(token string) bool { return s.checkSetupToken(token) }

func (s *Service) checkSetupToken(token string) bool {
	sum := sha256.Sum256([]byte(token))
	// No UTC(): keep the monotonic reading, so a wall clock stepped back
	// does not extend the token's life.
	now := s.now()
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if s.setupHash == nil {
		return false
	}
	if !now.Before(s.setupExpires) {
		s.setupHash = nil
		return false
	}
	return subtle.ConstantTimeCompare(sum[:], s.setupHash) == 1
}

func (s *Service) clearSetupToken() {
	s.setupMu.Lock()
	s.setupHash, s.setupExpires = nil, time.Time{}
	s.setupMu.Unlock()
}

// --- helpers ---

// timeFormat is fixed-width UTC, so stored timestamps compare correctly as
// strings in SQL (RFC3339Nano drops trailing zeros and does not).
const timeFormat = "2006-01-02T15:04:05.000000000Z"

func formatTime(t time.Time) string { return t.UTC().Format(timeFormat) }

func parseTime(s string) (time.Time, error) { return time.Parse(timeFormat, s) }

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
