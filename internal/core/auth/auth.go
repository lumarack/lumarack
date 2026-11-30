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
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/id"
)

// User is an account. It never carries the password hash.
type User struct {
	ID            string
	Username      string
	InstanceAdmin bool
}

// Session is an authenticated login, as seen by callers. The token itself is
// returned only once, by Login or CompleteSetup.
type Session struct {
	User      User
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
	vaultSetup VaultSetup
	cost       hashCost
	floor      hashCost
	now        func() time.Time
	hashSem    chan struct{}

	dummy parsedHash // verified for unknown users, so timing is uniform

	// setupRun serializes CompleteSetup end to end, so two attempts cannot
	// interleave the vault and user steps.
	setupRun  sync.Mutex
	setupMu   sync.Mutex
	setupHash []byte // SHA-256 of the current setup token; nil if none
	setupPath string // the token file written by WriteSetupToken
}

// New returns the auth service backed by db. It computes one Argon2id hash
// up front, so the first login for an unknown user costs the same as any
// other.
func New(db *sql.DB, vaultSetup VaultSetup) *Service {
	return &Service{
		db:         db,
		vaultSetup: vaultSetup,
		cost:       defaultCost,
		floor:      minCost,
		now:        time.Now,
		hashSem:    make(chan struct{}, hashConcurrency),
		dummy:      newDummyHash(),
	}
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
}

// CreateUser creates an account.
func (s *Service) CreateUser(ctx context.Context, u NewUser) (User, error) {
	return s.createUser(ctx, u, false)
}

// createUser inserts the user. With onlyFirst, it fails with ErrSetupDone if
// any user exists; the check and the insert are one transaction.
func (s *Service) createUser(ctx context.Context, u NewUser, onlyFirst bool) (User, error) {
	if !usernamePattern.MatchString(u.Username) {
		return User{}, ErrInvalidUsername
	}
	if err := checkPassword(u.Password); err != nil {
		return User{}, err
	}
	hash, err := s.hash(ctx, u.Password)
	if err != nil {
		return User{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, fmt.Errorf("creating user: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if onlyFirst {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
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

	user := User{ID: id.New(), Username: u.Username, InstanceAdmin: u.InstanceAdmin}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO users (id, username, password_hash, instance_admin) VALUES (?, ?, ?, ?)`,
		user.ID, user.Username, hash, boolInt(user.InstanceAdmin)); err != nil {
		return User{}, fmt.Errorf("creating user: %w", err)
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
	var (
		u     User
		hash  string
		admin int
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, instance_admin FROM users WHERE `+cond, arg, // #nosec G202 -- cond is a constant from this file
	).Scan(&u.ID, &u.Username, &hash, &admin)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, "", ErrNotFound
	}
	if err != nil {
		return User{}, "", fmt.Errorf("reading user: %w", err)
	}
	u.InstanceAdmin = admin == 1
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
// token, which is shown to the caller once and stored only as a hash.
func (s *Service) Login(ctx context.Context, username string, password []byte, ip string) (string, Session, error) {
	if len(password) > MaxPasswordLen || !usernamePattern.MatchString(username) {
		// Same cost as a real attempt, under the same concurrency limit.
		if _, err := s.verifyPassword(ctx, "", password[:min(len(password), MaxPasswordLen)]); err != nil {
			return "", Session{}, err
		}
		return "", Session{}, ErrInvalidCredentials
	}
	user, hash, err := s.userWhere(ctx, `username = ?`, username)
	if errors.Is(err, ErrNotFound) {
		hash = "" // verifyPassword runs the dummy for an empty hash
	} else if err != nil {
		return "", Session{}, err
	}
	ok, err := s.verifyPassword(ctx, hash, password)
	if err != nil {
		return "", Session{}, err
	}
	if !ok || user.ID == "" {
		return "", Session{}, ErrInvalidCredentials
	}
	return s.startSession(ctx, user, ip)
}

func (s *Service) startSession(ctx context.Context, user User, ip string) (string, Session, error) {
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return "", Session{}, err
	}
	raw := make([]byte, tokenSize)
	_, _ = rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)

	now := s.now().UTC()
	sess := Session{User: user, CreatedAt: now, ExpiresAt: now.Add(policy.Max)}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (id, user_id, created_at, last_seen, expires_at, ip) VALUES (?, ?, ?, ?, ?, ?)`,
		tokenHash(token), user.ID, formatTime(now), formatTime(now), formatTime(sess.ExpiresAt), truncate(ip, 64)); err != nil {
		return "", Session{}, fmt.Errorf("starting session: %w", err)
	}
	return token, sess, nil
}

// Authenticate returns the session for token, or ErrSessionInvalid. Expired
// sessions are deleted.
func (s *Service) Authenticate(ctx context.Context, token string) (Session, error) {
	if !validTokenFormat(token) {
		return Session{}, ErrSessionInvalid
	}
	key := tokenHash(token)
	var (
		created, lastSeen, expires string
		admin                      int
		sess                       Session
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT u.id, u.username, u.instance_admin, s.created_at, s.last_seen, s.expires_at
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?`, key,
	).Scan(&sess.User.ID, &sess.User.Username, &admin, &created, &lastSeen, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrSessionInvalid
	}
	if err != nil {
		return Session{}, fmt.Errorf("reading session: %w", err)
	}
	sess.User.InstanceAdmin = admin == 1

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
	if err != nil {
		return Session{}, fmt.Errorf("reading session: %w", err)
	}
	// The current policy also applies to sessions created under an older,
	// looser one.
	if limit := sess.CreatedAt.Add(policy.Max); limit.Before(sess.ExpiresAt) {
		sess.ExpiresAt = limit
	}

	now := s.now().UTC()
	if !now.Before(sess.ExpiresAt) || now.Sub(seen) >= policy.Idle {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, key)
		return Session{}, ErrSessionInvalid
	}
	if now.Sub(seen) >= lastSeenInterval {
		if _, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_seen = ? WHERE id = ?`, formatTime(now), key); err != nil {
			return Session{}, fmt.Errorf("updating session: %w", err)
		}
	}
	return sess, nil
}

// Logout ends the session for token. Unknown tokens are ignored.
func (s *Service) Logout(ctx context.Context, token string) error {
	if !validTokenFormat(token) {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, tokenHash(token)); err != nil {
		return fmt.Errorf("ending session: %w", err)
	}
	return nil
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
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM sessions WHERE expires_at <= ? OR last_seen <= ? OR created_at <= ?`,
		formatTime(now), formatTime(now.Add(-policy.Idle)), formatTime(now.Add(-policy.Max))); err != nil {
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

// WriteSetupToken creates a new setup token and writes it to path with mode
// 0600, replacing any earlier token. It fails once setup is complete. Only
// the path should be logged, never the token.
func (s *Service) WriteSetupToken(ctx context.Context, path string) error {
	if has, err := s.HasUsers(ctx); err != nil {
		return err
	} else if has {
		return ErrSetupDone
	}
	raw := make([]byte, tokenSize)
	_, _ = rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)

	// Remove first so an existing file with a wider mode is not reused.
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("replacing setup token: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- path is inside the operator-configured data directory
	if err != nil {
		return fmt.Errorf("writing setup token: %w", err)
	}
	_, werr := f.WriteString(token + "\n")
	cerr := f.Close()
	if werr != nil || cerr != nil {
		return fmt.Errorf("writing setup token: %w", errors.Join(werr, cerr))
	}

	sum := sha256.Sum256([]byte(token))
	s.setupMu.Lock()
	s.setupHash = sum[:]
	s.setupPath = path
	s.setupMu.Unlock()
	return nil
}

// SetupRequest is the first-run setup input.
type SetupRequest struct {
	Token           string
	Username        string
	Password        []byte
	VaultPassphrase []byte
	IP              string
}

// CompleteSetup checks the setup token, initializes the vault with the
// passphrase, creates the first user as instance admin, and starts a
// session. It works once.
func (s *Service) CompleteSetup(ctx context.Context, req SetupRequest) (string, Session, error) {
	s.setupRun.Lock()
	defer s.setupRun.Unlock()

	if has, err := s.HasUsers(ctx); err != nil {
		return "", Session{}, err
	} else if has {
		return "", Session{}, ErrSetupDone
	}
	if !s.checkSetupToken(req.Token) {
		return "", Session{}, ErrInvalidSetupCode
	}
	if !usernamePattern.MatchString(req.Username) {
		return "", Session{}, ErrInvalidUsername
	}
	if err := checkPassword(req.Password); err != nil {
		return "", Session{}, err
	}

	if err := s.vaultSetup(ctx, req.VaultPassphrase); err != nil {
		return "", Session{}, fmt.Errorf("initializing vault: %w", err)
	}
	user, err := s.createUser(ctx, NewUser{Username: req.Username, Password: req.Password, InstanceAdmin: true}, true)
	if err != nil {
		return "", Session{}, err
	}

	s.setupMu.Lock()
	path := s.setupPath
	s.setupHash, s.setupPath = nil, ""
	s.setupMu.Unlock()
	// Setup is complete either way: a file left behind is useless now that a
	// user exists, and the server removes it at the next start.
	if path != "" {
		_ = os.Remove(path)
	}
	return s.startSession(ctx, user, req.IP)
}

func (s *Service) checkSetupToken(token string) bool {
	sum := sha256.Sum256([]byte(token))
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	return s.setupHash != nil && subtle.ConstantTimeCompare(sum[:], s.setupHash) == 1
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
