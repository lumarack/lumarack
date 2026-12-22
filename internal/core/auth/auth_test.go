package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

// testCost keeps Argon2id fast; the floor is lowered to match.
var testCost = hashCost{Time: 1, MemoryKiB: 64, Threads: 1}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fakeVault struct {
	mu         sync.Mutex
	passphrase []byte
	err        error
}

func (v *fakeVault) setup(_ context.Context, passphrase []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.err != nil {
		return v.err
	}
	v.passphrase = bytes.Clone(passphrase)
	return nil
}

type env struct {
	s     *Service
	db    *store.DB
	clock *clock
	vault *fakeVault
	dir   string
}

func newEnv(t *testing.T) env {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(dir, "test.db")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	c := &clock{t: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	v := &fakeVault{}
	s := New(db.DB, v.setup, audit.New(db.DB))
	s.cost, s.floor, s.now = testCost, testCost, c.now
	return env{s: s, db: db, clock: c, vault: v, dir: dir}
}

var pw = []byte("a long enough password")

func mustUser(t *testing.T, e env, name string, admin bool) User {
	t.Helper()
	u, err := e.s.CreateUser(t.Context(), NewUser{Username: name, Password: pw, InstanceAdmin: admin})
	if err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	return u
}

func TestCreateUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	u := mustUser(t, e, "alice", false)
	if u.ID == "" || u.Username != "alice" || u.InstanceAdmin {
		t.Fatalf("user = %+v", u)
	}

	var stored string
	if err := e.db.QueryRowContext(ctx, "SELECT password_hash FROM users WHERE id = ?", u.ID).Scan(&stored); err != nil {
		t.Fatalf("read hash: %v", err)
	}
	if !strings.HasPrefix(stored, "$argon2id$") || strings.Contains(stored, string(pw)) {
		t.Fatalf("stored hash = %q", stored)
	}

	tests := map[string]struct {
		u    NewUser
		want error
	}{
		"taken (case-insensitive)": {NewUser{Username: "ALICE", Password: pw}, ErrUsernameTaken},
		"empty username":           {NewUser{Username: "", Password: pw}, ErrInvalidUsername},
		"space in username":        {NewUser{Username: "a b", Password: pw}, ErrInvalidUsername},
		"long username":            {NewUser{Username: strings.Repeat("a", 65), Password: pw}, ErrInvalidUsername},
		"unicode username":         {NewUser{Username: "ålice", Password: pw}, ErrInvalidUsername},
		"short password":           {NewUser{Username: "bob", Password: []byte("short")}, ErrWeakPassword},
		"long password":            {NewUser{Username: "bob", Password: bytes.Repeat([]byte("x"), MaxPasswordLen+1)}, ErrPasswordTooLong},
	}
	for name, tc := range tests {
		if _, err := e.s.CreateUser(ctx, tc.u); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}

	got, err := e.s.User(ctx, u.ID)
	if err != nil || got != u {
		t.Fatalf("User = %+v, %v", got, err)
	}
	if _, err := e.s.User(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing user: %v", err)
	}
}

func TestLogin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	u := mustUser(t, e, "alice", true)

	token, sess, err := e.s.Login(ctx, "Alice", pw, "10.0.0.5")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if sess.User != u || !sess.ExpiresAt.Equal(e.clock.now().Add(DefaultSessionPolicy.Max)) {
		t.Fatalf("session = %+v", sess)
	}

	// Only the SHA-256 of the token is stored.
	var storedID string
	if err := e.db.QueryRowContext(ctx, "SELECT id FROM sessions").Scan(&storedID); err != nil {
		t.Fatalf("read session: %v", err)
	}
	sum := sha256.Sum256([]byte(token))
	if storedID != hex.EncodeToString(sum[:]) || strings.Contains(storedID, token) {
		t.Fatalf("stored session id = %q, want the token's hash", storedID)
	}

	for name, attempt := range map[string]struct {
		user string
		pass []byte
	}{
		"wrong password":   {"alice", []byte("not the password")},
		"unknown user":     {"mallory", pw},
		"invalid username": {"al ice", pw},
		"empty password":   {"alice", nil},
		"huge password":    {"alice", bytes.Repeat([]byte("x"), MaxPasswordLen+1)},
	} {
		if _, _, err := e.s.Login(ctx, attempt.user, attempt.pass, ""); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%s: err = %v, want ErrInvalidCredentials", name, err)
		}
	}

	// A user with an empty or corrupt hash can never log in.
	if _, err := e.db.ExecContext(ctx, "UPDATE users SET password_hash = '' WHERE id = ?", u.ID); err != nil {
		t.Fatalf("clear hash: %v", err)
	}
	if _, _, err := e.s.Login(ctx, "alice", pw, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("empty hash: err = %v, want ErrInvalidCredentials", err)
	}
}

func TestAuthenticate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	mustUser(t, e, "alice", false)

	login := func() string {
		t.Helper()
		token, _, err := e.s.Login(ctx, "alice", pw, "")
		if err != nil {
			t.Fatalf("login: %v", err)
		}
		return token
	}

	token := login()
	if sess, err := e.s.Authenticate(ctx, token); err != nil || sess.User.Username != "alice" {
		t.Fatalf("authenticate = %+v, %v", sess, err)
	}

	// Activity keeps the session alive past one idle period...
	for range 3 {
		e.clock.advance(DefaultSessionPolicy.Idle - time.Minute)
		if _, err := e.s.Authenticate(ctx, token); err != nil {
			t.Fatalf("active session expired: %v", err)
		}
	}
	// ...but not past the absolute maximum.
	e.clock.advance(DefaultSessionPolicy.Max)
	if _, err := e.s.Authenticate(ctx, token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("past max: err = %v, want ErrSessionInvalid", err)
	}

	// Idle expiry.
	token = login()
	e.clock.advance(DefaultSessionPolicy.Idle)
	if _, err := e.s.Authenticate(ctx, token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("idle: err = %v, want ErrSessionInvalid", err)
	}

	// Malformed and unknown tokens.
	for _, bad := range []string{"", "x", strings.Repeat("A", 43), token + "A", "../../etc"} {
		if _, err := e.s.Authenticate(ctx, bad); !errors.Is(err, ErrSessionInvalid) {
			t.Errorf("token %q: err = %v", bad, err)
		}
	}

	// Expired sessions are deleted.
	var n int
	if err := e.db.QueryRowContext(ctx, "SELECT count(*) FROM sessions").Scan(&n); err != nil || n != 0 {
		t.Fatalf("sessions left = %d, %v; want 0", n, err)
	}
}

// Check reads a session without marking it active: checks alone do not
// keep an idle session alive, and Authenticate still does.
func TestCheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	mustUser(t, e, "alice", false)
	token, _, err := e.s.Login(ctx, "alice", pw, "")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	e.clock.advance(DefaultSessionPolicy.Idle - time.Minute)
	if sess, err := e.s.Check(ctx, token); err != nil || sess.User.Username != "alice" {
		t.Fatalf("check = %+v, %v", sess, err)
	}
	e.clock.advance(time.Minute)
	if _, err := e.s.Check(ctx, token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("idle after checks only: err = %v, want ErrSessionInvalid", err)
	}

	token, _, err = e.s.Login(ctx, "alice", pw, "")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	e.clock.advance(DefaultSessionPolicy.Idle - time.Minute)
	if _, err := e.s.Authenticate(ctx, token); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	e.clock.advance(DefaultSessionPolicy.Idle - time.Minute)
	if _, err := e.s.Check(ctx, token); err != nil {
		t.Fatalf("check after activity: %v", err)
	}
	if _, err := e.s.Check(ctx, "x"); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("malformed token: %v", err)
	}
}

func TestLogoutAndPasswordChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	u := mustUser(t, e, "alice", false)
	mustUser(t, e, "bob", false)

	a1, _, _ := e.s.Login(ctx, "alice", pw, "")
	a2, _, _ := e.s.Login(ctx, "alice", pw, "")
	b1, _, _ := e.s.Login(ctx, "bob", pw, "")

	if err := e.s.Logout(ctx, a1, "192.0.2.1"); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if _, err := e.s.Authenticate(ctx, a1); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("after logout: %v", err)
	}
	if err := e.s.Logout(ctx, "garbage", "192.0.2.1"); err != nil {
		t.Fatalf("logout of garbage token: %v", err)
	}

	newPW := []byte("another long password")
	if err := e.s.SetPassword(ctx, u.ID, newPW); err != nil {
		t.Fatalf("set password: %v", err)
	}
	if _, err := e.s.Authenticate(ctx, a2); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("password change kept session: %v", err)
	}
	if _, err := e.s.Authenticate(ctx, b1); err != nil {
		t.Fatalf("other user's session ended: %v", err)
	}
	if _, _, err := e.s.Login(ctx, "alice", pw, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old password still works: %v", err)
	}
	if _, _, err := e.s.Login(ctx, "alice", newPW, ""); err != nil {
		t.Fatalf("new password: %v", err)
	}
	if err := e.s.SetPassword(ctx, "missing", newPW); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing user: %v", err)
	}
	if err := e.s.SetPassword(ctx, u.ID, []byte("short")); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("weak password: %v", err)
	}
}

func TestSessionPolicy(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	if want := (SessionPolicy{Idle: time.Hour, Max: 12 * time.Hour}); DefaultSessionPolicy != want {
		t.Fatalf("DefaultSessionPolicy = %+v, want %+v", DefaultSessionPolicy, want)
	}
	if p, err := e.s.SessionPolicy(ctx); err != nil || p != DefaultSessionPolicy {
		t.Fatalf("default policy = %+v, %v", p, err)
	}
	for _, p := range SessionPolicyPresets {
		if err := e.s.SetSessionPolicy(ctx, "admin", p); err != nil {
			t.Fatalf("preset %+v: %v", p, err)
		}
		if got, _ := e.s.SessionPolicy(ctx); got != p {
			t.Fatalf("stored %+v, read %+v", p, got)
		}
	}
	for _, bad := range []SessionPolicy{
		{Idle: time.Minute, Max: time.Hour},
		{Idle: 25 * time.Hour, Max: 48 * time.Hour},
		{Idle: time.Hour, Max: 31 * 24 * time.Hour},
		{Idle: 2 * time.Hour, Max: time.Hour},
		{},
	} {
		if err := e.s.SetSessionPolicy(ctx, "admin", bad); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("policy %+v: err = %v, want ErrInvalidPolicy", bad, err)
		}
	}

	// A stored policy outside the bounds falls back to the default.
	if _, err := e.db.ExecContext(ctx, `UPDATE instance_settings SET value = '{"idle_seconds":1,"max_seconds":1}'`); err != nil {
		t.Fatalf("corrupt policy: %v", err)
	}
	if p, _ := e.s.SessionPolicy(ctx); p != DefaultSessionPolicy {
		t.Fatalf("corrupt policy read as %+v", p)
	}

	// A stricter policy applies to existing sessions.
	if err := e.s.SetSessionPolicy(ctx, "admin", DefaultSessionPolicy); err != nil {
		t.Fatalf("reset: %v", err)
	}
	mustUser(t, e, "alice", false)
	token, _, _ := e.s.Login(ctx, "alice", pw, "")
	if err := e.s.SetSessionPolicy(ctx, "admin", SessionPolicy{Idle: 30 * time.Minute, Max: 1 * time.Hour}); err != nil {
		t.Fatalf("tighten: %v", err)
	}
	e.clock.advance(20 * time.Minute)
	if _, err := e.s.Authenticate(ctx, token); err != nil {
		t.Fatalf("within new limits: %v", err)
	}
	e.clock.advance(20 * time.Minute)
	if _, err := e.s.Authenticate(ctx, token); err != nil {
		t.Fatalf("within new limits after activity: %v", err)
	}
	e.clock.advance(25 * time.Minute)
	if _, err := e.s.Authenticate(ctx, token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("past the new maximum: %v", err)
	}
}

func issueToken(t *testing.T, s *Service) string {
	t.Helper()
	token, _, err := s.IssueSetupToken(t.Context())
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	return token
}

func setupReq(token, username string) SetupRequest {
	return SetupRequest{Token: token, SetupInput: SetupInput{
		Username: username, Password: pw, VaultPassphrase: []byte("vault passphrase!")}}
}

func TestSetup(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	token, expires, err := e.s.IssueSetupToken(ctx)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	if want := e.clock.now().Add(time.Hour); !expires.Equal(want) {
		t.Fatalf("expires = %v, want %v", expires, want)
	}
	if raw, err := base64.RawURLEncoding.DecodeString(token); err != nil || len(raw) != 32 {
		t.Fatalf("token is not 256 random bits: %d bytes, %v", len(raw), err)
	}
	req := setupReq(token, "admin")

	bad := req
	bad.Token = "wrong"
	if _, _, err := e.s.CompleteSetup(ctx, bad); !errors.Is(err, ErrInvalidSetupCode) {
		t.Fatalf("wrong token: %v", err)
	}
	bad = req
	bad.Username = "bad name"
	if _, _, err := e.s.CompleteSetup(ctx, bad); !errors.Is(err, ErrInvalidUsername) {
		t.Fatalf("bad username: %v", err)
	}
	bad = req
	bad.Password = []byte("short")
	if _, _, err := e.s.CompleteSetup(ctx, bad); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("weak password: %v", err)
	}
	if e.vault.passphrase != nil {
		t.Fatal("vault initialized before input was valid")
	}

	// Rejected input did not use up the token.
	sessToken, sess, err := e.s.CompleteSetup(ctx, req)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if !sess.User.InstanceAdmin || sess.User.Username != "admin" {
		t.Fatalf("setup user = %+v", sess.User)
	}
	if string(e.vault.passphrase) != "vault passphrase!" {
		t.Fatal("vault not initialized with the passphrase")
	}
	if _, err := e.s.Authenticate(ctx, sessToken); err != nil {
		t.Fatalf("setup session: %v", err)
	}
	if e.s.setupHash != nil {
		t.Fatal("setup token still held after completion")
	}
	var recorded string
	if err := e.db.QueryRowContext(ctx, `SELECT json_extract(value, '$.user_id') FROM instance_settings WHERE key = ?`,
		setupCompleteKey).Scan(&recorded); err != nil || recorded != sess.User.ID {
		t.Fatalf("setup completion recorded for %q, %v; want %q", recorded, err, sess.User.ID)
	}

	// The same token, a second time.
	if _, _, err := e.s.CompleteSetup(ctx, req); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("reused token: %v", err)
	}
	if _, _, err := e.s.IssueSetupToken(ctx); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("token after setup: %v", err)
	}
	if _, err := e.s.Setup(ctx, req.SetupInput); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("local setup after setup: %v", err)
	}

	// A fresh service on the same database (a restart) sees setup as done.
	fresh := New(e.db.DB, e.vault.setup, audit.New(e.db.DB))
	if done, err := fresh.SetupComplete(ctx); err != nil || !done {
		t.Fatalf("after restart: done = %v, %v", done, err)
	}
}

func TestSetupTokenExpires(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	req := setupReq(issueToken(t, e.s), "admin")

	e.clock.advance(time.Hour)
	if _, _, err := e.s.CompleteSetup(t.Context(), req); !errors.Is(err, ErrInvalidSetupCode) {
		t.Fatalf("expired token: %v", err)
	}
	if has, _ := e.s.HasUsers(t.Context()); has {
		t.Fatal("user created with an expired token")
	}
}

func TestSetupTokenReplaced(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	old := issueToken(t, e.s)
	current := issueToken(t, e.s)
	if old == current {
		t.Fatal("two tokens are equal")
	}
	if _, _, err := e.s.CompleteSetup(t.Context(), setupReq(old, "admin")); !errors.Is(err, ErrInvalidSetupCode) {
		t.Fatalf("replaced token: %v", err)
	}
	if _, _, err := e.s.CompleteSetup(t.Context(), setupReq(current, "admin")); err != nil {
		t.Fatalf("current token: %v", err)
	}
}

func TestSetupWithoutToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if _, _, err := e.s.CompleteSetup(t.Context(), setupReq("", "admin")); !errors.Is(err, ErrInvalidSetupCode) {
		t.Fatalf("no token issued: %v", err)
	}
	user, err := e.s.Setup(t.Context(), setupReq("", "admin").SetupInput)
	if err != nil || !user.InstanceAdmin {
		t.Fatalf("local setup = %+v, %v", user, err)
	}
}

// An install from before T1.2d with a user but no completion record cannot
// get a second admin through setup.
func TestSetupDoneByExistingUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if _, err := e.s.CreateUser(t.Context(), NewUser{Username: "old", Password: pw}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := e.s.Setup(t.Context(), setupReq("", "admin").SetupInput); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("setup with a user present: %v", err)
	}
}

func TestSetupVaultFailure(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.vault.err = errors.New("boom")

	req := setupReq(issueToken(t, e.s), "admin")
	if _, _, err := e.s.CompleteSetup(ctx, req); err == nil {
		t.Fatal("setup succeeded with a failing vault")
	}
	if done, _ := e.s.SetupComplete(ctx); done {
		t.Fatal("setup complete although the vault failed")
	}

	// Retry works once the vault succeeds.
	e.vault.err = nil
	if _, _, err := e.s.CompleteSetup(ctx, req); err != nil {
		t.Fatalf("retry: %v", err)
	}
}

func TestConcurrentSetup(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	token := issueToken(t, e.s)

	const n = 4
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			_, _, errs[i] = e.s.CompleteSetup(ctx, setupReq(token, fmt.Sprintf("admin%d", i)))
		})
	}
	wg.Wait()

	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		}
	}
	var users int
	if err := e.db.QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&users); err != nil {
		t.Fatalf("count: %v", err)
	}
	if ok != 1 || users != 1 {
		t.Fatalf("%d setups succeeded, %d users exist (%v); want exactly 1", ok, users, errs)
	}
}

// Two services on one database (the server and lumarack admin setup) do not
// share the in-process lock; the database still lets only one setup win.
func TestConcurrentSetupAcrossServices(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	other := New(e.db.DB, e.vault.setup, audit.New(e.db.DB))
	other.cost, other.floor, other.now = testCost, testCost, e.clock.now

	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i, s := range []*Service{e.s, other} {
		wg.Go(func() {
			_, errs[i] = s.Setup(t.Context(), setupReq("", fmt.Sprintf("admin%d", i)).SetupInput)
		})
	}
	wg.Wait()
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("want exactly one success: %v", errs)
	}
	for _, err := range errs {
		if err != nil && !errors.Is(err, ErrSetupDone) {
			t.Fatalf("loser: %v, want ErrSetupDone", err)
		}
	}
}

func TestNoSecretsInFormattedOutput(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, e.s); got != "auth.Service" {
			t.Errorf("%s formats as %q", format, got)
		}
	}
}

// TestStoredPolicyOverflow: a stored value that would wrap a Duration into
// the valid range falls back to the default.
func TestStoredPolicyOverflow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// 9223372037 s * 1e9 wraps to a small negative number; 18446744074 s
	// wraps to about 0.3 s. Neither may be read as a valid policy.
	for _, raw := range []string{
		`{"idle_seconds":9223372037,"max_seconds":9223372037}`,
		`{"idle_seconds":18446744074,"max_seconds":18446744074}`,
		`{"idle_seconds":-1,"max_seconds":3600}`,
	} {
		if _, err := e.db.ExecContext(t.Context(),
			`INSERT INTO instance_settings (key, value) VALUES ('session_policy', ?)
			 ON CONFLICT (key) DO UPDATE SET value = excluded.value`, raw); err != nil {
			t.Fatal(err)
		}
		p, err := e.s.SessionPolicy(t.Context())
		if err != nil || p != DefaultSessionPolicy {
			t.Errorf("%s: policy %+v, err %v; want default", raw, p, err)
		}
	}
}

func auditRows(t *testing.T, e env) []string {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT action || ' ' || result || ' ' || coalesce(user_id, '-') || ' ' ||
		target || ' ' || details FROM audit_events ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestLogoutAndPolicyAreAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	u := mustUser(t, e, "alice", true)
	token, _, err := e.s.Login(ctx, "alice", pw, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.Logout(ctx, token, "192.0.2.7"); err != nil {
		t.Fatal(err)
	}
	// A second logout of the same token ends nothing and is not audited.
	if err := e.s.Logout(ctx, token, "192.0.2.7"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetSessionPolicy(ctx, u.ID, SessionPolicy{Idle: 30 * time.Minute, Max: 8 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetSessionPolicy(ctx, u.ID, SessionPolicy{}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("invalid policy: %v", err)
	}
	want := []string{
		"auth.logout success " + u.ID + " user:" + u.ID + ` {"ip":"192.0.2.7"}`,
		"instance.session_policy success " + u.ID + ` instance {"idle_seconds":1800,"max_seconds":28800}`,
		"instance.session_policy failure " + u.ID + ` instance {"idle_seconds":0,"max_seconds":0}`,
	}
	got := auditRows(t, e)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("audit events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if rep, err := audit.New(e.db.DB).Verify(ctx); err != nil || !rep.OK() {
		t.Fatalf("verify: %+v, %v", rep, err)
	}
}

// If the audit event cannot be written, the policy change rolls back.
func TestPolicyChangeRollsBackWithoutAudit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if _, err := e.db.ExecContext(ctx, `CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events
		BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetSessionPolicy(ctx, "admin", SessionPolicy{Idle: 30 * time.Minute, Max: 8 * time.Hour}); err == nil {
		t.Fatal("policy stored without an audit event")
	}
	if p, _ := e.s.SessionPolicy(ctx); p != DefaultSessionPolicy {
		t.Fatalf("policy changed to %+v", p)
	}
}

func failAudit(t *testing.T, e env) {
	t.Helper()
	if _, err := e.db.ExecContext(t.Context(), `CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events
		BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
}

// The first admin and its audit event commit together.
func TestFirstAdminIsAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	failAudit(t, e)
	if _, err := e.s.Setup(ctx, setupReq("", "root").SetupInput); err == nil {
		t.Fatal("setup completed without an audit event")
	}
	if done, _ := e.s.SetupComplete(ctx); done {
		t.Fatal("setup recorded as complete after the audit write failed")
	}
	if _, err := e.db.ExecContext(ctx, `DROP TRIGGER fail_audit`); err != nil {
		t.Fatal(err)
	}
	u, err := e.s.Setup(ctx, setupReq("", "root").SetupInput)
	if err != nil {
		t.Fatalf("retried setup: %v", err)
	}
	got := auditRows(t, e)
	want := "user.create_first_admin success - user:" + u.ID + ` {"actor":"cli","instance_admin":true}`
	if len(got) != 1 || got[0] != want {
		t.Fatalf("events %q, want %q", got, want)
	}
}

// A logout always ends the session, even when its event cannot be written.
func TestLogoutEndsSessionWithoutAudit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	mustUser(t, e, "alice", false)
	token, _, err := e.s.Login(ctx, "alice", pw, "")
	if err != nil {
		t.Fatal(err)
	}
	failAudit(t, e)
	if err := e.s.Logout(ctx, token, strings.Repeat("9", 5000)); !errors.Is(err, ErrNotAudited) {
		t.Fatalf("logout: err = %v, want ErrNotAudited", err)
	}
	if _, err := e.s.Authenticate(ctx, token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("session survived a logout: %v", err)
	}
}

// TestLogoutReplacedExpired: a session that had already expired is removed
// without an event, since nothing replaced it.
func TestLogoutReplacedExpired(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	mustUser(t, e, "alice", false)
	a1, _, _ := e.s.Login(ctx, "alice", pw, "")
	if _, err := e.db.ExecContext(ctx, `UPDATE sessions SET last_seen = ?`, formatTime(time.Unix(0, 0))); err != nil {
		t.Fatal(err)
	}
	if err := e.s.LogoutReplaced(ctx, a1, ""); err != nil {
		t.Fatal(err)
	}
	var sessions, events int
	if err := e.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM sessions),
		(SELECT COUNT(*) FROM audit_events WHERE action = ?)`, ActionLogout).Scan(&sessions, &events); err != nil {
		t.Fatal(err)
	}
	if sessions != 0 || events != 0 {
		t.Fatalf("sessions %d, events %d; want 0 and 0", sessions, events)
	}
}

// TestLogoutReplaced: a session ended by a new login is audited as a logout
// with the reason, once, and neither token nor hash is in the event.
func TestLogoutReplaced(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	mustUser(t, e, "alice", false)
	a1, _, _ := e.s.Login(ctx, "alice", pw, "")
	a2, _, _ := e.s.Login(ctx, "alice", pw, "")
	a3, _, _ := e.s.Login(ctx, "alice", pw, "")
	for _, bad := range []string{"", "x", tokenHash(a1)[:63], strings.ToUpper(tokenHash(a1)), a1, "%"} {
		if err := e.s.LogoutReplacedRef(ctx, bad, ""); err != nil {
			t.Fatalf("LogoutReplacedRef(%q): %v", bad, err)
		}
	}
	if _, err := e.s.Authenticate(ctx, a1); err != nil {
		t.Fatalf("a malformed reference ended a session: %v", err)
	}
	if err := e.s.LogoutReplacedRef(ctx, tokenHash(a1), "192.0.2.7"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.LogoutReplaced(ctx, a2, "192.0.2.7"); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{a1, a2} {
		if _, err := e.s.Authenticate(ctx, token); !errors.Is(err, ErrSessionInvalid) {
			t.Fatalf("replaced session: %v", err)
		}
	}
	if _, err := e.s.Authenticate(ctx, a3); err != nil {
		t.Fatalf("another session: %v", err)
	}
	// Unknown now: no second event.
	if err := e.s.LogoutReplacedRef(ctx, tokenHash(a1), ""); err != nil {
		t.Fatal(err)
	}
	if err := e.s.LogoutReplaced(ctx, a2, ""); err != nil {
		t.Fatal(err)
	}
	rows, err := e.db.QueryContext(ctx, `SELECT result, details FROM audit_events WHERE action = ?`, ActionLogout)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	n := 0
	for rows.Next() {
		var result, details string
		if err := rows.Scan(&result, &details); err != nil {
			t.Fatal(err)
		}
		n++
		if result != "success" || !strings.Contains(details, `"reason":"replaced_by_login"`) {
			t.Errorf("event %s %s", result, details)
		}
		for _, secret := range []string{a1, a2, tokenHash(a1), tokenHash(a2)} {
			if strings.Contains(details, secret) {
				t.Error("the event holds a session token or its hash")
			}
		}
	}
	if n != 2 {
		t.Errorf("%d logout events, want 2", n)
	}
}
