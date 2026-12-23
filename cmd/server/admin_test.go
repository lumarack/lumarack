package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

const (
	cliPassword   = "a long enough password" // #nosec G101 -- test password
	cliPassphrase = "vault passphrase!"      // #nosec G101 -- test passphrase
)

// fakeConsole answers prompts from fixed input.
type fakeConsole struct {
	tty     bool
	lines   []string
	secrets []string
}

func (c *fakeConsole) IsTerminal() bool { return c.tty }

func (c *fakeConsole) ReadLine(string) (string, error) {
	if len(c.lines) == 0 {
		return "", io.EOF
	}
	l := c.lines[0]
	c.lines = c.lines[1:]
	return l, nil
}

func (c *fakeConsole) ReadSecret(string) ([]byte, error) {
	if len(c.secrets) == 0 {
		return nil, io.EOF
	}
	s := c.secrets[0]
	c.secrets = c.secrets[1:]
	return []byte(s), nil
}

func setupConsole(username, password, passphrase string) *fakeConsole {
	return &fakeConsole{tty: true, lines: []string{username},
		secrets: []string{password, password, passphrase, passphrase}}
}

func runAdmin(t *testing.T, c console, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = adminCommand(t.Context(), args, adminIO{console: c, stdout: &out, stderr: &errOut})
	return code, out.String(), errOut.String()
}

// openData opens the database in dir the way the server does.
func openData(t *testing.T, dir string) (*store.DB, *auth.Service) {
	t.Helper()
	db, err := openStore(t.Context(), dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, auth.New(db.DB, vault.New(db.DB).SetupWithPassphrase, audit.New(db.DB))
}

func auditEvents(t *testing.T, db *store.DB, action string) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(),
		`SELECT result || ' ' || target || ' ' || details FROM audit_events WHERE action = ? ORDER BY seq`, action)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		got = append(got, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestAdminSetup(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "data")
	code, stdout, stderr := runAdmin(t, setupConsole("admin", cliPassword, cliPassphrase), "setup", "--data-dir", dir)
	if code != exitOK || !strings.Contains(stdout, `admin "admin" created in `+filepath.Join(dir, dbFileName)) {
		t.Fatalf("setup: %d %q %q", code, stdout, stderr)
	}
	for _, secret := range []string{cliPassword, cliPassphrase} {
		if strings.Contains(stdout+stderr, secret) {
			t.Fatal("secret in the command's output")
		}
	}
	if info, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("data directory mode %04o", info.Mode().Perm())
	}

	code, _, stderr = runAdmin(t, setupConsole("other", cliPassword, cliPassphrase), "setup", "--data-dir", dir)
	if code != exitFailed || !strings.Contains(stderr, "already complete") {
		t.Fatalf("second setup: %d %q", code, stderr)
	}

	db, users := openData(t, dir)
	ctx := t.Context()
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE instance_admin = 1`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("admins = %d, %v", n, err)
	}
	if _, sess, err := users.Login(ctx, "admin", []byte(cliPassword), "127.0.0.1"); err != nil || sess.User.PasswordChangeRequired {
		t.Fatalf("login: %+v, %v", sess, err)
	}
	if err := vault.New(db.DB).UnsealWithPassphrase(ctx, []byte(cliPassphrase)); err != nil {
		t.Fatalf("unseal with the passphrase set by the CLI: %v", err)
	}
	got := auditEvents(t, db, auth.ActionFirstAdmin)
	if len(got) != 1 || !strings.HasSuffix(got[0], `{"actor":"cli","instance_admin":true}`) {
		t.Fatalf("first-admin events %q", got)
	}
}

func TestAdminSetupRefusals(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		console *fakeConsole
		args    []string
		code    int
		stderr  string
	}{
		{"not a terminal", &fakeConsole{lines: []string{"admin"}, secrets: []string{cliPassword, cliPassword, cliPassphrase, cliPassphrase}},
			nil, exitFailed, "terminal only"},
		{"passwords differ", &fakeConsole{tty: true, lines: []string{"admin"},
			secrets: []string{cliPassword, cliPassword + "x", cliPassphrase, cliPassphrase}}, nil, exitFailed, "do not match"},
		{"passphrases differ", &fakeConsole{tty: true, lines: []string{"admin"},
			secrets: []string{cliPassword, cliPassword, cliPassphrase, cliPassphrase + "x"}}, nil, exitFailed, "do not match"},
		{"weak password", setupConsole("admin", "short", cliPassphrase), nil, exitFailed, "admin password must be"},
		{"weak passphrase", setupConsole("admin", cliPassword, "short"), nil, exitFailed, "vault passphrase must be"},
		{"invalid username", setupConsole("bad name", cliPassword, cliPassphrase), nil, exitFailed, "username must be"},
		{"input ends", &fakeConsole{tty: true, lines: []string{"admin"}}, nil, exitFailed, "reading admin password"},
		{"extra argument", setupConsole("admin", cliPassword, cliPassphrase), []string{"admin"}, exitUsage, "unexpected"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), "data")
			args := append([]string{"setup", "--data-dir", dir}, tt.args...)
			code, stdout, stderr := runAdmin(t, tt.console, args...)
			if code != tt.code || !strings.Contains(stderr, tt.stderr) {
				t.Fatalf("got %d %q, want %d %q", code, stderr, tt.code, tt.stderr)
			}
			if strings.Contains(stdout+stderr, cliPassword) || strings.Contains(stdout+stderr, cliPassphrase) {
				t.Fatal("secret in the command's output")
			}
			if tt.code == exitUsage || tt.name == "not a terminal" {
				if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("data directory created before refusing: %v", err)
				}
				return
			}
			_, users := openData(t, dir)
			if done, err := users.SetupComplete(t.Context()); err != nil || done {
				t.Fatalf("setup complete after a refusal: %v, %v", done, err)
			}
		})
	}
}

// Web setup in a running server and CLI setup in another process cannot
// both succeed (T1.6, T5).
func TestAdminSetupRacesWebSetup(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	db, server := openData(t, dir)
	ctx := t.Context()
	token, _, err := server.IssueSetupToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var (
		wg      sync.WaitGroup
		webErr  error
		cliCode int
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _, webErr = server.CompleteSetup(ctx, auth.SetupRequest{Token: token, IP: "127.0.0.1",
			SetupInput: auth.SetupInput{Username: "web", Password: []byte(cliPassword), VaultPassphrase: []byte("web passphrase!!")}})
	}()
	go func() {
		defer wg.Done()
		var out bytes.Buffer
		cliCode = adminCommand(ctx, []string{"setup", "--data-dir", dir},
			adminIO{console: setupConsole("cli", cliPassword, cliPassphrase), stdout: &out, stderr: &out})
	}()
	wg.Wait()
	if (webErr == nil) == (cliCode == exitOK) {
		t.Fatalf("web setup err %v, CLI exit %d: want exactly one success", webErr, cliCode)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("users = %d, %v", n, err)
	}
}

// otpFrom returns the indented one-time password line of the reset banner.
func otpFrom(t *testing.T, stdout string) string {
	t.Helper()
	for _, line := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(line, "    ") {
			return strings.TrimSpace(line)
		}
	}
	t.Fatalf("no one-time password in %q", stdout)
	return ""
}

func TestAdminResetPassword(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	db, users := openData(t, dir) // stays open, like a running server
	ctx := t.Context()
	if _, err := users.Setup(ctx, auth.SetupInput{Username: "admin", Password: []byte(cliPassword),
		VaultPassphrase: []byte(cliPassphrase)}); err != nil {
		t.Fatal(err)
	}
	before, _, err := users.Login(ctx, "admin", []byte(cliPassword), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	// Flags may follow the username.
	code, stdout, stderr := runAdmin(t, &fakeConsole{}, "reset-password", "admin", "--data-dir", dir)
	if code != exitOK {
		t.Fatalf("reset: %d %q", code, stderr)
	}
	otp := otpFrom(t, stdout)
	if !strings.Contains(stderr, "not a terminal") || !strings.Contains(stderr, dbFileName) {
		t.Fatalf("no redirect warning or database path: %q", stderr)
	}
	if len(otp) != 39 || strings.Contains(stderr, otp) {
		t.Fatalf("one-time password %q, stderr %q", otp, stderr)
	}

	if _, err := users.Authenticate(ctx, before); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatalf("session from before the reset: %v", err)
	}
	if _, _, err := users.Login(ctx, "admin", []byte(cliPassword), "127.0.0.1"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("old password: %v", err)
	}
	token, sess, err := users.Login(ctx, "admin", []byte(otp), "127.0.0.1")
	if err != nil || !sess.User.PasswordChangeRequired {
		t.Fatalf("one-time login: %+v, %v", sess, err)
	}
	const newPW = "the admin's new password" // #nosec G101 -- test password
	if _, _, err := users.ChangePassword(ctx, sess.User.ID, refOf(token), []byte(otp), []byte(newPW), "127.0.0.1"); err != nil {
		t.Fatalf("change: %v", err)
	}
	if _, _, err := users.Login(ctx, "admin", []byte(otp), "127.0.0.1"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("one-time password after the change: %v", err)
	}
	got := auditEvents(t, db, auth.ActionPasswordReset)
	if len(got) != 1 || got[0] != "success user:"+sess.User.ID+` {"actor":"cli"}` {
		t.Fatalf("reset events %q", got)
	}
}

func TestAdminResetPasswordRefusals(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	db, users := openData(t, dir)
	if _, err := users.Setup(t.Context(), auth.SetupInput{Username: "admin", Password: []byte(cliPassword),
		VaultPassphrase: []byte(cliPassphrase)}); err != nil {
		t.Fatal(err)
	}
	empty := privateDir(t)
	tests := []struct {
		name   string
		args   []string
		code   int
		stderr string
	}{
		{"unknown user", []string{"--data-dir", dir, "nobody"}, exitFailed, `no user named "nobody"`},
		{"invalid username", []string{"--data-dir", dir, "bad name"}, exitFailed, "username must be"},
		{"no database", []string{"--data-dir", empty, "admin"}, exitFailed, "no database"},
		{"no username", []string{"--data-dir", dir}, exitUsage, "usage"},
		{"two usernames", []string{"--data-dir", dir, "admin", "root"}, exitUsage, "usage"},
	}
	for _, tt := range tests {
		code, stdout, stderr := runAdmin(t, &fakeConsole{}, append([]string{"reset-password"}, tt.args...)...)
		if code != tt.code || stdout != "" || !strings.Contains(stderr, tt.stderr) {
			t.Fatalf("%s: got %d %q %q, want %d %q", tt.name, code, stdout, stderr, tt.code, tt.stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(empty, dbFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reset created a database: %v", err)
	}
	got := auditEvents(t, db, auth.ActionPasswordReset)
	want := []string{`failure user {"actor":"cli","reason":"not_found"}`,
		`failure user {"actor":"cli","reason":"invalid_username"}`}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("reset events %q, want %q", got, want)
	}
}

// A database locked by another process fails with a clear message.
func TestAdminResetPasswordBusy(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	db, users := openData(t, dir)
	ctx := t.Context()
	if _, err := users.Setup(ctx, auth.SetupInput{Username: "admin", Password: []byte(cliPassword),
		VaultPassphrase: []byte(cliPassphrase)}); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil) // immediate: holds the write lock
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE users SET username = username`); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runAdmin(t, &fakeConsole{}, "reset-password", "--data-dir", dir, "admin")
	if code != exitFailed || stdout != "" || !strings.Contains(stderr, "database is busy") {
		t.Fatalf("got %d %q %q", code, stdout, stderr)
	}
}

// Both commands refuse a data directory or database other users can read.
func TestAdminRefusesWidePermissions(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}
	dir := privateDir(t)
	_, users := openData(t, dir)
	if _, err := users.Setup(context.Background(), auth.SetupInput{Username: "admin", Password: []byte(cliPassword),
		VaultPassphrase: []byte(cliPassphrase)}); err != nil {
		t.Fatal(err)
	}
	fresh := privateDir(t)
	for _, tc := range []struct {
		path string
		mode os.FileMode
		args []string
	}{
		{dir, 0o750, []string{"reset-password", "--data-dir", dir, "admin"}},
		{filepath.Join(dir, dbFileName), 0o644, []string{"reset-password", "--data-dir", dir, "admin"}},
		{fresh, 0o755, []string{"setup", "--data-dir", fresh}},
	} {
		if err := os.Chmod(tc.path, tc.mode); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := runAdmin(t, setupConsole("admin", cliPassword, cliPassphrase), tc.args...)
		if code != exitFailed || stdout != "" || !strings.Contains(stderr, "accessible to other users") {
			t.Fatalf("%s %04o: got %d %q %q", tc.path, tc.mode, code, stdout, stderr)
		}
		restore := os.FileMode(0o700)
		if tc.path != dir && tc.path != fresh {
			restore = 0o600
		}
		if err := os.Chmod(tc.path, restore); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(fresh, dbFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("setup created a database in a wide directory: %v", err)
	}
}

func TestAdminCommandUsage(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{nil, {"unknown"}, {"setup", "--bogus"}} {
		if code, _, stderr := runAdmin(t, &fakeConsole{}, args...); code != exitUsage || !strings.Contains(stderr, "usage") {
			t.Fatalf("%v: %d %q", args, code, stderr)
		}
	}
	if code, stdout, _ := runAdmin(t, &fakeConsole{}, "help"); code != exitOK || !strings.Contains(stdout, "reset-password") {
		t.Fatalf("help: %d %q", code, stdout)
	}
}

// privateDir returns a temporary data directory with the mode the commands
// require (t.TempDir is 0755 under a usual umask).
func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory needs the execute bit
		t.Fatal(err)
	}
	return dir
}

func TestAdminResetTOTP(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	db, users := openData(t, dir) // stays open, like a running server
	ctx := t.Context()
	admin, err := users.Setup(ctx, auth.SetupInput{Username: "admin", Password: []byte(cliPassword),
		VaultPassphrase: []byte(cliPassphrase)})
	if err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runAdmin(t, &fakeConsole{}, "reset-totp", "admin", "--data-dir", dir); code != exitFailed ||
		!strings.Contains(stderr, "no two-factor login") {
		t.Fatalf("not enrolled: %d %q", code, stderr)
	}
	for _, q := range []string{
		`INSERT INTO secrets (id, ciphertext, nonce, created_at) VALUES ('totp', x'00', zeroblob(12), 't')`,
		`UPDATE users SET totp_secret_ref = 'totp'`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	code, stdout, stderr := runAdmin(t, &fakeConsole{}, "reset-totp", "admin", "--data-dir", dir)
	if code != exitOK || !strings.Contains(stdout, "removed") {
		t.Fatalf("reset: %d %q", code, stderr)
	}
	if u, err := users.User(ctx, admin.ID); err != nil || u.TOTPEnabled {
		t.Fatalf("still enrolled: %v", err)
	}
	events := auditEvents(t, db, auth.ActionTOTPReset)
	if len(events) != 2 || !strings.Contains(events[1], `"actor":"cli"`) {
		t.Errorf("events %v", events)
	}
	if code, _, _ := runAdmin(t, &fakeConsole{}, "reset-totp", "nobody", "--data-dir", dir); code != exitFailed {
		t.Errorf("unknown user: %d", code)
	}
	if code, _, _ := runAdmin(t, &fakeConsole{}, "reset-totp", "--data-dir", dir); code != exitUsage {
		t.Errorf("no user: %d", code)
	}
}

// refOf names a session as the API does: the SHA-256 of its token.
func refOf(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
