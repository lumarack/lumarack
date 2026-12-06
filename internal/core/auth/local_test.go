package auth

import (
	"errors"
	"testing"
)

func TestSetupLocal(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	if _, _, err := e.s.LocalSession(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session before setup: got %v, want ErrNotFound", err)
	}
	if _, err := e.s.LocalUser(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("local user before setup: got %v, want ErrNotFound", err)
	}
	u, err := e.s.SetupLocal(ctx, []byte("vault passphrase here"))
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if u.Username != LocalUsername || !u.InstanceAdmin {
		t.Fatalf("user = %+v", u)
	}
	if lu, err := e.s.LocalUser(ctx); err != nil || lu.ID != u.ID {
		t.Fatalf("local user = %+v, %v", lu, err)
	}
	if string(e.vault.passphrase) != "vault passphrase here" {
		t.Fatal("the vault was not set up with the passphrase")
	}
	if done, err := e.s.SetupComplete(ctx); err != nil || !done {
		t.Fatalf("setup complete = %v, %v", done, err)
	}
	if _, err := e.s.SetupLocal(ctx, []byte("vault passphrase here")); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("second setup: got %v, want ErrSetupDone", err)
	}

	var hash, details string
	if err := e.db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = ?`, u.ID).Scan(&hash); err != nil {
		t.Fatalf("read hash: %v", err)
	}
	if hash != "" {
		t.Fatalf("the local user has a password hash %q", hash)
	}
	if err := e.db.QueryRowContext(ctx, `SELECT details FROM audit_events WHERE action = ?`, ActionFirstAdmin).Scan(&details); err != nil {
		t.Fatalf("read event: %v", err)
	}
	if details != `{"actor":"desktop","instance_admin":true}` {
		t.Fatalf("event details = %s", details)
	}

	// No password logs the local user in, not even an empty one.
	for _, p := range [][]byte{nil, {}, pw, []byte("vault passphrase here")} {
		if _, _, err := e.s.Login(ctx, LocalUsername, p, ""); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("login with %q: got %v, want ErrInvalidCredentials", p, err)
		}
	}

	token, sess, err := e.s.LocalSession(ctx)
	if err != nil {
		t.Fatalf("local session: %v", err)
	}
	if sess.User.ID != u.ID || !sess.User.InstanceAdmin {
		t.Fatalf("session = %+v", sess)
	}
	if got, err := e.s.Authenticate(ctx, token); err != nil || got.User.ID != u.ID {
		t.Fatalf("authenticate: %+v, %v", got, err)
	}
}

func TestSetupLocalVaultFailure(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.vault.err = errors.New("weak passphrase")
	if _, err := e.s.SetupLocal(ctx, []byte("short")); err == nil {
		t.Fatal("setup succeeded with a failing vault")
	}
	if has, _ := e.s.HasUsers(ctx); has {
		t.Fatal("a user was created after the vault failed")
	}
	e.vault.err = nil
	if _, err := e.s.SetupLocal(ctx, []byte("vault passphrase here")); err != nil {
		t.Fatalf("retry: %v", err)
	}
}

func TestLocalSessionRefusesPasswordAccounts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	// A server database whose admin happens to be called "local" never
	// gets a passwordless session.
	mustUser(t, e, LocalUsername, true)
	if _, _, err := e.s.LocalSession(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
	if _, err := e.s.LocalUser(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("local user: got %v, want ErrNotFound", err)
	}
}

func TestLocalUserMustBeInstanceAdmin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	u, err := e.s.SetupLocal(ctx, []byte("vault passphrase here"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(ctx, `UPDATE users SET instance_admin = 0 WHERE id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.LocalUser(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("local user without admin: got %v, want ErrNotFound", err)
	}
	if _, _, err := e.s.LocalSession(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session without admin: got %v, want ErrNotFound", err)
	}
}
