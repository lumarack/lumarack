package auth

import (
	"errors"
	"strings"
	"testing"
)

func TestResetPassword(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	u := mustUser(t, e, "alice", true)
	mustUser(t, e, "bob", false)
	a1, _, _ := e.s.Login(ctx, "alice", pw, "")
	b1, _, _ := e.s.Login(ctx, "bob", pw, "")

	otp, got, err := e.s.ResetPassword(ctx, "ALICE")
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	if got.ID != u.ID || !got.InstanceAdmin || !got.PasswordChangeRequired {
		t.Fatalf("reset returned %+v", got)
	}
	if len(otp) != 39 || strings.Trim(otp, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
		t.Fatalf("one-time password %q is not 39 base32 characters", otp)
	}
	if again, _, _ := e.s.ResetPassword(ctx, "alice"); again == otp {
		t.Fatal("two resets gave the same password")
	}
	otp, _, err = e.s.ResetPassword(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Authenticate(ctx, a1); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("session survived the reset: %v", err)
	}
	if _, err := e.s.Authenticate(ctx, b1); err != nil {
		t.Fatalf("other user's session ended: %v", err)
	}
	if _, _, err := e.s.Login(ctx, "alice", pw, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old password still works: %v", err)
	}
	tok, sess, err := e.s.Login(ctx, "alice", []byte(otp), "192.0.2.1")
	if err != nil || !sess.User.PasswordChangeRequired {
		t.Fatalf("login with one-time password: %+v, %v", sess, err)
	}
	if s, err := e.s.Authenticate(ctx, tok); err != nil || !s.User.PasswordChangeRequired {
		t.Fatalf("authenticate: %+v, %v", s, err)
	}

	rows := auditRows(t, e)
	want := "user.password_reset success - user:" + u.ID + ` {"actor":"cli"}`
	if len(rows) != 3 || rows[2] != want {
		t.Fatalf("events %q, want three ending in %q", rows, want)
	}
	for _, r := range rows {
		if strings.Contains(r, otp) {
			t.Fatal("one-time password in the audit log")
		}
	}
}

func TestResetPasswordRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if _, _, err := e.s.ResetPassword(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown user: %v", err)
	}
	if _, _, err := e.s.ResetPassword(ctx, "bad name"); !errors.Is(err, ErrInvalidUsername) {
		t.Fatalf("invalid username: %v", err)
	}
	got := auditRows(t, e)
	want := []string{
		`user.password_reset failure - user {"actor":"cli","reason":"not_found"}`,
		`user.password_reset failure - user {"actor":"cli","reason":"invalid_username"}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events %q, want %q", got, want)
	}

	// Without the audit log nothing changes, and the error says so.
	u := mustUser(t, e, "alice", false)
	failAudit(t, e)
	if _, _, err := e.s.ResetPassword(ctx, "alice"); err == nil {
		t.Fatal("reset without an audit event")
	}
	if _, _, err := e.s.ResetPassword(ctx, "ghost"); !errors.Is(err, ErrNotFound) || !errors.Is(err, ErrNotAudited) {
		t.Fatalf("unaudited refusal: %v", err)
	}
	if _, _, err := e.s.Login(ctx, "alice", pw, ""); err != nil {
		t.Fatalf("password changed by a reset that was not audited: %v", err)
	}
	if got, _ := e.s.User(ctx, u.ID); got.PasswordChangeRequired {
		t.Fatal("change required after a reset that was not audited")
	}
}

func TestChangePasswordAfterReset(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	u := mustUser(t, e, "alice", false)
	otp, _, err := e.s.ResetPassword(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	restricted, _, _ := e.s.Login(ctx, "alice", []byte(otp), "")
	other, _, _ := e.s.Login(ctx, "alice", []byte(otp), "")
	next := []byte("my own new password")

	tests := []struct {
		name          string
		current, next []byte
		want          error
	}{
		{"wrong current", pw, next, ErrInvalidCredentials},
		{"too long current", make([]byte, MaxPasswordLen+1), next, ErrInvalidCredentials},
		{"weak new", []byte(otp), []byte("short"), ErrWeakPassword},
		{"same", []byte(otp), []byte(otp), ErrSamePassword},
	}
	for _, tc := range tests {
		if _, _, err := e.s.ChangePassword(ctx, u.ID, tc.current, tc.next, ""); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if _, _, err := e.s.ChangePassword(ctx, "missing", []byte(otp), next, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("unknown user: %v", err)
	}

	tok, sess, err := e.s.ChangePassword(ctx, u.ID, []byte(otp), next, "192.0.2.7")
	if err != nil {
		t.Fatalf("change: %v", err)
	}
	if sess.User.PasswordChangeRequired {
		t.Fatal("new session still restricted")
	}
	for _, old := range []string{restricted, other} {
		if _, err := e.s.Authenticate(ctx, old); !errors.Is(err, ErrSessionInvalid) {
			t.Fatalf("old session survived the change: %v", err)
		}
	}
	if s, err := e.s.Authenticate(ctx, tok); err != nil || s.User.PasswordChangeRequired {
		t.Fatalf("new session: %+v, %v", s, err)
	}
	if _, _, err := e.s.Login(ctx, "alice", []byte(otp), ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("one-time password works after the change: %v", err)
	}
	if _, s, err := e.s.Login(ctx, "alice", next, ""); err != nil || s.User.PasswordChangeRequired {
		t.Fatalf("login with the new password: %+v, %v", s, err)
	}
	rows := auditRows(t, e)
	want := "auth.password_change success " + u.ID + " user:" + u.ID + ` {"ip":"192.0.2.7"}`
	if rows[len(rows)-1] != want {
		t.Fatalf("last event %q, want %q", rows[len(rows)-1], want)
	}
}

// A change whose event cannot be written does not happen.
func TestChangePasswordNeedsAudit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	u := mustUser(t, e, "alice", false)
	old, _, _ := e.s.Login(ctx, "alice", pw, "")
	failAudit(t, e)
	if _, _, err := e.s.ChangePassword(ctx, u.ID, pw, []byte("my own new password"), ""); err == nil {
		t.Fatal("change without an audit event")
	}
	if _, err := e.s.Authenticate(ctx, old); err != nil {
		t.Fatalf("session ended by a change that was rolled back: %v", err)
	}
	if _, _, err := e.s.Login(ctx, "alice", pw, ""); err != nil {
		t.Fatalf("old password stopped working: %v", err)
	}
}

// A reset between checking the current password and storing the new one
// wins: the change fails and the reset stays in force.
func TestChangePasswordLosesToReset(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	u := mustUser(t, e, "alice", false)
	var otp string
	e.s.afterVerify = func() {
		var err error
		if otp, _, err = e.s.ResetPassword(ctx, "alice"); err != nil {
			t.Errorf("reset: %v", err)
		}
	}
	if _, _, err := e.s.ChangePassword(ctx, u.ID, pw, []byte("my own new password"), ""); !errors.Is(err, ErrPasswordChanged) {
		t.Fatalf("change after a concurrent reset: %v", err)
	}
	var sessions int
	if err := e.db.QueryRowContext(ctx, `SELECT count(*) FROM sessions WHERE user_id = ?`, u.ID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("sessions = %d, %v", sessions, err)
	}
	if _, s, err := e.s.Login(ctx, "alice", []byte(otp), ""); err != nil || !s.User.PasswordChangeRequired {
		t.Fatalf("reset lost: %+v, %v", s, err)
	}
}
