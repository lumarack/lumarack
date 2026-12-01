package auth

import (
	"errors"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
)

func TestAdminCreateUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	root := mustUser(t, e, "root", true)

	otp, u, err := e.s.AdminCreateUser(ctx, root.ID, "carol")
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "carol" || u.InstanceAdmin || !u.PasswordChangeRequired || len(otp) != 39 {
		t.Fatalf("created %+v, otp length %d", u, len(otp))
	}
	_, sess, err := e.s.Login(ctx, "carol", []byte(otp), "")
	if err != nil || !sess.User.PasswordChangeRequired {
		t.Fatalf("login with one-time password: %+v, %v", sess, err)
	}
	if _, _, err := e.s.AdminCreateUser(ctx, root.ID, "CAROL"); !errors.Is(err, ErrUsernameTaken) {
		t.Errorf("duplicate: %v", err)
	}
	if _, _, err := e.s.AdminCreateUser(ctx, root.ID, "bad name"); !errors.Is(err, ErrInvalidUsername) {
		t.Errorf("invalid: %v", err)
	}
	list, err := e.s.Users(ctx)
	if err != nil || len(list) != 2 || list[0].Username != "carol" || list[1] != root {
		t.Fatalf("users = %+v, %v", list, err)
	}

	rows := auditRows(t, e)
	want := []string{
		"user.create success " + root.ID + " user:" + u.ID + ` {"actor":"` + root.ID + `","username":"carol"}`,
		"user.create failure " + root.ID + ` user {"actor":"` + root.ID + `","reason":"username_taken","username":"CAROL"}`,
		"user.create failure " + root.ID + ` user {"actor":"` + root.ID + `","reason":"invalid_username"}`,
	}
	// The login in between writes no audit event in this package.
	if strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	for _, r := range rows {
		if strings.Contains(r, otp) {
			t.Fatal("one-time password in the audit log")
		}
	}
}

func TestAdminResetPassword(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	root := mustUser(t, e, "root", true)
	bob := mustUser(t, e, "bob", false)
	tok, _, _ := e.s.Login(ctx, "bob", pw, "")

	otp, got, err := e.s.AdminResetPassword(ctx, root.ID, bob.ID)
	if err != nil || got.ID != bob.ID || !got.PasswordChangeRequired {
		t.Fatalf("reset: %+v, %v", got, err)
	}
	if _, err := e.s.Authenticate(ctx, tok); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("session survived the reset: %v", err)
	}
	if _, _, err := e.s.Login(ctx, "bob", []byte(otp), ""); err != nil {
		t.Fatalf("one-time password: %v", err)
	}
	if _, _, err := e.s.AdminResetPassword(ctx, root.ID, root.ID); !errors.Is(err, ErrSelf) {
		t.Errorf("self: %v", err)
	}
	if _, _, err := e.s.AdminResetPassword(ctx, root.ID, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
	actor := `{"actor":"` + root.ID + `"`
	want := []string{
		"user.password_reset success " + root.ID + " user:" + bob.ID + " " + actor + "}",
		"user.password_reset failure " + root.ID + " user:" + root.ID + " " + actor + `,"reason":"self"}`,
		"user.password_reset failure " + root.ID + " user:ghost " + actor + `,"reason":"not_found"}`,
	}
	if rows := auditRows(t, e); strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
}

func TestSetInstanceAdmin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	root := mustUser(t, e, "root", true)
	ann := mustUser(t, e, "ann", false)
	bob := mustUser(t, e, "bob", false)
	b1, _, _ := e.s.Login(ctx, "bob", pw, "")

	// Granting keeps sessions: authorization reads the flag per request.
	if err := e.s.SetInstanceAdmin(ctx, root.ID, ann.ID, true); err != nil {
		t.Fatal(err)
	}
	a1, _, _ := e.s.Login(ctx, "ann", pw, "")
	a2, _, _ := e.s.Login(ctx, "ann", pw, "")
	if err := e.s.SetInstanceAdmin(ctx, root.ID, ann.ID, false); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{a1, a2} {
		if _, err := e.s.Authenticate(ctx, tok); !errors.Is(err, ErrSessionInvalid) {
			t.Fatalf("demoted admin's session survived: %v", err)
		}
	}
	if u, _ := e.s.User(ctx, ann.ID); u.InstanceAdmin {
		t.Fatal("still instance admin")
	}
	// Removing a right the user does not hold ends nothing.
	if err := e.s.SetInstanceAdmin(ctx, root.ID, bob.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Authenticate(ctx, b1); err != nil {
		t.Fatalf("non-admin's session ended: %v", err)
	}
	r1, _, _ := e.s.Login(ctx, "root", pw, "")
	if err := e.s.SetInstanceAdmin(ctx, root.ID, root.ID, false); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("last admin: %v", err)
	}
	if _, err := e.s.Authenticate(ctx, r1); err != nil {
		t.Fatalf("refused demotion ended a session: %v", err)
	}
	if err := e.s.SetInstanceAdmin(ctx, root.ID, "ghost", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}

	p := "user.instance_admin "
	actor := `{"actor":"` + root.ID + `",`
	want := []string{
		p + "success " + root.ID + " user:" + ann.ID + " " + actor + `"instance_admin":true,"previous":false}`,
		p + "success " + root.ID + " user:" + ann.ID + " " + actor + `"instance_admin":false,"previous":true,"sessions_ended":2}`,
		p + "success " + root.ID + " user:" + bob.ID + " " + actor + `"instance_admin":false,"previous":false}`,
		p + "failure " + root.ID + " user:" + root.ID + " " + actor + `"instance_admin":false,"previous":true,"reason":"last_admin"}`,
		p + "failure " + root.ID + " user:ghost " + actor + `"instance_admin":true,"reason":"not_found"}`,
	}
	if rows := auditRows(t, e); strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	if rep, err := audit.New(e.db.DB).Verify(ctx); err != nil || !rep.OK() {
		t.Fatalf("verify: %+v, %v", rep, err)
	}
}

// A refused change whose failure event cannot be written still returns the
// refusal, joined with ErrNotAudited.
func TestUserManagementFailureNotAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	root := mustUser(t, e, "root", true)
	failAudit(t, e)
	err := e.s.SetInstanceAdmin(t.Context(), root.ID, root.ID, false)
	if !errors.Is(err, ErrLastAdmin) || !errors.Is(err, ErrNotAudited) {
		t.Fatalf("err = %v", err)
	}
}

// A server-side failure is audited as "internal", without the error text.
func TestUserManagementInternalFailureAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	root := mustUser(t, e, "root", true)
	bob := mustUser(t, e, "bob", false)
	if _, err := e.db.ExecContext(t.Context(), `CREATE TRIGGER fail_users BEFORE UPDATE ON users
		BEGIN SELECT RAISE(ABORT, 'secret detail'); END`); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetInstanceAdmin(t.Context(), root.ID, bob.ID, true); err == nil {
		t.Fatal("no error")
	}
	want := "user.instance_admin failure " + root.ID + " user:" + bob.ID + ` {"actor":"` + root.ID +
		`","instance_admin":true,"previous":false,"reason":"internal"}`
	if rows := auditRows(t, e); len(rows) != 1 || rows[0] != want {
		t.Fatalf("events %q, want %q", rows, want)
	}
}
