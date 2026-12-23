package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

func directoryID(subject string) Identity {
	return Identity{Provider: ProviderDirectory, Issuer: DirectoryIssuerPrefix + "one", Subject: subject}
}

// directoryUser provisions a user who has only the directory's password,
// which is "dir-password".
func directoryUser(t *testing.T, e totpEnv, name string) User {
	t.Helper()
	e.s.SetDirectoryVerifier(func(_ context.Context, u User, password []byte) error {
		if *u.External != directoryID("id-"+name) || string(password) != "dir-password" {
			return ErrInvalidCredentials
		}
		return nil
	})
	u, err := e.s.ProvisionExternal(t.Context(), directoryID("id-"+name), name)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (e totpEnv) recheck(d time.Duration) DirectoryLimits {
	return DirectoryLimits{RecheckBy: e.clock.now().Add(d)}
}

func TestDirectoryIdentity(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id Identity
		ok bool
	}{
		{directoryID("x"), true},
		{Identity{Provider: ProviderDirectory, Issuer: "https://idp.test", Subject: "x"}, false},
		{Identity{Provider: ProviderDirectory, Issuer: DirectoryIssuerPrefix, Subject: "x"}, false},
		{Identity{Provider: "corp", Issuer: DirectoryIssuerPrefix + "one", Subject: "x"}, false},
	} {
		if err := tc.id.Validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc.id, err)
		}
	}
}

// A session through the directory ends unless the directory confirms the
// user in time, and everything that takes its place inherits that (T169).
func TestDirectorySessionNeedsConfirming(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	ctx := t.Context()
	u := directoryUser(t, e, "dora")
	id := directoryID("id-dora")
	if _, _, err := e.s.LoginExternal(ctx, id, ""); !errors.Is(err, ErrUnknownIdentity) {
		t.Fatalf("through single sign-on: %v", err)
	}
	if _, err := e.s.LoginDirectory(ctx, id, DirectoryLimits{}, ""); err == nil {
		t.Fatal("a session without a limit")
	}
	res, err := e.s.LoginDirectory(ctx, id, e.recheck(30*time.Minute), "")
	if err != nil || res.Challenge != nil {
		t.Fatalf("login: %v", err)
	}
	const verifier = "a-verifier-that-is-long-enough-for-pkce-0123456789"
	code, err := e.s.IssueDesktopGrant(ctx, tokenHash(res.Token), u.ID, challengeOf(verifier), "")
	if err != nil {
		t.Fatal(err)
	}
	app, sess, err := e.s.RedeemDesktopGrant(ctx, code, verifier, "")
	if err != nil || sess.Via != ViaDirectory {
		t.Fatalf("app session via %q: %v", sess.Via, err)
	}
	alive := func(token string) bool {
		_, err := e.s.Check(ctx, token)
		return err == nil
	}
	e.clock.advance(20 * time.Minute)
	list, err := e.s.DirectorySessions(ctx)
	if err != nil || len(list) != 1 || list[0].UserID != u.ID || list[0].Identity != id {
		t.Fatalf("sessions = %+v, %v", list, err)
	}
	// Another account's answer confirms nothing.
	if err := e.s.ConfirmDirectory(ctx, u.ID, directoryID("other"), e.clock.now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	e.clock.advance(5 * time.Minute)
	if !alive(res.Token) || !alive(app) {
		t.Fatal("ended too early")
	}
	if err := e.s.ConfirmDirectory(ctx, u.ID, id, e.clock.now().Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	e.clock.advance(6 * time.Minute)
	if !alive(res.Token) || !alive(app) {
		t.Fatal("ended although confirmed")
	}
	e.clock.advance(5 * time.Minute)
	if alive(res.Token) {
		t.Fatal("goes on without an answer")
	}
	if err := e.s.PurgeExpired(ctx); err != nil || e.sessions(t) != 0 {
		t.Fatalf("the app's session stays: %v", err)
	}
	// Without a service account the session has a fixed end instead.
	res, err = e.s.LoginDirectory(ctx, id, DirectoryLimits{Until: e.clock.now().Add(time.Hour)}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.ConfirmDirectory(ctx, u.ID, id, e.clock.now().Add(9*time.Hour)); err != nil {
		t.Fatal(err)
	}
	e.clock.advance(61 * time.Minute)
	if alive(res.Token) {
		t.Fatal("outlives its end")
	}
}

func TestEndDirectorySessions(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	ctx := t.Context()
	u := mustUser(t, e.env, "hybrid", false)
	if err := e.s.LinkIdentity(ctx, "admin", u.ID, directoryID("h"), false); err != nil {
		t.Fatal(err)
	}
	own, _, err := e.s.Login(ctx, "hybrid", pw, "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.s.LoginDirectory(ctx, directoryID("h"), e.recheck(time.Hour), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.EndDirectorySessions(ctx, u.ID, "missing"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Check(ctx, res.Token); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("directory session: %v", err)
	}
	if _, err := e.s.Check(ctx, own); err != nil {
		t.Errorf("own session: %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = ?`, ActionDirectoryEnd); n != 1 {
		t.Errorf("%d events", n)
	}
	if err := e.s.SetDisabled(ctx, "admin", u.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.LoginDirectory(ctx, directoryID("h"), e.recheck(time.Hour), ""); !errors.Is(err, ErrDisabled) {
		t.Errorf("disabled here: %v", err)
	}
}

// The directory has only a password, so the second factor kept here counts,
// and an account without a password here can have one.
func TestDirectorySecondFactor(t *testing.T) {
	t.Parallel()
	e := newTOTPEnv(t)
	ctx := t.Context()
	u := directoryUser(t, e, "dora")
	id := directoryID("id-dora")
	st, err := e.s.TOTPStatus(ctx, u.ID)
	if err != nil || !st.HasPassword || !st.DirectoryPassword {
		t.Fatalf("status = %+v, %v", st, err)
	}
	res, err := e.s.LoginDirectory(ctx, id, e.recheck(30*time.Minute), "")
	if err != nil {
		t.Fatal(err)
	}
	ref := tokenHash(res.Token)
	if _, err := e.s.BeginTOTPEnrolment(ctx, u.ID, ref, []byte("wrong")); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	secret, err := e.s.BeginTOTPEnrolment(ctx, u.ID, ref, []byte("dir-password"))
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := e.s.ConfirmTOTPEnrolment(ctx, u.ID, ref, e.code(secret.Secret, 0), "")
	if err != nil {
		t.Fatal(err)
	}
	// The new session is still one the directory must confirm.
	if n := e.count(t, `SELECT count(*) FROM sessions WHERE via = 'directory' AND recheck_by IS NOT NULL`); n != 1 {
		t.Fatalf("%d sessions wait for the directory", n)
	}
	_ = enrolled
	// Only admins may use passwords kept here; that is not about these.
	mustUser(t, e.env, "root", true)
	if err := e.s.SetPasswordLogin(ctx, "admin", PasswordLoginAdminsOnly); err != nil {
		t.Fatal(err)
	}
	e.next()
	login := func() string {
		t.Helper()
		res, err := e.s.LoginDirectory(ctx, id, e.recheck(30*time.Minute), "")
		if err != nil || res.Challenge == nil || res.Token != "" {
			t.Fatalf("no second step: %v", err)
		}
		return res.Challenge.Token
	}
	_, sess, _, err := e.s.CompleteLogin(ctx, login(), e.code(secret.Secret, 0), "")
	if err != nil || sess.Via != ViaDirectory {
		t.Fatalf("second step via %q: %v", sess.Via, err)
	}
	e.next()
	// Configuration removed, or linked elsewhere, between the two steps.
	pending := login()
	if err := e.s.EndDirectorySessions(ctx, "", "off"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := e.s.CompleteLogin(ctx, pending, e.code(secret.Secret, 0), ""); !errors.Is(err, ErrPendingLogin) {
		t.Fatalf("after the directory was turned off: %v", err)
	}
	pending = login()
	if _, err := e.db.ExecContext(ctx, `UPDATE users SET external_subject = 'other' WHERE id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := e.s.CompleteLogin(ctx, pending, e.code(secret.Secret, 0), ""); !errors.Is(err, ErrPendingLogin) {
		t.Fatalf("after a relink: %v", err)
	}
	if _, err := e.db.ExecContext(ctx, `UPDATE users SET external_subject = ? WHERE id = ?`, id.Subject, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.s.DisableTOTP(ctx, u.ID, []byte("dir-password"), e.code(secret.Secret, 0), ""); err != nil {
		t.Fatalf("turning it off: %v", err)
	}
}

// Moving an account to the directory takes its password away and leaves its
// second factor; moving it to single sign-on takes both.
func TestDirectoryOnlyKeepsFactor(t *testing.T) {
	t.Parallel()
	for provider, want := range map[string]bool{ProviderDirectory: true, "corp": false} {
		e := newTOTPEnv(t)
		u := mustUser(t, e.env, "alice", false)
		e.enrol(t, u)
		id := directoryID("a")
		if provider != ProviderDirectory {
			id = Identity{Provider: provider, Issuer: "https://idp.test", Subject: "a"}
		}
		if err := e.s.LinkIdentity(t.Context(), "admin", u.ID, id, true); err != nil {
			t.Fatal(err)
		}
		got, err := e.s.User(t.Context(), u.ID)
		if err != nil || got.HasPassword || got.TOTPEnabled != want {
			t.Errorf("%s: %+v, %v", provider, got, err)
		}
	}
}
