package auth

import (
	"errors"
	"strings"
	"testing"
)

var corp = Identity{Provider: "corp", Issuer: "https://login.example.com/realms/ops", Subject: "248289761001"}

// login is Login with the test password; it returns the token.
func login(t *testing.T, e env, name string) string {
	t.Helper()
	token, _, err := e.s.Login(t.Context(), name, pw, "")
	if err != nil {
		t.Fatalf("login %s: %v", name, err)
	}
	return token
}

// Disabling ends the user's sessions at once and refuses every later login
// with the answer of a wrong password; enabling lets them log in again
// (T10.3 decision 5, T4).
func TestDisableEndsSessionsAndRefusesLogin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	root := mustUser(t, e, "root", true)
	bob := mustUser(t, e, "bob", false)
	token := login(t, e, "bob")

	if err := e.s.SetDisabled(ctx, root.ID, bob.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Authenticate(ctx, token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("session after disable: %v", err)
	}
	if _, _, err := e.s.Login(ctx, "bob", pw, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("login while disabled: %v", err)
	}
	u, err := e.s.User(ctx, bob.ID)
	if err != nil || !u.Disabled {
		t.Fatalf("user %+v, %v", u, err)
	}
	if err := e.s.SetDisabled(ctx, root.ID, bob.ID, false); err != nil {
		t.Fatal(err)
	}
	login(t, e, "bob")

	if err := e.s.SetDisabled(ctx, root.ID, "ghost", true); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
	if err := e.s.SetDisabled(ctx, root.ID, root.ID, true); !errors.Is(err, ErrSelf) {
		t.Errorf("self: %v", err)
	}
	rows := auditRows(t, e)
	want := []string{
		"user.disable success " + root.ID + " user:" + bob.ID + ` {"actor":"` + root.ID + `","previous":false,"sessions_ended":1}`,
		"user.enable success " + root.ID + " user:" + bob.ID + ` {"actor":"` + root.ID + `","previous":true}`,
		"user.disable failure " + root.ID + ` user:ghost {"actor":"` + root.ID + `","reason":"not_found"}`,
		"user.disable failure " + root.ID + " user:" + root.ID + ` {"actor":"` + root.ID + `","reason":"self"}`,
	}
	if strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
}

// A session of a user disabled behind the service's back (another process,
// a restore) still stops authenticating at once.
func TestAuthenticateRefusesDisabledUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	bob := mustUser(t, e, "bob", false)
	token := login(t, e, "bob")
	if _, err := e.db.ExecContext(ctx, `UPDATE users SET disabled = 1 WHERE id = ?`, bob.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Check(ctx, token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("check: %v", err)
	}
	var n int
	if err := e.db.QueryRowContext(ctx, `SELECT count(*) FROM sessions`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("sessions left: %d, %v", n, err)
	}
}

// The last enabled instance admin can be neither disabled nor demoted; a
// disabled admin does not count as one.
func TestLastEnabledAdmin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	root := mustUser(t, e, "root", true)
	second := mustUser(t, e, "second", true)

	if err := e.s.SetDisabled(ctx, root.ID, second.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetDisabled(ctx, second.ID, root.ID, true); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disable last enabled admin: %v", err)
	}
	if err := e.s.SetInstanceAdmin(ctx, second.ID, root.ID, false); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("demote last enabled admin: %v", err)
	}
	// The disabled admin can be demoted: it was not one of the enabled.
	if err := e.s.SetInstanceAdmin(ctx, root.ID, second.ID, false); err != nil {
		t.Errorf("demote disabled admin: %v", err)
	}
}

// Under admins_only only instance admins log in with a password; everyone
// else gets the answer of a wrong password. The policy can only be set
// while an enabled admin has a password, and that admin then cannot lose
// it, admin rights or the enabled state (T10.3 decision 4).
func TestPasswordLoginAdminsOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	root := mustUser(t, e, "root", true)
	mustUser(t, e, "bob", false)

	if mode, err := e.s.PasswordLogin(ctx); err != nil || mode != PasswordLoginAll {
		t.Fatalf("default: %q, %v", mode, err)
	}
	if err := e.s.SetPasswordLogin(ctx, root.ID, "nobody"); !errors.Is(err, ErrInvalidPasswordLogin) {
		t.Fatalf("invalid: %v", err)
	}
	if err := e.s.SetPasswordLogin(ctx, root.ID, PasswordLoginAdminsOnly); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.s.Login(ctx, "bob", pw, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("non-admin login: %v", err)
	}
	login(t, e, "root")

	// root is the only password-holding admin.
	other := mustUser(t, e, "other", true)
	if err := e.s.LinkIdentity(ctx, root.ID, other.ID, corp, true); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetInstanceAdmin(ctx, other.ID, root.ID, false); !errors.Is(err, ErrLastPasswordAdmin) {
		t.Errorf("demote: %v", err)
	}
	if err := e.s.SetDisabled(ctx, other.ID, root.ID, true); !errors.Is(err, ErrLastPasswordAdmin) {
		t.Errorf("disable: %v", err)
	}
	sub := corp
	sub.Subject = "root-sub"
	if err := e.s.LinkIdentity(ctx, other.ID, root.ID, sub, true); !errors.Is(err, ErrLastPasswordAdmin) {
		t.Errorf("sso only: %v", err)
	}
	// Linking without removing the password is fine.
	if err := e.s.LinkIdentity(ctx, other.ID, root.ID, sub, false); err != nil {
		t.Errorf("link keeping password: %v", err)
	}

	// Back to all: the last password admin still keeps the password, so a
	// break-glass path always remains (review L1).
	if err := e.s.SetPasswordLogin(ctx, root.ID, PasswordLoginAll); err != nil {
		t.Fatal(err)
	}
	if err := e.s.LinkIdentity(ctx, other.ID, root.ID, sub, true); !errors.Is(err, ErrLastPasswordAdmin) {
		t.Errorf("sso only under all: %v", err)
	}
	// Nor is that admin demoted or disabled: only they can unseal while a
	// sealed vault stops the directory (T170, T172).
	if err := e.s.SetInstanceAdmin(ctx, other.ID, root.ID, false); !errors.Is(err, ErrLastPasswordAdmin) {
		t.Errorf("demote under all: %v", err)
	}
	if err := e.s.SetDisabled(ctx, other.ID, root.ID, true); !errors.Is(err, ErrLastPasswordAdmin) {
		t.Errorf("disable under all: %v", err)
	}
	// admins_only is refused without a password-holding admin.
	if _, err := e.db.ExecContext(ctx, `UPDATE users SET password_hash = '' WHERE id = ?`, root.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetPasswordLogin(ctx, root.ID, PasswordLoginAdminsOnly); !errors.Is(err, ErrLastPasswordAdmin) {
		t.Errorf("admins_only without a password admin: %v", err)
	}
	// The CLI reset keeps working regardless (break-glass, B6).
	if _, _, err := e.s.ResetPassword(ctx, "root"); err != nil {
		t.Errorf("cli reset: %v", err)
	}
	if err := e.s.SetPasswordLogin(ctx, root.ID, PasswordLoginAdminsOnly); err != nil {
		t.Errorf("admins_only after reset: %v", err)
	}

	var details []string
	for _, r := range auditRows(t, e) {
		if strings.HasPrefix(r, ActionPasswordLogin+" ") {
			details = append(details, r)
		}
	}
	want := []string{
		"instance.password_login failure " + root.ID + ` instance {"actor":"` + root.ID + `","reason":"invalid"}`,
		"instance.password_login success " + root.ID + ` instance {"actor":"` + root.ID + `","mode":"admins_only","previous":"all"}`,
		"instance.password_login success " + root.ID + ` instance {"actor":"` + root.ID + `","mode":"all","previous":"admins_only"}`,
		"instance.password_login failure " + root.ID + ` instance {"actor":"` + root.ID + `","mode":"admins_only","previous":"all","reason":"no_password_admin"}`,
		"instance.password_login success " + root.ID + ` instance {"actor":"` + root.ID + `","mode":"admins_only","previous":"all"}`,
	}
	if strings.Join(details, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(details, "\n"), strings.Join(want, "\n"))
	}
}

// A damaged stored policy fails closed for non-admins.
func TestPasswordLoginDamagedFailsClosed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if _, err := e.db.ExecContext(ctx, `INSERT INTO instance_settings (key, value) VALUES ('password_login', '{"mode":"everyone"}')`); err != nil {
		t.Fatal(err)
	}
	if mode, err := e.s.PasswordLogin(ctx); err != nil || mode != PasswordLoginAdminsOnly {
		t.Fatalf("damaged: %q, %v", mode, err)
	}
}

// An identity belongs to one user; relinking another identity or removing
// the password ends sessions; unlinking ends them too. SSO-only users have
// no password and cannot log in with one, and an admin cannot reset them
// while linked (T10.3 decisions 3, 4).
func TestLinkIdentity(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	root := mustUser(t, e, "root", true)
	bob := mustUser(t, e, "bob", false)
	carol := mustUser(t, e, "carol", false)

	token := login(t, e, "bob")
	if err := e.s.LinkIdentity(ctx, root.ID, bob.ID, corp, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Authenticate(ctx, token); err != nil {
		t.Fatalf("first link with password kept ended the session: %v", err)
	}
	u, err := e.s.User(ctx, bob.ID)
	if err != nil || u.External == nil || *u.External != corp || !u.HasPassword {
		t.Fatalf("linked user %+v, %v", u, err)
	}
	if err := e.s.LinkIdentity(ctx, root.ID, carol.ID, corp, false); !errors.Is(err, ErrIdentityTaken) {
		t.Errorf("taken: %v", err)
	}
	// Same identity again: nothing new, the session stays.
	if err := e.s.LinkIdentity(ctx, root.ID, bob.ID, corp, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Authenticate(ctx, token); err != nil {
		t.Fatalf("same link ended the session: %v", err)
	}
	// SSO only: the password goes, and the sessions end.
	if err := e.s.LinkIdentity(ctx, root.ID, bob.ID, corp, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Authenticate(ctx, token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("session after sso only: %v", err)
	}
	if _, _, err := e.s.Login(ctx, "bob", pw, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("password login of sso-only user: %v", err)
	}
	if _, _, err := e.s.AdminResetPassword(ctx, root.ID, bob.ID); !errors.Is(err, ErrSSOOnly) {
		t.Fatalf("admin reset of sso-only user: %v", err)
	}
	// Relinking to another subject ends sessions too.
	ctoken := login(t, e, "carol")
	other := corp
	other.Subject = "carol-sub"
	if err := e.s.LinkIdentity(ctx, root.ID, carol.ID, other, false); err != nil {
		t.Fatal(err)
	}
	other.Subject = "carol-sub-2"
	if err := e.s.LinkIdentity(ctx, root.ID, carol.ID, other, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Authenticate(ctx, ctoken); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("session after relink: %v", err)
	}

	for _, bad := range []Identity{
		{Provider: "Corp", Issuer: corp.Issuer, Subject: "x"},
		{Provider: "corp", Issuer: "http://login.example.com", Subject: "x"},
		{Provider: "corp", Issuer: corp.Issuer, Subject: ""},
		{Provider: "corp", Issuer: corp.Issuer, Subject: strings.Repeat("x", 256)},
		{Provider: "corp", Issuer: corp.Issuer, Subject: "a\nb"},
		{Provider: "corp", Issuer: corp.Issuer, Subject: "\xff"},
	} {
		if err := e.s.LinkIdentity(ctx, root.ID, carol.ID, bad, false); !errors.Is(err, ErrInvalidIdentity) {
			t.Errorf("%+v: %v", bad, err)
		}
	}

	// Unlink, then the admin can reset.
	if err := e.s.UnlinkIdentity(ctx, root.ID, bob.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.s.UnlinkIdentity(ctx, root.ID, bob.ID); !errors.Is(err, ErrNotLinked) {
		t.Errorf("unlink twice: %v", err)
	}
	if _, _, err := e.s.AdminResetPassword(ctx, root.ID, bob.ID); err != nil {
		t.Errorf("admin reset after unlink: %v", err)
	}
	// The identity is free again.
	if err := e.s.LinkIdentity(ctx, root.ID, root.ID, corp, false); err != nil {
		t.Errorf("relink freed identity: %v", err)
	}

	var links []string
	for _, r := range auditRows(t, e) {
		if strings.HasPrefix(r, "user.link") || strings.HasPrefix(r, "user.unlink") {
			links = append(links, r)
		}
	}
	a := `{"actor":"` + root.ID + `",`
	want := []string{
		"user.link success " + root.ID + " user:" + bob.ID + " " + a + `"provider":"corp","sso_only":false,"subject":"248289761001"}`,
		"user.link failure " + root.ID + " user:" + carol.ID + " " + a + `"provider":"corp","reason":"identity_taken","sso_only":false,"subject":"248289761001"}`,
		"user.link success " + root.ID + " user:" + bob.ID + " " + a + `"previous_provider":"corp","previous_subject":"248289761001","provider":"corp","sso_only":false,"subject":"248289761001"}`,
		"user.link success " + root.ID + " user:" + bob.ID + " " + a + `"previous_provider":"corp","previous_subject":"248289761001","provider":"corp","sessions_ended":1,"sso_only":true,"subject":"248289761001"}`,
		"user.link success " + root.ID + " user:" + carol.ID + " " + a + `"provider":"corp","sso_only":false,"subject":"carol-sub"}`,
		"user.link success " + root.ID + " user:" + carol.ID + " " + a + `"previous_provider":"corp","previous_subject":"carol-sub","provider":"corp","sessions_ended":1,"sso_only":false,"subject":"carol-sub-2"}`,
	}
	for range 6 {
		want = append(want, "user.link failure "+root.ID+" user:"+carol.ID+" "+a+`"reason":"invalid_identity"}`)
	}
	want = append(want,
		"user.unlink success "+root.ID+" user:"+bob.ID+" "+a+`"provider":"corp","sessions_ended":0,"subject":"248289761001"}`,
		"user.unlink failure "+root.ID+" user:"+bob.ID+" "+a+`"reason":"not_linked"}`,
		"user.link success "+root.ID+" user:"+root.ID+" "+a+`"provider":"corp","sso_only":false,"subject":"248289761001"}`,
	)
	if strings.Join(links, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(links, "\n"), strings.Join(want, "\n"))
	}
}

// The database refuses an incomplete external identity.
func TestIncompleteIdentityRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	bob := mustUser(t, e, "bob", false)
	for _, q := range []string{
		`UPDATE users SET external_provider = 'corp', external_subject = 's' WHERE id = ?`,
		`UPDATE users SET external_issuer = 'https://x' WHERE id = ?`,
	} {
		if _, err := e.db.ExecContext(ctx, q, bob.ID); err == nil || !strings.Contains(err.Error(), "incomplete") {
			t.Errorf("%s: %v", q, err)
		}
	}
	if _, err := e.db.ExecContext(ctx, `INSERT INTO users (id, username, external_provider) VALUES ('u-x', 'x', 'corp')`); err == nil {
		t.Error("insert with provider only accepted")
	}
}

// A password login whose user changes during Argon2id starts no session:
// an SSO-only switch, a reset or a disable that commits meanwhile wins
// (review M1).
func TestLoginRacesUserChange(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(e env, root, bob User) error{
		"sso only": func(e env, root, bob User) error { return e.s.LinkIdentity(t.Context(), root.ID, bob.ID, corp, true) },
		"reset": func(e env, root, bob User) error {
			_, _, err := e.s.AdminResetPassword(t.Context(), root.ID, bob.ID)
			return err
		},
		"disable": func(e env, root, bob User) error { return e.s.SetDisabled(t.Context(), root.ID, bob.ID, true) },
		"admins only": func(e env, root, _ User) error {
			return e.s.SetPasswordLogin(t.Context(), root.ID, PasswordLoginAdminsOnly)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			root := mustUser(t, e, "root", true)
			bob := mustUser(t, e, "bob", false)
			e.s.afterLoginVerify = func() {
				if err := change(e, root, bob); err != nil {
					t.Errorf("change: %v", err)
				}
			}
			if _, _, err := e.s.Login(t.Context(), "bob", pw, ""); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("login: %v", err)
			}
			var n int
			if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM sessions`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("sessions: %d, %v", n, err)
			}
		})
	}
}

// Admins cannot remove their own password, an unconfigured provider (no
// issuer) is refused and audited, and the last enabled admin without a
// password cannot be unlinked (review L1, L2).
func TestLinkGuards(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	root := mustUser(t, e, "root", true)
	sso := mustUser(t, e, "sso", true)
	if err := e.s.LinkIdentity(ctx, root.ID, root.ID, corp, true); !errors.Is(err, ErrSelf) {
		t.Errorf("self sso only: %v", err)
	}
	if err := e.s.LinkIdentity(ctx, root.ID, sso.ID, Identity{Provider: "nope", Subject: "s"}, false); !errors.Is(err, ErrInvalidIdentity) {
		t.Errorf("no issuer: %v", err)
	}
	if err := e.s.LinkIdentity(ctx, root.ID, sso.ID, corp, true); err != nil {
		t.Fatal(err)
	}
	// root is disabled behind the service's back: sso is the only enabled
	// admin, without a password.
	if _, err := e.db.ExecContext(ctx, `UPDATE users SET disabled = 1 WHERE id = ?`, root.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.s.UnlinkIdentity(ctx, root.ID, sso.ID); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("unlink last passwordless admin: %v", err)
	}
	var failures int
	if err := e.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE result = 'failure' AND
		action IN ('user.link', 'user.unlink')`).Scan(&failures); err != nil || failures != 3 {
		t.Fatalf("failure events: %d, %v", failures, err)
	}
}
