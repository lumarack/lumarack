package credential

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault/vaulttest"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// secretOf opens a profile's current secret.
func (e env) secretOf(t *testing.T, p Profile) string {
	t.Helper()
	var ref string
	if err := e.db.QueryRowContext(t.Context(), `SELECT secret_ref FROM credential_profiles WHERE id = ?`, p.ID).Scan(&ref); err != nil {
		t.Fatal(err)
	}
	b, err := e.vault.BoundSecret(t.Context(), e.db, ref, binding(p.WorkspaceID, p.ID, p.Kind, p.SecretType))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func previousEnv(t *testing.T) (env, *secrets, Profile) {
	t.Helper()
	e := newEnv(t)
	ws := e.workspace(t, "w1")
	e.exec(t, `INSERT INTO users (id, username) VALUES ('admin', 'admin'), ('oper', 'oper')`)
	if err := e.rbac.SetMembership(t.Context(), "admin", "admin", ws, rbac.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err := e.rbac.SetMembership(t.Context(), "admin", "oper", ws, rbac.RoleOperator); err != nil {
		t.Fatal(err)
	}
	sec := &secrets{}
	p, err := e.s.CreateProfile(t.Context(), "admin", ws, NewProfile{Name: "web", Kind: KindSSH,
		SecretType: SecretPassword, Username: "root", Secret: sec.add([]byte("first-password"))})
	if err != nil {
		t.Fatal(err)
	}
	return e, sec, p
}

// TestRestorePrevious: a changed login can be put back, and that undone
// too; the revision guards against a change the user did not see (T158,
// T160).
func TestRestorePrevious(t *testing.T) {
	t.Parallel()
	e, sec, p := previousEnv(t)
	ctx, ws := t.Context(), p.WorkspaceID
	if p.Revision != 1 || p.Previous != nil {
		t.Fatalf("new profile: %+v", p)
	}
	if _, err := e.s.RestorePrevious(ctx, "admin", ws, p.ID, 1); !errors.Is(err, ErrNoPrevious) {
		t.Fatalf("nothing kept: %v", err)
	}
	up, err := e.s.UpdateProfile(ctx, "admin", ws, p.ID, ProfileUpdate{Username: ptr("ops"),
		Secret: sec.add([]byte("second-password")), Revision: ptr(1)})
	if err != nil {
		t.Fatal(err)
	}
	if up.Revision != 2 || up.Previous == nil || up.Previous.Username != "root" ||
		up.Previous.ExpiresAt.Sub(up.Previous.ReplacedAt) != KeepPrevious {
		t.Fatalf("changed: %+v %+v", up, up.Previous)
	}
	if _, err := e.s.UpdateProfile(ctx, "admin", ws, p.ID, ProfileUpdate{Secret: sec.add([]byte("stale-password")),
		Revision: ptr(1)}); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale change: %v", err)
	}
	vaulttest.Owns(t, e.db.DB, e.vault, StoredSecrets, 2) // the login and the one before
	if _, err := e.s.RestorePrevious(ctx, "admin", ws, p.ID, 1); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale restore: %v", err)
	}
	if _, err := e.s.RestorePrevious(ctx, "oper", ws, p.ID, 2); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("operator: %v", err)
	}
	e.wantEvent(t, ActionRestore, "failure")

	back, err := e.s.RestorePrevious(ctx, "admin", ws, p.ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if back.Username != "root" || back.Revision != 3 || back.Previous == nil || back.Previous.Username != "ops" ||
		e.secretOf(t, back) != "first-password" {
		t.Fatalf("restored: %+v", back)
	}
	ev := e.wantEvent(t, ActionRestore, "success")
	sec.assertAbsent(t, "event", []byte(ev.raw))
	if back, err = e.s.RestorePrevious(ctx, "admin", ws, p.ID, 3); err != nil || back.Username != "ops" ||
		e.secretOf(t, back) != "second-password" {
		t.Fatalf("undone: %+v %v", back, err)
	}
	// A rename keeps the revision: it does not change the login.
	if up, err = e.s.UpdateProfile(ctx, "admin", ws, p.ID, ProfileUpdate{Name: ptr("web 2")}); err != nil || up.Revision != 4 {
		t.Fatalf("rename: %+v %v", up, err)
	}
	// The profile takes its kept login along.
	if err := e.s.DeleteProfile(ctx, "admin", ws, p.ID); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT (SELECT count(*) FROM secrets) + (SELECT count(*) FROM credential_previous)`); n != 0 {
		t.Fatalf("%d rows left", n)
	}
}

// Two wrong passwords in a row do not push out the last one that worked;
// once the new one logged in, it is the one kept.
func TestPreviousKeepsLastProven(t *testing.T) {
	t.Parallel()
	e, sec, p := previousEnv(t)
	ctx, ws := t.Context(), p.WorkspaceID
	change := func(secret string) Profile {
		t.Helper()
		up, err := e.s.UpdateProfile(ctx, "admin", ws, p.ID, ProfileUpdate{Secret: sec.add([]byte(secret))})
		if err != nil {
			t.Fatal(err)
		}
		return up
	}
	change("wrong-one")
	up := change("wrong-two")
	back, err := e.s.RestorePrevious(ctx, "admin", ws, p.ID, up.Revision)
	if err != nil || e.secretOf(t, back) != "first-password" {
		t.Fatalf("restored %v", err)
	}
	// A connection that used the login before the change proves nothing about
	// the one after it.
	wrong := change("wrong-three")
	if err := e.s.MarkUsed(ctx, ws, p.ID, wrong.Revision-1, time.Now().Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if up = change("wrong-four"); up.LastUsedAt != nil {
		t.Fatalf("marked: %v", up.LastUsedAt)
	}
	if back, err = e.s.RestorePrevious(ctx, "admin", ws, p.ID, up.Revision); err != nil || e.secretOf(t, back) != "first-password" {
		t.Fatalf("restored after an old connection: %v", err)
	}
	if err := e.s.MarkUsed(ctx, ws, p.ID, back.Revision, time.Now().Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	up = change("third-password")
	if back, err = e.s.RestorePrevious(ctx, "admin", ws, p.ID, up.Revision); err != nil || e.secretOf(t, back) != "first-password" {
		t.Fatalf("restored after use: %v", err)
	}
}

// TestExpirePrevious: after 72 hours the kept secret is gone from the
// vault, even while it is sealed, and the profile still works.
func TestExpirePrevious(t *testing.T) {
	t.Parallel()
	e, sec, p := previousEnv(t)
	ctx, ws := t.Context(), p.WorkspaceID
	if _, err := e.s.UpdateProfile(ctx, "admin", ws, p.ID, ProfileUpdate{Secret: sec.add([]byte("second-password"))}); err != nil {
		t.Fatal(err)
	}
	if n, err := e.s.ExpirePrevious(ctx); n != 0 || err != nil {
		t.Fatalf("too early: %d %v", n, err)
	}
	e.s.now = func() time.Time { return time.Now().Add(KeepPrevious + time.Minute) }
	if _, err := e.s.RestorePrevious(ctx, "admin", ws, p.ID, 2); !errors.Is(err, ErrNoPrevious) {
		t.Fatalf("expired restore: %v", err)
	}
	e.vault.Seal()
	if n, err := e.s.ExpirePrevious(ctx); n != 1 || err != nil {
		t.Fatalf("expired %d %v", n, err)
	}
	e.wantEvent(t, ActionPreviousEnded, "success")
	if n := e.count(t, `SELECT count(*) FROM secrets`); n != 1 {
		t.Fatalf("%d secrets", n)
	}
	if err := e.vault.UnsealWithKey(context.WithoutCancel(ctx), bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	if e.secretOf(t, p) != "second-password" {
		t.Fatal("the current secret is gone")
	}
}

// TestTypedLogin: what may be tried is what may be stored, and the result
// is a copy.
func TestTypedLogin(t *testing.T) {
	t.Parallel()
	in := []byte("a-password")
	c, err := TypedLogin(KindSSH, SecretPassword, "root", in, nil)
	if err != nil || string(c.Secret) != "a-password" {
		t.Fatalf("%v", err)
	}
	c.Clear()
	if string(in) != "a-password" {
		t.Fatal("the caller's secret was cleared")
	}
	for name, tc := range map[string]struct {
		k    Kind
		st   SecretType
		user string
		s    string
		want error
	}{
		"kind":     {"x", SecretPassword, "root", "p", ErrInvalidKind},
		"BMC key":  {KindBMC, SecretPrivateKey, "root", "p", ErrInvalidKind},
		"user":     {KindSSH, SecretPassword, "-x", "p", ErrInvalidUsername},
		"password": {KindSSH, SecretPassword, "root", "", ErrInvalidPassword},
		"key":      {KindSSH, SecretPrivateKey, "root", "p", ErrInvalidPrivateKey},
	} {
		if _, err := TypedLogin(tc.k, tc.st, tc.user, []byte(tc.s), nil); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestRestoredCountsAsProven: a login that was put back is kept again by the
// next change, although nothing logged in with it meanwhile (T160).
func TestRestoredCountsAsProven(t *testing.T) {
	t.Parallel()
	e, sec, p := previousEnv(t)
	ctx, ws := t.Context(), p.WorkspaceID
	for _, wrong := range []string{"wrong-one", "wrong-two"} {
		up, err := e.s.UpdateProfile(ctx, "admin", ws, p.ID, ProfileUpdate{Secret: sec.add([]byte(wrong))})
		if err != nil {
			t.Fatal(err)
		}
		back, err := e.s.RestorePrevious(ctx, "admin", ws, p.ID, up.Revision)
		if err != nil || e.secretOf(t, back) != "first-password" {
			t.Fatalf("after %s: %v", wrong, err)
		}
	}
}

// Undoing an undo brings back the login that was left; the good one is then
// what the next change must not lose.
func TestRestoreTwiceKeepsGood(t *testing.T) {
	t.Parallel()
	e, sec, p := previousEnv(t)
	ctx, ws := t.Context(), p.WorkspaceID
	change := func(secret string) Profile {
		t.Helper()
		up, err := e.s.UpdateProfile(ctx, "admin", ws, p.ID, ProfileUpdate{Secret: sec.add([]byte(secret))})
		if err != nil {
			t.Fatal(err)
		}
		return up
	}
	restore := func(rev int, want string) Profile {
		t.Helper()
		back, err := e.s.RestorePrevious(ctx, "admin", ws, p.ID, rev)
		if err != nil || e.secretOf(t, back) != want {
			t.Fatalf("restoring %s: %v", want, err)
		}
		return back
	}
	back := restore(change("wrong-one").Revision, "first-password")
	restore(back.Revision, "wrong-one")
	restore(change("wrong-two").Revision, "first-password")
}

// A user name changed alone can be put back too.
func TestPreviousUserName(t *testing.T) {
	t.Parallel()
	e, _, p := previousEnv(t)
	ctx, ws := t.Context(), p.WorkspaceID
	up, err := e.s.UpdateProfile(ctx, "admin", ws, p.ID, ProfileUpdate{Username: ptr("ops")})
	if err != nil || up.Previous == nil || up.Previous.Username != "root" {
		t.Fatalf("changed: %+v %v", up, err)
	}
	back, err := e.s.RestorePrevious(ctx, "admin", ws, p.ID, up.Revision)
	if err != nil || back.Username != "root" || e.secretOf(t, back) != "first-password" {
		t.Fatalf("restored: %+v %v", back, err)
	}
}

// TestForgetPrevious: the kept secret can be deleted at once, also while the
// vault is sealed, by those who may manage credentials (T160).
func TestForgetPrevious(t *testing.T) {
	t.Parallel()
	e, sec, p := previousEnv(t)
	ctx, ws := t.Context(), p.WorkspaceID
	if err := e.s.ForgetPrevious(ctx, "admin", ws, p.ID, 2); !errors.Is(err, ErrNoPrevious) {
		t.Fatalf("nothing kept: %v", err)
	}
	if _, err := e.s.UpdateProfile(ctx, "admin", ws, p.ID, ProfileUpdate{Secret: sec.add([]byte("second-password"))}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ForgetPrevious(ctx, "oper", ws, p.ID, 2); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("operator: %v", err)
	}
	if err := e.s.ForgetPrevious(ctx, "admin", e.workspace(t, "w2"), p.ID, 2); err == nil {
		t.Fatal("forgotten through another workspace")
	}
	if err := e.s.ForgetPrevious(ctx, "admin", ws, p.ID, 1); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale: %v", err)
	}
	e.vault.Seal()
	if err := e.s.ForgetPrevious(ctx, "admin", ws, p.ID, 2); err != nil {
		t.Fatal(err)
	}
	e.wantEvent(t, ActionForget, "success")
	if n := e.count(t, `SELECT count(*) FROM secrets`); n != 1 {
		t.Fatalf("%d secrets", n)
	}
}

// The kept secret can become nobody else's.
func TestPreviousSecretHasOneOwner(t *testing.T) {
	t.Parallel()
	e, sec, p := previousEnv(t)
	if _, err := e.s.UpdateProfile(t.Context(), "admin", p.WorkspaceID, p.ID, ProfileUpdate{Secret: sec.add([]byte("second-password"))}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE credential_profiles SET secret_ref = (SELECT secret_ref FROM credential_previous)`,
		`UPDATE users SET totp_secret_ref = (SELECT secret_ref FROM credential_previous) WHERE id = 'oper'`,
	} {
		if _, err := e.db.ExecContext(t.Context(), q); err == nil {
			t.Errorf("%s: accepted", q)
		}
	}
}
