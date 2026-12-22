package auth

import (
	"errors"
	"testing"
)

func TestVerifyPassword(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := mustUser(t, e, "alice", false)
	ctx := t.Context()
	if err := e.s.VerifyPassword(ctx, u.ID, pw); err != nil {
		t.Fatalf("right password: %v", err)
	}
	for name, id := range map[string]string{"wrong": u.ID, "unknown user": "nobody"} {
		if err := e.s.VerifyPassword(ctx, id, []byte("not the password!!")); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An account without a password never verifies.
	ext, err := e.s.ProvisionExternal(ctx, Identity{Provider: "corp", Issuer: "https://idp.example.com", Subject: "s1"}, "ext")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.VerifyPassword(ctx, ext.ID, []byte("")); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("empty password on a passwordless account: %v", err)
	}
}

func TestExternalLoginLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	id := Identity{Provider: "corp", Issuer: "https://idp.example.com", Subject: "s1"}

	if _, _, err := e.s.LoginExternal(ctx, id, "192.0.2.1"); !errors.Is(err, ErrUnknownIdentity) {
		t.Fatalf("unknown identity: %v", err)
	}
	u, err := e.s.ProvisionExternal(ctx, id, "ext")
	if err != nil || u.InstanceAdmin || u.HasPassword {
		t.Fatalf("provision = %+v, %v", u, err)
	}
	if _, err := e.s.ProvisionExternal(ctx, id, "other"); !errors.Is(err, ErrIdentityTaken) {
		t.Fatalf("same identity twice: %v", err)
	}
	if _, err := e.s.ProvisionExternal(ctx, Identity{Provider: "corp", Issuer: id.Issuer, Subject: "s2"}, "EXT"); !errors.Is(err, ErrUsernameTaken) {
		t.Fatalf("colliding username: %v", err)
	}
	if _, err := e.s.ProvisionExternal(ctx, Identity{Provider: "corp", Issuer: id.Issuer, Subject: "s3"}, "bad name"); !errors.Is(err, ErrInvalidUsername) {
		t.Fatalf("invalid username: %v", err)
	}
	token, sess, err := e.s.LoginExternal(ctx, id, "192.0.2.1")
	if err != nil || sess.User.ID != u.ID {
		t.Fatalf("login = %+v, %v", sess, err)
	}
	if _, err := e.s.Authenticate(ctx, token); err != nil {
		t.Fatalf("session: %v", err)
	}
	changed := id
	changed.Issuer = "https://other.example.com"
	if _, _, err := e.s.LoginExternal(ctx, changed, "192.0.2.1"); !errors.Is(err, ErrIssuerChanged) {
		t.Fatalf("other issuer: %v", err)
	}
	admin := mustUser(t, e, "admin", true)
	if err := e.s.SetDisabled(ctx, admin.ID, u.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.s.LoginExternal(ctx, id, "192.0.2.1"); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled: %v", err)
	}
}

func TestLinkOwnIdentity(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	alice := mustUser(t, e, "alice", false)
	bob := mustUser(t, e, "bob", false)
	id := Identity{Provider: "corp", Issuer: "https://idp.example.com", Subject: "s1"}

	if err := e.s.LinkOwnIdentity(ctx, alice.ID, refOf(t, e, "alice"), id); err != nil {
		t.Fatalf("link: %v", err)
	}
	if err := e.s.LinkOwnIdentity(ctx, alice.ID, refOf(t, e, "alice"), Identity{Provider: "corp", Issuer: id.Issuer, Subject: "s2"}); !errors.Is(err, ErrAlreadyLinked) {
		t.Fatalf("relink: %v", err)
	}
	if err := e.s.LinkOwnIdentity(ctx, bob.ID, refOf(t, e, "bob"), id); !errors.Is(err, ErrIdentityTaken) {
		t.Fatalf("identity of another user: %v", err)
	}
	if err := e.s.LinkOwnIdentity(ctx, bob.ID, refOf(t, e, "bob"), Identity{Provider: "corp", Subject: "s9"}); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("invalid identity: %v", err)
	}
	if err := e.s.LinkOwnIdentity(ctx, "nobody", "ref", Identity{Provider: "corp", Issuer: id.Issuer, Subject: "s8"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown user: %v", err)
	}
	// The password keeps working: linking adds a way in.
	if _, _, err := e.s.Login(ctx, "alice", pw, "192.0.2.1"); err != nil {
		t.Fatalf("password login after link: %v", err)
	}
}

// TestVerifyPasswordRefusesOverlong: a password over the bound is refused,
// never cut to it, so its first MaxPasswordLen bytes cannot match (review L5).
func TestVerifyPasswordRefusesOverlong(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := mustUser(t, e, "alice", false)
	long := append(append([]byte{}, pw...), make([]byte, MaxPasswordLen)...)
	for i := len(pw); i < len(long); i++ {
		long[i] = 'x'
	}
	if err := e.s.VerifyPassword(t.Context(), u.ID, long); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("overlong password = %v", err)
	}
	// Same when the first MaxPasswordLen bytes are the password, padded.
	pad := make([]byte, MaxPasswordLen+1)
	copy(pad, pw)
	if err := e.s.VerifyPassword(t.Context(), u.ID, pad); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("padded password = %v", err)
	}
}

// refOf signs name in and returns the session reference.
func refOf(t *testing.T, e env, name string) string {
	t.Helper()
	token, _, err := e.s.Login(t.Context(), name, pw, "ip")
	if err != nil {
		t.Fatal(err)
	}
	return tokenHash(token)
}
