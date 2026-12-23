package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// The code works once, for the holder of the verifier, while the approving
// session lives, and gives no longer a session than that one (T145).
func TestDesktopGrant(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	u := mustUser(t, e, "alice", false)
	const verifier = "a-verifier-that-is-long-enough-for-pkce-0123456789"
	login := func() (string, Session) {
		t.Helper()
		token, sess, err := e.s.Login(ctx, "alice", pw, "")
		if err != nil {
			t.Fatal(err)
		}
		return token, sess
	}
	issue := func(token string) string {
		t.Helper()
		code, err := e.s.IssueDesktopGrant(ctx, tokenHash(token), u.ID, challengeOf(verifier), "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	refused := func(why, code, v string) {
		t.Helper()
		if _, _, err := e.s.RedeemDesktopGrant(ctx, code, v, ""); !errors.Is(err, ErrGrantInvalid) {
			t.Errorf("%s: %v", why, err)
		}
	}

	web, first := login()
	code := issue(web)
	token, sess, err := e.s.RedeemDesktopGrant(ctx, code, verifier, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if !sess.ExpiresAt.Equal(first.ExpiresAt) || token == web {
		t.Errorf("the app's session ends %v, the approving one %v", sess.ExpiresAt, first.ExpiresAt)
	}
	got, err := e.s.Authenticate(ctx, token)
	if err != nil || got.User.ID != u.ID || got.ExpiresAt.After(first.ExpiresAt) {
		t.Fatalf("authenticate: %+v %v", got, err)
	}
	refused("a second use", code, verifier)

	code = issue(web)
	refused("another verifier", code, verifier+"x")
	refused("after a wrong verifier", code, verifier)

	older, newer := issue(web), issue(web)
	refused("an approval that a newer one replaced", older, verifier)
	if err := e.s.Logout(ctx, web, ""); err != nil {
		t.Fatal(err)
	}
	refused("after the approving session signed out", newer, verifier)

	web, _ = login()
	code = issue(web)
	e.clock.advance(grantLife + time.Second)
	refused("an old code", code, verifier)

	if _, err := e.s.IssueDesktopGrant(ctx, tokenHash(web), u.ID, "short", ""); !errors.Is(err, ErrGrantInvalid) {
		t.Errorf("a short challenge: %v", err)
	}
	code = issue(web)
	failAudit(t, e)
	if _, _, err := e.s.RedeemDesktopGrant(ctx, code, verifier, ""); !errors.Is(err, ErrNotAudited) {
		t.Errorf("without an audit log: %v", err)
	}
	var n int
	if err := e.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 { // the first app session and the last web one
		t.Errorf("%d sessions", n)
	}
}
