package credential

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

type heldEnv struct {
	lockedEnv
	t *testing.T
}

func (e heldEnv) hold(ctx context.Context, to PasswordPlace, password string) error {
	return e.s.HoldPassword(ctx, e.ops, e.ws, e.host, e.p.ID, to, []byte(password))
}

// send takes the password for to and says how the server answered.
func (e heldEnv) send(ctx context.Context, to PasswordPlace, right string) string {
	e.t.Helper()
	b, done, ok := e.s.SecondPassword(ctx, e.ops, e.p, to)
	if !ok {
		return ""
	}
	done(string(b) == right, string(b) != right)
	return string(b)
}

func (e heldEnv) want(ctx context.Context, what string, to PasswordPlace, right, want string) {
	e.t.Helper()
	if got := e.send(ctx, to, right); got != want {
		e.t.Fatalf("%s: sent %q, want %q", what, got, want)
	}
}

func place(n string) PasswordPlace {
	return PasswordPlace{User: "ops", Confirmed: time.Unix(1, 0), Address: Address{Host: "192.0.2." + n, Port: 22, Key: "SHA256:" + n, Endpoint: "e" + n}}
}

// TestSecondPasswordOneUser (T226): in an app of one user a password serves
// every host with the login; one that worked at a host stays there, and one
// that stops working is sent nowhere else.
func TestSecondPasswordOneUser(t *testing.T) {
	t.Parallel()
	e := heldEnv{newLockedEnv(t), t}
	ctx := WithKeySession(t.Context(), KeySession{ID: "s", OneUser: true})
	a, b, c := place("1"), place("2"), place("3")
	if err := e.hold(ctx, a, "pw-a"); err != nil {
		t.Fatal(err)
	}
	e.want(ctx, "typed there", a, "pw-a", "pw-a")
	e.want(ctx, "another host", c, "pw-a", "pw-a")
	e.want(ctx, "a host with its own", b, "pw-b", "pw-a")
	e.want(ctx, "which is not sent again", b, "pw-b", "")
	added, other, moved := place("4"), a, a
	added.Confirmed = time.Now().Add(time.Hour)
	e.want(ctx, "a server confirmed later", added, "pw-a", "")
	other.User = "bob"
	e.want(ctx, "another user", other, "pw-a", "")
	moved.Key, moved.Confirmed = "SHA256:new", added.Confirmed
	e.want(ctx, "a new key at the same address", moved, "pw-a", "")
	if err := e.hold(ctx, b, "pw-b"); err != nil {
		t.Fatal(err)
	}
	e.want(ctx, "its own", b, "pw-b", "pw-b")
	e.want(ctx, "the first keeps its own", a, "pw-a", "pw-a")
	e.want(ctx, "changed on the servers", a, "new", "pw-a")
	e.want(ctx, "so no other host gets it", c, "new", "pw-b")
}

// TestSecondPasswordShared: on a server a password goes only to the place it
// was typed for, with the key that place showed first.
func TestSecondPasswordShared(t *testing.T) {
	t.Parallel()
	e := heldEnv{newLockedEnv(t), t}
	alive := true
	ctx := at(t, "s", func(context.Context) bool { return alive })
	a, b := place("1"), place("2")
	if err := e.hold(ctx, a, "pw"); err != nil {
		t.Fatal(err)
	}
	e.want(ctx, "another host", b, "pw", "")
	e.want(ctx, "its host", a, "pw", "pw")
	moved, other := a, a
	moved.Host, other.Key = "192.0.2.9", "SHA256:other"
	e.want(ctx, "another address", moved, "pw", "")
	e.want(ctx, "another key", other, "pw", "")
	e.want(at(t, "s2", nil), "another session", a, "pw", "")
	e.want(t.Context(), "no session", a, "pw", "")
	e.want(WithAnyOpenKey(t.Context()), "a schedule", a, "pw", "pw")
	changed := e.p
	changed.Revision++
	if _, _, ok := e.s.SecondPassword(ctx, e.ops, changed, a); ok {
		t.Fatal("the login changed")
	}
	if _, _, ok := e.s.SecondPassword(ctx, "somebody", e.p, a); ok {
		t.Fatal("another user")
	}
	alive = false
	e.s.keys.sweep(t.Context(), time.Now())
	e.want(ctx, "after the session", a, "pw", "")
	alive = true
	if err := e.hold(ctx, a, "pw"); err != nil {
		t.Fatal(err)
	}
	e.s.DropOpenKeys()
	e.want(ctx, "after sealing", a, "pw", "")
}

// wantOneOf lets eight connections at once try a password that is wrong at to.
func (e heldEnv) wantOneOf(ctx context.Context, to PasswordPlace) {
	e.t.Helper()
	sent := make(chan string, 8)
	for range cap(sent) {
		go func() {
			b, done, ok := e.s.SecondPassword(ctx, e.ops, e.p, to)
			if ok {
				time.Sleep(5 * time.Millisecond)
				done(false, true)
			}
			sent <- string(b)
		}()
	}
	n := 0
	for range cap(sent) {
		if <-sent != "" {
			n++
		}
	}
	if n != 1 {
		e.t.Fatalf("sent %d times", n)
	}
}

// TestSecondPasswordOnce: many connections at once try a new password one
// after the other, so a wrong one is sent once; after three refusals no other
// is taken for a while.
func TestSecondPasswordOnce(t *testing.T) {
	t.Parallel()
	e := heldEnv{newLockedEnv(t), t}
	ctx := WithKeySession(t.Context(), KeySession{ID: "s", OneUser: true})
	for range passwordTries {
		if err := e.hold(ctx, place("1"), "wrong"); err != nil {
			t.Fatal(err)
		}
		e.wantOneOf(ctx, place("1"))
	}
	if err := e.hold(ctx, place("1"), "right"); !errors.Is(err, ErrPasswordTries) {
		t.Fatalf("after %d refusals: %v", passwordTries, err)
	}
	for _, bad := range []string{"", "a\nb"} {
		if err := (heldEnv{newLockedEnv(t), t}).hold(ctx, place("1"), bad); !errors.Is(err, ErrInvalidPassword) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}

// TestSecondPasswordBurst: different passwords for one login, tried at many
// places at once, stop after three refusals.
func TestSecondPasswordBurst(t *testing.T) {
	t.Parallel()
	e := heldEnv{newLockedEnv(t), t}
	ctx := at(t, "s", nil)
	const n = 9
	for i := range n {
		if err := e.hold(ctx, place(strconv.Itoa(i+1)), "guess-"+strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	sent := make(chan bool, n)
	for i := range n {
		go func() {
			_, done, ok := e.s.SecondPassword(ctx, e.ops, e.p, place(strconv.Itoa(i+1)))
			if ok {
				time.Sleep(5 * time.Millisecond)
				done(false, true)
			}
			sent <- ok
		}()
	}
	count := 0
	for range n {
		if <-sent {
			count++
		}
	}
	if count != passwordTries || len(e.s.keys.running) != 0 {
		t.Fatalf("%d sent, %d running", count, len(e.s.keys.running))
	}
}

// TestSecondPasswordOnceElsewhere: one that worked at a host is still tried by
// one connection at a time at the next.
func TestSecondPasswordOnceElsewhere(t *testing.T) {
	t.Parallel()
	e := heldEnv{newLockedEnv(t), t}
	ctx := WithKeySession(t.Context(), KeySession{ID: "s", OneUser: true})
	if err := e.hold(ctx, place("1"), "pw"); err != nil {
		t.Fatal(err)
	}
	e.want(ctx, "typed there", place("1"), "pw", "pw")
	e.wantOneOf(ctx, place("2"))
	if n := len(e.s.keys.refusals[[2]string{e.ops, e.p.ID}]); n != 1 {
		t.Fatalf("counted %d times", n)
	}
	e.want(ctx, "still good there", place("1"), "pw", "pw")
}

// TestSecondPasswordUnclear: a connection that ends without an answer uses up
// a password that never worked, and one that did at the second time.
func TestSecondPasswordUnclear(t *testing.T) {
	t.Parallel()
	e := heldEnv{newLockedEnv(t), t}
	ctx := at(t, "s", nil)
	a := place("1")
	unclear := func(kept bool) {
		t.Helper()
		_, done, ok := e.s.SecondPassword(ctx, e.ops, e.p, a)
		if !ok {
			t.Fatal("not held")
		}
		if got := done(false, false); got != kept {
			t.Fatalf("kept %v, want %v", got, kept)
		}
	}
	for _, worked := range []bool{false, true} {
		if err := e.hold(ctx, a, "pw"); err != nil {
			t.Fatal(err)
		}
		if worked {
			e.want(ctx, "right", a, "pw", "pw")
			unclear(true)
		}
		unclear(false)
		e.want(ctx, "used up", a, "pw", "")
	}
}

// TestHoldPasswordRefused: only for a host the user may connect to, in its
// workspace, and while the vault is open; what is held is never printed.
func TestHoldPasswordRefused(t *testing.T) {
	t.Parallel()
	e := heldEnv{newLockedEnv(t), t}
	ctx := at(t, "s", nil)
	stranger := e.member(t, e.workspace(t, "B"), rbac.RoleAdmin)
	if err := e.s.HoldPassword(ctx, stranger, e.ws, e.host, e.p.ID, place("1"), []byte("pw")); !errors.Is(err, rbac.ErrNotMember) {
		t.Fatalf("stranger: %v", err)
	}
	if err := e.hold(t.Context(), place("1"), "pw"); !errors.Is(err, ErrKeyLocked) {
		t.Fatalf("no session: %v", err)
	}
	e.vault.Seal()
	if err := e.hold(ctx, place("1"), "pw"); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("sealed: %v", err)
	}
	c := Credential{SecretType: SecretPrivateKey, Secret: []byte("k"), Second: []byte("the-second")}
	for _, f := range []string{"%v", "%+v", "%#v", "%s"} {
		if out := fmt.Sprintf(f, c) + fmt.Sprintf(f, &heldPassword{secret: []byte("the-second")}); strings.Contains(out, "the-second") {
			t.Fatalf("%s prints it: %s", f, out)
		}
	}
}
