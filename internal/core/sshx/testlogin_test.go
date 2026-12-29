package sshx

import (
	"errors"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

func typed(t *testing.T, user, password string) credential.Credential {
	t.Helper()
	c, err := credential.TypedLogin(credential.KindSSH, credential.SecretPassword, user, []byte(password), nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestTestLogin: a typed login is tried once over the pinned key, nothing is
// stored or marked used, and the secret stays out of the event (T157).
func TestTestLogin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	d := e.at(epAddr+":22", &device{key: edKey(t), user: "root", password: "typed-right"})
	try := func(actor, user, password string) error {
		return e.s.TestLogin(t.Context(), actor, e.ws, e.host.ID, e.ep.ID, typed(t, user, password))
	}
	// Without a confirmed key nothing is sent, but the key is kept for an
	// admin to compare.
	if err := try(e.admin, "root", "typed-right"); !errors.Is(err, ErrHostKeyUnconfirmed) || d.authTries() != 0 {
		t.Fatalf("unconfirmed: %v, %d tries", err, d.authTries())
	}
	e.wantEvent(t, ActionLoginTest, "failure")
	e.confirmPending(t, e.host.ID, e.ep.ID)

	if err := try(e.admin, "root", "typed-right"); err != nil {
		t.Fatal(err)
	}
	ev := e.wantEvent(t, ActionLoginTest, "success")
	if ev.details["username"] != "root" || strings.Contains(ev.raw, "typed-right") {
		t.Fatalf("event %s", ev.raw)
	}
	before := d.authTries()
	if err := try(e.admin, "root", "typed-wrong"); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong password: %v", err)
	}
	if n := d.authTries() - before; n != 1 {
		t.Fatalf("a wrong password was tried %d times", n)
	}
	if ev = e.wantEvent(t, ActionLoginTest, "failure"); strings.Contains(ev.raw, "typed-wrong") {
		t.Fatalf("event %s", ev.raw)
	}
	if e.cc.count() != 0 {
		t.Fatal("a stored credential was read")
	}
	// Only who may save the login may try one.
	before = d.authTries()
	if err := try(e.oper, "root", "typed-right"); !errors.Is(err, rbac.ErrForbidden) || d.authTries() != before {
		t.Fatalf("operator: %v", err)
	}
	// A changed key stops it before anything is sent.
	d2 := e.at(epAddr+":22", &device{key: edKey(t), user: "root", password: "typed-right"})
	if err := try(e.admin, "root", "typed-right"); !errors.Is(err, ErrHostKeyChanged) || d2.authTries() != 0 {
		t.Fatalf("changed key: %v, %d tries", err, d2.authTries())
	}
	e.vault.Seal()
	if err := try(e.admin, "root", "typed-right"); !errors.Is(err, ErrSealed) {
		t.Fatalf("sealed: %v", err)
	}
}

// TestTestLoginJump: jump hosts use their own stored login, never the typed
// one, and their refusal is not read as one of the target.
func TestTestLoginJump(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	jump, jep := e.mkHost(t, e.ws, "jump", "198.51.100.20")
	jd := e.at("198.51.100.20:22", &device{key: edKey(t), user: "hop", password: "hop-pass", net: e.net})
	p := e.profile(t, "hop", "hop", credential.SecretPassword, []byte("hop-pass"))
	e.override(t, jump.ID, org.Settings{SSHCredentialProfile: &p})
	if _, err := e.connect(t, e.admin, jump.ID, jep.ID); !errors.Is(err, ErrHostKeyUnconfirmed) {
		t.Fatalf("jump key: %v", err)
	}
	e.confirmPending(t, jump.ID, jep.ID)
	e.override(t, e.host.ID, org.Settings{JumpHost: &jump.ID})
	d := e.at(epAddr+":22", &device{key: edKey(t), user: "root", password: "typed-right"})
	login := typed(t, "root", "typed-right")
	try := func() error { return e.s.TestLogin(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, login) }
	if err := try(); !errors.Is(err, ErrHostKeyUnconfirmed) {
		t.Fatalf("target key: %v", err)
	}
	e.confirmPending(t, e.host.ID, e.ep.ID)
	if err := try(); err != nil {
		t.Fatal(err)
	}
	if !e.lastUsed(t, p) {
		t.Error("the jump host's profile was used but is not marked")
	}
	tries := d.authTries()
	jd.password = "changed-meanwhile"
	err := try()
	if _, ok := errors.AsType[*JumpHopError](err); !ok || !errors.Is(err, ErrAuthFailed) || d.authTries() != tries {
		t.Fatalf("jump refusal: %v", err)
	}
}

// TestTestLoginUnclear: a connection lost after the password was sent, and a
// server that wants a second factor, are not a wrong password (T157).
func TestTestLoginUnclear(t *testing.T) {
	t.Parallel()
	for name, dev := range map[string]*device{"dropped": {drop: true}, "second factor": {second: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			dev.key, dev.user, dev.password = edKey(t), "root", "typed-right"
			d := e.at(epAddr+":22", dev)
			try := func() error {
				return e.s.TestLogin(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID, typed(t, "root", "typed-right"))
			}
			if err := try(); !errors.Is(err, ErrHostKeyUnconfirmed) {
				t.Fatal(err)
			}
			e.confirmPending(t, e.host.ID, e.ep.ID)
			if err := try(); !errors.Is(err, ErrTestUnclear) || d.authTries() != 1 {
				t.Fatalf("%v, %d tries", err, d.authTries())
			}
		})
	}
}
