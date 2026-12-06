package desktop

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/vault"
)

var testPass = []byte("correct horse battery staple")

// fakeVault models the vault's slots and seal state.
type fakeVault struct {
	mu         sync.Mutex
	init       bool
	unsealed   bool
	passphrase []byte
	key        []byte // nil: no key slot
	seals      int
}

func (v *fakeVault) Status(context.Context) (vault.Status, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	st := vault.Status{State: vault.StateUninitialized}
	if v.init {
		st.State = vault.StateSealed
		st.Modes = []vault.Mode{vault.ModePassphrase}
		if v.key != nil {
			st.Modes = append(st.Modes, vault.ModeKey)
		}
		if v.unsealed {
			st.State = vault.StateUnsealed
		}
	}
	return st, nil
}

type fakePending struct {
	v         *fakeVault
	committed bool
	discarded bool
}

func (p *fakePending) Commit() error {
	p.committed = true
	p.v.mu.Lock()
	defer p.v.mu.Unlock()
	p.v.unsealed = true
	return nil
}

func (p *fakePending) Discard() { p.discarded = true }

func (v *fakeVault) PrepareUnsealWithKey(_ context.Context, key []byte) (PendingUnseal, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	switch {
	case v.unsealed:
		return nil, vault.ErrAlreadyUnsealed
	case v.key == nil:
		return nil, vault.ErrModeNotEnabled
	case !bytes.Equal(key, v.key):
		return nil, vault.ErrUnsealFailed
	}
	return &fakePending{v: v}, nil
}

func (v *fakeVault) Seal() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.unsealed = false
	v.seals++
}

func (v *fakeVault) AddKeySlot(_ context.Context, passphrase, key []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	switch {
	case !v.unsealed:
		return vault.ErrSealed
	case !bytes.Equal(passphrase, v.passphrase):
		return vault.ErrUnsealFailed
	case v.key != nil:
		return vault.ErrSlotExists
	}
	v.key = bytes.Clone(key)
	return nil
}

func (v *fakeVault) RemoveKeySlot(context.Context) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	switch {
	case !v.unsealed:
		return vault.ErrSealed
	case v.key == nil:
		return vault.ErrModeNotEnabled
	}
	v.key = nil
	return nil
}

type fakeAuth struct {
	v       *fakeVault
	mu      sync.Mutex
	done    bool
	tokens  int
	invalid map[string]bool
}

func (a *fakeAuth) SetupComplete(context.Context) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.done, nil
}

func (a *fakeAuth) SetupLocal(_ context.Context, passphrase []byte) (auth.User, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.done {
		return auth.User{}, auth.ErrSetupDone
	}
	if len(passphrase) < vault.MinPassphraseLen {
		return auth.User{}, vault.ErrWeakPassphrase
	}
	a.v.mu.Lock()
	a.v.init, a.v.unsealed, a.v.passphrase = true, true, bytes.Clone(passphrase)
	a.v.mu.Unlock()
	a.done = true
	return auth.User{ID: "u1", Username: auth.LocalUsername, InstanceAdmin: true}, nil
}

func (a *fakeAuth) LocalUser(context.Context) (auth.User, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.done {
		return auth.User{}, auth.ErrNotFound
	}
	return auth.User{ID: "u1", Username: auth.LocalUsername, InstanceAdmin: true}, nil
}

func (a *fakeAuth) LocalSession(context.Context) (string, auth.Session, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.done {
		return "", auth.Session{}, auth.ErrNotFound
	}
	a.tokens++
	return fmt.Sprintf("token-%d", a.tokens), auth.Session{}, nil
}

func (a *fakeAuth) Check(_ context.Context, token string) (auth.Session, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.invalid[token] {
		return auth.Session{}, auth.ErrSessionInvalid
	}
	return auth.Session{}, nil
}

type fakeKeychain struct {
	mu        sync.Mutex
	available bool
	items     map[string][]byte
	setErr    error
}

func (k *fakeKeychain) Available() bool { return k.available }

func (k *fakeKeychain) Get(target string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, ok := k.items[target]
	if !ok {
		return nil, ErrNoKey
	}
	return bytes.Clone(v), nil
}

func (k *fakeKeychain) Set(target string, secret []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.setErr != nil {
		return k.setErr
	}
	k.items[target] = bytes.Clone(secret)
	return nil
}

func (k *fakeKeychain) Delete(target string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.items, target)
	return nil
}

type fakeAudit struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
}

func (a *fakeAudit) Append(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, e)
	return nil
}

func (a *fakeAudit) results(action string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, e := range a.events {
		if e.Action == action {
			r := e.Result
			if reason, ok := e.Details["reason"].(string); ok {
				r += ":" + reason
			}
			out = append(out, r)
		}
	}
	return out
}

type env struct {
	s     *Service
	v     *fakeVault
	a     *fakeAuth
	k     *fakeKeychain
	log   *fakeAudit
	clock *time.Time
}

func newEnv(t *testing.T) env {
	t.Helper()
	v := &fakeVault{}
	a := &fakeAuth{v: v, invalid: map[string]bool{}}
	k := &fakeKeychain{available: true, items: map[string][]byte{}}
	log := &fakeAudit{}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	e := env{v: v, a: a, k: k, log: log, clock: &now}
	e.s = New(Config{Vault: v, Auth: a, Audit: log, Keychain: k, DataDir: t.TempDir(), Now: func() time.Time { return *e.clock }})
	return e
}

func TestSetupWithKeychainUnlocksAtLaunch(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	st, err := e.s.Status(ctx)
	if err != nil || !st.SetupRequired || !st.KeychainAvailable || st.KeychainEnabled {
		t.Fatalf("status before setup = %+v, %v", st, err)
	}
	if err := e.s.Setup(ctx, testPass, true); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if err := e.s.Setup(ctx, testPass, true); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("second setup: got %v, want ErrSetupDone", err)
	}
	stored, err := e.k.Get(e.s.target)
	if err != nil || len(stored) != keySize || !bytes.Equal(stored, e.v.key) {
		t.Fatalf("keychain holds %x, vault key %x, %v", stored, e.v.key, err)
	}
	if bytes.Equal(stored, testPass) || bytes.Contains(stored, testPass) {
		t.Fatal("the keychain holds the passphrase")
	}
	if st, _ := e.s.Status(ctx); st.SetupRequired || !st.KeychainEnabled || st.Vault != vault.StateUnsealed {
		t.Fatalf("status after setup = %+v", st)
	}

	// The next launch: sealed, then unlocked from the keychain.
	e.v.Seal()
	if err := e.s.Unlock(ctx); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if st, _ := e.s.Status(ctx); st.Vault != vault.StateUnsealed {
		t.Fatalf("still %v after unlock", st.Vault)
	}
	// Already unsealed: nothing to do, nothing recorded.
	if err := e.s.Unlock(ctx); err != nil {
		t.Fatalf("second unlock: %v", err)
	}
	if got := e.log.results(ActionUnseal); !slices.Equal(got, []string{"success"}) {
		t.Fatalf("unseal events = %v", got)
	}
	if got := e.log.results(ActionSetup); !slices.Equal(got, []string{"success", "failure:setup_done"}) {
		t.Fatalf("setup events = %v", got)
	}
}

func TestSetupWithoutKeychain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if err := e.s.Setup(ctx, testPass, false); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if len(e.k.items) != 0 || e.v.key != nil {
		t.Fatal("setup without the keychain stored a key")
	}
	e.v.Seal()
	if err := e.s.Unlock(ctx); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if st, _ := e.s.Status(ctx); st.Vault != vault.StateSealed {
		t.Fatalf("passphrase-only vault is %v after Unlock", st.Vault)
	}
	if got := e.log.results(ActionUnseal); len(got) != 0 {
		t.Fatalf("unseal events = %v", got)
	}
}

func TestSetupRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if err := e.s.Setup(ctx, []byte("short"), false); !errors.Is(err, vault.ErrWeakPassphrase) {
		t.Fatalf("weak passphrase: got %v", err)
	}
	e.k.available = false
	if err := e.s.Setup(ctx, testPass, true); !errors.Is(err, ErrKeychainUnavailable) {
		t.Fatalf("no keychain: got %v", err)
	}
	if done, _ := e.a.SetupComplete(ctx); done {
		t.Fatal("a refused setup completed")
	}
	// Refusals are audited, with a fixed reason and never the passphrase.
	want := []string{"failure:invalid_passphrase", "failure:keychain_unavailable"}
	if got := e.log.results(ActionSetup); !slices.Equal(got, want) {
		t.Fatalf("setup events = %v, want %v", got, want)
	}
}

func TestSetupKeychainFailureKeepsSetup(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.k.setErr = errors.New("credential manager is broken")
	err := e.s.Setup(ctx, testPass, true)
	if !errors.Is(err, ErrKeychainFailed) {
		t.Fatalf("got %v, want ErrKeychainFailed", err)
	}
	if done, _ := e.a.SetupComplete(ctx); !done {
		t.Fatal("setup was undone")
	}
	if e.v.key != nil {
		t.Fatal("the key slot stayed although the keychain write failed")
	}
}

func TestUnlockFailures(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for _, tc := range []struct {
		name    string
		breakIt func(e env)
		want    string
	}{
		{"no key", func(e env) { delete(e.k.items, e.s.target) }, "failure:no_key"},
		{"wrong key", func(e env) { e.k.items[e.s.target] = bytes.Repeat([]byte{1}, keySize) }, "failure:wrong_key"},
		{"no keychain", func(e env) { e.k.available = false }, "failure:keychain_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			if err := e.s.Setup(ctx, testPass, true); err != nil {
				t.Fatalf("setup: %v", err)
			}
			e.v.Seal()
			tc.breakIt(e)
			if err := e.s.Unlock(ctx); err == nil {
				t.Fatal("unlock succeeded")
			}
			if st, _ := e.s.Status(ctx); st.Vault != vault.StateSealed {
				t.Fatalf("vault is %v", st.Vault)
			}
			if got := e.log.results(ActionUnseal); !slices.Equal(got, []string{tc.want}) {
				t.Fatalf("unseal events = %v, want [%s]", got, tc.want)
			}
		})
	}
}

func TestUnlockNeedsTheAuditEvent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if err := e.s.Setup(ctx, testPass, true); err != nil {
		t.Fatalf("setup: %v", err)
	}
	e.v.Seal()
	e.log.err = errors.New("disk full")
	if err := e.s.Unlock(ctx); err == nil {
		t.Fatal("unlock succeeded without its audit event")
	}
	if st, _ := e.s.Status(ctx); st.Vault != vault.StateSealed {
		t.Fatalf("vault is %v", st.Vault)
	}
}

func TestSetKeychain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if err := e.s.SetKeychain(ctx, "u1", true, testPass); !errors.Is(err, ErrNotSetUp) {
		t.Fatalf("before setup: got %v", err)
	}
	if err := e.s.Setup(ctx, testPass, false); err != nil {
		t.Fatalf("setup: %v", err)
	}

	wrong := []byte("not the passphrase at all")
	if err := e.s.SetKeychain(ctx, "u1", true, wrong); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: got %v", err)
	}
	// Within the gap even the right passphrase is refused unchecked.
	if err := e.s.SetKeychain(ctx, "u1", true, testPass); !errors.Is(err, ErrTooSoon) {
		t.Fatalf("too soon: got %v", err)
	}
	if e.v.key != nil || len(e.k.items) != 0 {
		t.Fatal("a refused enable stored a key")
	}
	*e.clock = e.clock.Add(passphraseGap)
	if err := e.s.SetKeychain(ctx, "u1", true, testPass); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if err := e.s.SetKeychain(ctx, "u1", true, testPass); !errors.Is(err, vault.ErrSlotExists) {
		t.Fatalf("second enable: got %v", err)
	}
	first := bytes.Clone(e.v.key)

	e.v.Seal()
	if err := e.s.SetKeychain(ctx, "u1", false, nil); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("disable while sealed: got %v", err)
	}
	if _, err := e.k.Get(e.s.target); err != nil {
		t.Fatal("a refused disable deleted the key")
	}
	if err := e.s.Unlock(ctx); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if err := e.s.SetKeychain(ctx, "u1", false, nil); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if e.v.key != nil || len(e.k.items) != 0 {
		t.Fatal("disable left a key behind")
	}
	// Disabling twice is fine.
	if err := e.s.SetKeychain(ctx, "u1", false, nil); err != nil {
		t.Fatalf("second disable: %v", err)
	}
	// A new enable makes a new key.
	if err := e.s.SetKeychain(ctx, "u1", true, testPass); err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	if bytes.Equal(first, e.v.key) {
		t.Fatal("re-enabling reused the old key")
	}

	want := []string{"failure:wrong_passphrase", "failure:too_soon", "success", "failure:already_enabled",
		"failure:sealed", "success", "success", "success"}
	if got := e.log.results(ActionKeychain); !slices.Equal(got, want) {
		t.Fatalf("keychain events = %v\nwant %v", got, want)
	}
	for _, ev := range e.log.events {
		if ev.Action == ActionKeychain && ev.UserID != "u1" {
			t.Fatalf("event without the user: %+v", ev)
		}
	}
}

func TestLock(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if err := e.s.Setup(ctx, testPass, false); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if err := e.s.Lock(ctx, "u1"); err != nil {
		t.Fatalf("lock: %v", err)
	}
	if st, _ := e.s.Status(ctx); st.Vault != vault.StateSealed {
		t.Fatalf("vault is %v", st.Vault)
	}
	if got := e.log.results(ActionSeal); !slices.Equal(got, []string{"success"}) {
		t.Fatalf("seal events = %v", got)
	}
	// A failing audit write still seals.
	if err := e.s.Unlock(ctx); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	e.v.unsealed = true
	e.log.err = errors.New("disk full")
	if err := e.s.Lock(ctx, "u1"); err == nil {
		t.Fatal("lock hid the audit failure")
	}
	if st, _ := e.s.Status(ctx); st.Vault != vault.StateSealed {
		t.Fatalf("vault is %v after a lock whose event failed", st.Vault)
	}
}

func TestSessionToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if _, err := e.s.SessionToken(ctx); !errors.Is(err, ErrNotSetUp) {
		t.Fatalf("before setup: got %v", err)
	}
	if err := e.s.Setup(ctx, testPass, false); err != nil {
		t.Fatalf("setup: %v", err)
	}
	first, err := e.s.SessionToken(ctx)
	if err != nil || first == "" {
		t.Fatalf("token: %q, %v", first, err)
	}
	again, _ := e.s.SessionToken(ctx)
	if again != first {
		t.Fatalf("a live session was replaced: %q then %q", first, again)
	}
	e.a.invalid[first] = true
	next, err := e.s.SessionToken(ctx)
	if err != nil || next == first {
		t.Fatalf("an ended session was not replaced: %q, %v", next, err)
	}
	for _, f := range []string{e.s.String(), e.s.GoString()} {
		if strings.Contains(f, "token") {
			t.Fatalf("formatted service shows the token: %s", f)
		}
	}
}

func TestKeychainTarget(t *testing.T) {
	t.Parallel()
	a, b := t.TempDir(), t.TempDir()
	if KeychainTarget(a) == KeychainTarget(b) {
		t.Fatal("two data directories share a keychain target")
	}
	if KeychainTarget(a) != KeychainTarget(a+"/.") {
		t.Fatal("the target depends on the spelling of the path")
	}
	if !strings.HasPrefix(KeychainTarget(a), "Lumarack/vault-key/") || len(KeychainTarget(a)) != len("Lumarack/vault-key/")+16 {
		t.Fatalf("target = %q", KeychainTarget(a))
	}
}
