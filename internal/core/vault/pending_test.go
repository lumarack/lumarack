package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A prepared unseal takes effect only on Commit; Discard drops it.
func TestPrepareUnseal(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newTestVault(t)
	if err := s.Initialize(ctx, InitOptions{Passphrase: pass}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	s.Seal()

	if _, err := s.PrepareUnsealWithPassphrase(ctx, []byte("wrong passphrase!")); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	p, err := s.PrepareUnsealWithPassphrase(ctx, pass)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if got := state(t, s); got != StateSealed {
		t.Fatalf("after prepare: %v, want sealed", got)
	}
	for _, f := range []string{"%v", "%+v", "%#v", "%x", "%d"} {
		if got := fmt.Sprintf(f, p); got != "vault.PendingUnseal" {
			t.Errorf("%s formats as %q", f, got)
		}
	}
	if b, _ := json.Marshal(p); !strings.Contains(string(b), "vault.PendingUnseal") {
		t.Errorf("json = %s", b)
	}
	p.Discard()
	if err := p.Commit(); !errors.Is(err, ErrSealed) {
		t.Fatalf("commit after discard: %v", err)
	}
	if got := state(t, s); got != StateSealed {
		t.Fatalf("after discard: %v, want sealed", got)
	}

	// Two prepared unseals: the first commit wins, the second is refused.
	a, err := s.PrepareUnsealWithPassphrase(ctx, pass)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.PrepareUnsealWithPassphrase(ctx, pass)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if err := b.Commit(); !errors.Is(err, ErrAlreadyUnsealed) {
		t.Fatalf("second commit: %v", err)
	}
	if err := a.Commit(); !errors.Is(err, ErrSealed) {
		t.Fatalf("commit twice: %v", err)
	}
	if _, err := s.PrepareUnsealWithPassphrase(ctx, pass); !errors.Is(err, ErrAlreadyUnsealed) {
		t.Fatalf("prepare while unsealed: %v", err)
	}
	if _, err := s.GetSecret(ctx, "missing"); errors.Is(err, ErrSealed) {
		t.Fatal("vault still sealed after commit")
	}
}
