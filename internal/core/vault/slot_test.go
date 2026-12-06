package vault

import (
	"bytes"
	"errors"
	"testing"
)

func TestAddKeySlot(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newTestVault(t)

	if err := s.AddKeySlot(ctx, pass, key); !errors.Is(err, ErrSealed) {
		t.Fatalf("uninitialized: got %v, want ErrSealed", err)
	}
	if err := s.Initialize(ctx, InitOptions{Passphrase: pass}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	secretID, err := s.PutSecret(ctx, []byte("bmc password"))
	if err != nil {
		t.Fatalf("put: %v", err)
	}

	for _, tc := range []struct {
		name       string
		passphrase []byte
		key        []byte
		want       error
	}{
		{"wrong passphrase", []byte("not the passphrase at all"), key, ErrUnsealFailed},
		{"empty passphrase", nil, key, ErrUnsealFailed},
		{"long passphrase", bytes.Repeat([]byte("x"), MaxPassphraseLen+1), key, ErrUnsealFailed},
		{"short key", pass, key[:16], ErrInvalidKey},
		{"no key", pass, nil, ErrInvalidKey},
	} {
		if err := s.AddKeySlot(ctx, tc.passphrase, tc.key); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
	if st, _ := s.Status(ctx); len(st.Modes) != 1 {
		t.Fatalf("a refused add left modes %v", st.Modes)
	}

	if err := s.AddKeySlot(ctx, pass, key); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := s.AddKeySlot(ctx, pass, key); !errors.Is(err, ErrSlotExists) {
		t.Fatalf("second add: got %v, want ErrSlotExists", err)
	}

	// The key alone now unseals, and the secrets still open.
	s.Seal()
	if err := s.UnsealWithKey(ctx, key); err != nil {
		t.Fatalf("unseal with key: %v", err)
	}
	got, err := s.GetSecret(ctx, secretID)
	if err != nil || string(got) != "bmc password" {
		t.Fatalf("secret after key unseal: %q, %v", got, err)
	}

	s.Seal()
	if err := s.AddKeySlot(ctx, pass, key); !errors.Is(err, ErrSealed) {
		t.Fatalf("sealed: got %v, want ErrSealed", err)
	}
}

func TestAddKeySlotNeedsTheVaultsPassphrase(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	a, _ := newTestVault(t)
	b, dbB := newTestVault(t)
	if err := a.Initialize(ctx, InitOptions{Passphrase: pass}); err != nil {
		t.Fatalf("initialize a: %v", err)
	}
	if err := b.Initialize(ctx, InitOptions{Passphrase: pass}); err != nil {
		t.Fatalf("initialize b: %v", err)
	}
	// Give b's database a's passphrase slot: the passphrase now unwraps a
	// DEK, but not the one in b's memory.
	slotA, err := a.slot(ctx, ModePassphrase)
	if err != nil {
		t.Fatalf("slot: %v", err)
	}
	if _, err := dbB.ExecContext(ctx, `UPDATE vault_keys SET wrapped_dek = ?, kdf_params = ? WHERE mode = 'passphrase'`,
		slotA.WrappedDEK, string(slotA.KDFParams)); err != nil {
		t.Fatalf("swap slot: %v", err)
	}
	if err := b.AddKeySlot(ctx, pass, key); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("got %v, want ErrUnsealFailed", err)
	}
}

func TestRemoveKeySlot(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newTestVault(t)

	if err := s.RemoveKeySlot(ctx); !errors.Is(err, ErrSealed) {
		t.Fatalf("uninitialized: got %v, want ErrSealed", err)
	}
	if err := s.Initialize(ctx, InitOptions{Passphrase: pass, Key: key}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	secretID, err := s.PutSecret(ctx, []byte("ssh key"))
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	s.Seal()
	if err := s.RemoveKeySlot(ctx); !errors.Is(err, ErrSealed) {
		t.Fatalf("sealed: got %v, want ErrSealed", err)
	}
	if err := s.UnsealWithPassphrase(ctx, pass); err != nil {
		t.Fatalf("unseal: %v", err)
	}
	if err := s.RemoveKeySlot(ctx); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := s.RemoveKeySlot(ctx); !errors.Is(err, ErrModeNotEnabled) {
		t.Fatalf("second remove: got %v, want ErrModeNotEnabled", err)
	}

	s.Seal()
	if err := s.UnsealWithKey(ctx, key); !errors.Is(err, ErrModeNotEnabled) {
		t.Fatalf("key after removal: got %v, want ErrModeNotEnabled", err)
	}
	if err := s.UnsealWithPassphrase(ctx, pass); err != nil {
		t.Fatalf("passphrase after removal: %v", err)
	}
	if got, err := s.GetSecret(ctx, secretID); err != nil || string(got) != "ssh key" {
		t.Fatalf("secret after removal: %q, %v", got, err)
	}
}

func TestRemoveKeySlotKeepsTheLastSlot(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newTestVault(t)
	if err := s.Initialize(ctx, InitOptions{Key: key}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if err := s.RemoveKeySlot(ctx); !errors.Is(err, ErrLastSlot) {
		t.Fatalf("got %v, want ErrLastSlot", err)
	}
	s.Seal()
	if err := s.UnsealWithKey(ctx, key); err != nil {
		t.Fatalf("the key slot is gone: %v", err)
	}
}
