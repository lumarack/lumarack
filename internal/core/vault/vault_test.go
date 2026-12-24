package vault

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

// testCost keeps Argon2id fast in tests; the floor is lowered to match.
// TestParseKDFParamsFloor checks the real defaults and floor.
var testCost = kdfCost{Time: 1, MemoryKiB: 64, Threads: 1}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func newTestVault(t testing.TB) (*Service, *store.DB) {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	s := New(db.DB)
	s.cost, s.floor = testCost, testCost
	s.backupGap = 0
	return s, db
}

func state(t *testing.T, s *Service) State {
	t.Helper()
	st, err := s.Status(t.Context())
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	return st.State
}

var (
	pass = []byte("correct horse battery staple")
	key  = bytes.Repeat([]byte{0x42}, keySize)
)

func TestLifecycle(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newTestVault(t)

	if got := state(t, s); got != StateUninitialized {
		t.Fatalf("new vault state = %v", got)
	}
	if err := s.UnsealWithPassphrase(ctx, pass); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("unseal before init: %v", err)
	}
	if err := s.Initialize(ctx, InitOptions{Passphrase: pass, Key: key}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if got := state(t, s); got != StateUnsealed {
		t.Fatalf("after init state = %v, want unsealed", got)
	}
	if err := s.Initialize(ctx, InitOptions{Passphrase: pass}); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("second initialize: %v", err)
	}
	// While unsealed, unseal is not a passphrase oracle.
	for _, p := range [][]byte{pass, []byte("a wrong passphrase")} {
		if err := s.UnsealWithPassphrase(ctx, p); !errors.Is(err, ErrAlreadyUnsealed) {
			t.Fatalf("unseal while unsealed: %v", err)
		}
	}

	secretID, err := s.PutSecret(ctx, []byte("root:calvin"))
	if err != nil {
		t.Fatalf("put: %v", err)
	}

	s.Seal()
	if got := state(t, s); got != StateSealed {
		t.Fatalf("after seal state = %v", got)
	}
	if _, err := s.GetSecret(ctx, secretID); !errors.Is(err, ErrSealed) {
		t.Fatalf("get while sealed: %v", err)
	}

	for name, unseal := range map[string]func() error{
		"passphrase": func() error { return s.UnsealWithPassphrase(ctx, pass) },
		"key":        func() error { return s.UnsealWithKey(ctx, key) },
	} {
		s.Seal()
		if err := unseal(); err != nil {
			t.Fatalf("unseal with %s: %v", name, err)
		}
		got, err := s.GetSecret(ctx, secretID)
		if err != nil || string(got) != "root:calvin" {
			t.Fatalf("get after %s unseal = %q, %v", name, got, err)
		}
	}
}

func TestUnsealFailures(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newTestVault(t)
	if err := s.Initialize(ctx, InitOptions{Passphrase: pass}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	s.Seal()

	if err := s.UnsealWithPassphrase(ctx, []byte("wrong")); !errors.Is(err, ErrUnsealFailed) {
		t.Errorf("wrong passphrase: %v", err)
	}
	if err := s.UnsealWithKey(ctx, key); !errors.Is(err, ErrModeNotEnabled) {
		t.Errorf("key mode not enabled: %v", err)
	}
	if got := state(t, s); got != StateSealed {
		t.Fatalf("state after failures = %v, want sealed", got)
	}

	k, _ := newTestVault(t)
	if err := k.Initialize(ctx, InitOptions{Key: key}); err != nil {
		t.Fatalf("initialize key vault: %v", err)
	}
	k.Seal()
	for _, bad := range [][]byte{bytes.Repeat([]byte{1}, keySize), key[:16], nil} {
		if err := k.UnsealWithKey(ctx, bad); !errors.Is(err, ErrUnsealFailed) {
			t.Errorf("bad key %x: %v", bad, err)
		}
	}
}

func TestInitializeValidation(t *testing.T) {
	t.Parallel()
	s, _ := newTestVault(t)
	tests := map[string]struct {
		opts InitOptions
		want error
	}{
		"nothing":          {InitOptions{}, ErrNoUnsealMethod},
		"empty passphrase": {InitOptions{Passphrase: []byte{}}, ErrEmptyPassphrase},
		"short passphrase": {InitOptions{Passphrase: []byte("elevenbytes")}, ErrWeakPassphrase},
		"long passphrase":  {InitOptions{Passphrase: bytes.Repeat([]byte("x"), MaxPassphraseLen+1)}, ErrPassphraseTooLong},
		"short key":        {InitOptions{Key: key[:10]}, ErrInvalidKey},
	}
	for name, tc := range tests {
		if err := s.Initialize(t.Context(), tc.opts); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
	if got := state(t, s); got != StateUninitialized {
		t.Fatalf("state after rejected inits = %v", got)
	}
}

func TestTamperedStorage(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, db := newTestVault(t)
	if err := s.Initialize(ctx, InitOptions{Passphrase: pass, Key: key}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	a, _ := s.PutSecret(ctx, []byte("secret a"))
	b, _ := s.PutSecret(ctx, []byte("secret b"))

	// Copy b's ciphertext into a: the record ID is associated data.
	if _, err := db.ExecContext(ctx, `UPDATE secrets SET ciphertext = (SELECT ciphertext FROM secrets WHERE id = ?),
		nonce = (SELECT nonce FROM secrets WHERE id = ?) WHERE id = ?`, b, b, a); err != nil {
		t.Fatalf("swap: %v", err)
	}
	if _, err := s.GetSecret(ctx, a); !errors.Is(err, ErrCorrupt) {
		t.Errorf("moved ciphertext: err = %v, want ErrCorrupt", err)
	}

	// Flip a byte of b's ciphertext.
	if _, err := db.ExecContext(ctx, `UPDATE secrets SET ciphertext = randomblob(length(ciphertext)) WHERE id = ?`, b); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if _, err := s.GetSecret(ctx, b); !errors.Is(err, ErrCorrupt) {
		t.Errorf("tampered ciphertext: err = %v, want ErrCorrupt", err)
	}

	// Tamper with a secret's nonce in the database.
	c, _ := s.PutSecret(ctx, []byte("secret c"))
	if _, err := db.ExecContext(ctx, "UPDATE secrets SET nonce = randomblob(12) WHERE id = ?", c); err != nil {
		t.Fatalf("tamper nonce: %v", err)
	}
	if _, err := s.GetSecret(ctx, c); !errors.Is(err, ErrCorrupt) {
		t.Errorf("tampered nonce: err = %v, want ErrCorrupt", err)
	}

	var passSlot []byte
	if err := db.QueryRowContext(ctx, "SELECT wrapped_dek FROM vault_keys WHERE mode = 'passphrase'").Scan(&passSlot); err != nil {
		t.Fatalf("read slot: %v", err)
	}
	setSlot := func(wrapped []byte) {
		t.Helper()
		if _, err := db.ExecContext(ctx, "UPDATE vault_keys SET wrapped_dek = ? WHERE mode = 'passphrase'", wrapped); err != nil {
			t.Fatalf("set slot: %v", err)
		}
	}

	// Swap the wrapped DEKs between the two slots.
	s.Seal()
	if _, err := db.ExecContext(ctx, `UPDATE vault_keys SET wrapped_dek = (SELECT wrapped_dek FROM vault_keys WHERE mode = 'key') WHERE mode = 'passphrase'`); err != nil {
		t.Fatalf("swap slots: %v", err)
	}
	if err := s.UnsealWithPassphrase(ctx, pass); !errors.Is(err, ErrUnsealFailed) {
		t.Errorf("swapped wrap: err = %v, want ErrUnsealFailed", err)
	}

	// Flip one bit of the wrapped DEK.
	flipped := bytes.Clone(passSlot)
	flipped[len(flipped)-1] ^= 1
	setSlot(flipped)
	if err := s.UnsealWithPassphrase(ctx, pass); !errors.Is(err, ErrUnsealFailed) {
		t.Errorf("flipped wrap: err = %v, want ErrUnsealFailed", err)
	}
	setSlot(passSlot)

	// Oversized KDF parameters stored in the row.
	var orig string
	if err := db.QueryRowContext(ctx, "SELECT kdf_params FROM vault_keys WHERE mode = 'passphrase'").Scan(&orig); err != nil {
		t.Fatalf("read params: %v", err)
	}
	huge := strings.Replace(orig, `"m":64`, `"m":4294967295`, 1)
	if _, err := db.ExecContext(ctx, "UPDATE vault_keys SET kdf_params = ? WHERE mode = 'passphrase'", huge); err != nil {
		t.Fatalf("set huge params: %v", err)
	}
	if err := s.UnsealWithPassphrase(ctx, pass); !errors.Is(err, ErrInvalidKDF) {
		t.Errorf("huge KDF: err = %v, want ErrInvalidKDF", err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE vault_keys SET kdf_params = ? WHERE mode = 'passphrase'", orig); err != nil {
		t.Fatalf("restore params: %v", err)
	}

	// Weaken the stored KDF parameters below the floor.
	var raw string
	if err := db.QueryRowContext(ctx, `SELECT kdf_params FROM vault_keys WHERE mode = 'passphrase'`).Scan(&raw); err != nil {
		t.Fatalf("read params: %v", err)
	}
	weak := strings.Replace(raw, `"t":1`, `"t":0`, 1)
	if _, err := db.ExecContext(ctx, `UPDATE vault_keys SET kdf_params = ? WHERE mode = 'passphrase'`, weak); err != nil {
		t.Fatalf("weaken: %v", err)
	}
	if err := s.UnsealWithPassphrase(ctx, pass); !errors.Is(err, ErrWeakKDF) {
		t.Errorf("weak KDF: err = %v, want ErrWeakKDF", err)
	}
}

func TestSecrets(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, db := newTestVault(t)
	if err := s.Initialize(ctx, InitOptions{Key: key}); err != nil {
		t.Fatalf("initialize: %v", err)
	}

	secretID, err := s.PutSecret(ctx, []byte("v1"))
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	var stored []byte
	if err := db.QueryRowContext(ctx, `SELECT ciphertext FROM secrets WHERE id = ?`, secretID).Scan(&stored); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if bytes.Contains(stored, []byte("v1")) {
		t.Fatal("plaintext stored in the database")
	}

	if err := s.ReplaceSecret(ctx, secretID, []byte("v2")); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if got, err := s.GetSecret(ctx, secretID); err != nil || string(got) != "v2" {
		t.Fatalf("get after replace = %q, %v", got, err)
	}
	var rotated *string
	if err := db.QueryRowContext(ctx, `SELECT rotated_at FROM secrets WHERE id = ?`, secretID).Scan(&rotated); err != nil || rotated == nil {
		t.Fatalf("rotated_at = %v, %v; want set", rotated, err)
	}

	if err := s.DeleteSecret(ctx, secretID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	for name, err := range map[string]error{
		"get":     func() error { _, err := s.GetSecret(ctx, secretID); return err }(),
		"replace": s.ReplaceSecret(ctx, secretID, []byte("x")),
		"delete":  s.DeleteSecret(ctx, secretID),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s missing secret: err = %v, want ErrNotFound", name, err)
		}
	}

	tooBig := make([]byte, MaxSecretSize+1)
	if _, err := s.PutSecret(ctx, tooBig); !errors.Is(err, ErrSecretTooLarge) {
		t.Errorf("put too large: %v", err)
	}
	if err := s.ReplaceSecret(ctx, secretID, tooBig); !errors.Is(err, ErrSecretTooLarge) {
		t.Errorf("replace too large: %v", err)
	}

	s.Seal()
	if _, err := s.PutSecret(ctx, []byte("x")); !errors.Is(err, ErrSealed) {
		t.Errorf("put while sealed: %v", err)
	}
	if err := s.ReplaceSecret(ctx, "any", []byte("x")); !errors.Is(err, ErrSealed) {
		t.Errorf("replace while sealed: %v", err)
	}
	if err := s.DeleteSecret(ctx, "any"); !errors.Is(err, ErrSealed) {
		t.Errorf("delete while sealed: %v", err)
	}
}

func TestChangePassphrase(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newTestVault(t)
	if err := s.Initialize(ctx, InitOptions{Passphrase: pass}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	secretID, _ := s.PutSecret(ctx, []byte("kept"))
	next := []byte("a new passphrase")

	if err := s.ChangePassphrase(ctx, []byte("wrong"), next, nil); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("wrong current: %v", err)
	}
	if err := s.ChangePassphrase(ctx, pass, nil, nil); !errors.Is(err, ErrEmptyPassphrase) {
		t.Fatalf("empty next: %v", err)
	}
	if err := s.ChangePassphrase(ctx, pass, pass, nil); !errors.Is(err, ErrSamePassphrase) {
		t.Fatalf("same passphrase: %v", err)
	}
	// A change whose event cannot be written does not happen.
	noAudit := errors.New("no audit")
	if err := s.ChangePassphrase(ctx, pass, next, func(context.Context, *sql.Tx) error { return noAudit }); !errors.Is(err, noAudit) {
		t.Fatalf("change without its event: %v", err)
	}
	if err := s.CheckPassphrase(ctx, next); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("the unrecorded change took effect: %v", err)
	}
	if err := s.CheckPassphrase(ctx, pass); err != nil {
		t.Fatalf("check: %v", err)
	}
	if err := s.ChangePassphrase(ctx, pass, next, nil); err != nil {
		t.Fatalf("change: %v", err)
	}

	s.Seal()
	if err := s.UnsealWithPassphrase(ctx, pass); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("old passphrase still works: %v", err)
	}
	if err := s.UnsealWithPassphrase(ctx, next); err != nil {
		t.Fatalf("new passphrase: %v", err)
	}
	if got, err := s.GetSecret(ctx, secretID); err != nil || string(got) != "kept" {
		t.Fatalf("secret after change = %q, %v", got, err)
	}

	if err := s.ChangePassphrase(ctx, next, []byte("short"), nil); !errors.Is(err, ErrWeakPassphrase) {
		t.Fatalf("short next: %v", err)
	}

	// While sealed it must not reveal whether a passphrase is right.
	s.Seal()
	for _, current := range [][]byte{next, []byte("a wrong passphrase")} {
		if err := s.ChangePassphrase(ctx, current, pass, nil); !errors.Is(err, ErrSealed) {
			t.Fatalf("change while sealed: %v", err)
		}
	}
}

func TestNoSecretsInFormattedOutput(t *testing.T) {
	t.Parallel()
	s, _ := newTestVault(t)
	if err := s.Initialize(t.Context(), InitOptions{Key: key}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, s); got != "vault.Service" {
			t.Errorf("%s formats as %q", format, got)
		}
	}
}

func TestConcurrentUse(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newTestVault(t)
	if err := s.Initialize(ctx, InitOptions{Key: key}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	secretID, _ := s.PutSecret(ctx, []byte("shared"))

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 20 {
				switch i % 4 {
				case 0:
					s.Seal()
					_ = s.UnsealWithKey(ctx, key)
					continue
				case 1:
					if _, err := s.PutSecret(ctx, []byte("new")); err != nil && !errors.Is(err, ErrSealed) {
						t.Errorf("put: %v", err)
					}
					continue
				case 2:
					if err := s.ReplaceSecret(ctx, secretID, []byte("shared")); err != nil && !errors.Is(err, ErrSealed) {
						t.Errorf("replace: %v", err)
					}
					continue
				}
				got, err := s.GetSecret(ctx, secretID)
				if err != nil && !errors.Is(err, ErrSealed) {
					t.Errorf("get: %v", err)
				}
				if err == nil && string(got) != "shared" {
					t.Errorf("get = %q", got)
				}
			}
		})
	}
	wg.Wait()
}

func TestConcurrentInitialize(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newTestVault(t)

	opts := []InitOptions{{Passphrase: pass}, {Key: key}, {Passphrase: pass, Key: key}, {Key: key}}
	errs := make([]error, len(opts))
	var wg sync.WaitGroup
	for i, o := range opts {
		wg.Go(func() { errs[i] = s.Initialize(ctx, o) })
	}
	wg.Wait()

	succeeded := 0
	for _, err := range errs {
		if err == nil {
			succeeded++
		}
	}
	if succeeded != 1 {
		t.Fatalf("%d initializations succeeded (%v), want exactly 1", succeeded, errs)
	}
}

func TestConcurrentChangePassphraseAndSeal(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newTestVault(t)
	if err := s.Initialize(ctx, InitOptions{Passphrase: pass, Key: key}); err != nil {
		t.Fatalf("initialize: %v", err)
	}

	var wg sync.WaitGroup
	current, next := pass, []byte("the other passphrase")
	wg.Go(func() {
		for range 10 {
			switch err := s.ChangePassphrase(ctx, current, next, nil); {
			case err == nil:
				current, next = next, current
			case !errors.Is(err, ErrSealed):
				t.Errorf("change: %v", err)
			}
		}
	})
	wg.Go(func() {
		for range 10 {
			s.Seal()
			_ = s.UnsealWithKey(ctx, key)
		}
	})
	wg.Wait()

	s.Seal()
	if err := s.UnsealWithPassphrase(ctx, current); err != nil {
		t.Fatalf("passphrase after concurrent changes: %v", err)
	}
}

func TestSetupWithPassphrase(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newTestVault(t)

	if err := s.SetupWithPassphrase(ctx, pass); err != nil {
		t.Fatalf("first setup: %v", err)
	}
	if got := state(t, s); got != StateUnsealed {
		t.Fatalf("state after setup = %v", got)
	}
	// A retried setup verifies the passphrase instead of initializing again.
	if err := s.SetupWithPassphrase(ctx, pass); err != nil {
		t.Fatalf("retry with the same passphrase: %v", err)
	}
	if err := s.SetupWithPassphrase(ctx, []byte("a different passphrase")); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("retry with another passphrase: err = %v, want ErrUnsealFailed", err)
	}
	// A wrong passphrase never seals a running vault.
	if got := state(t, s); got != StateUnsealed {
		t.Fatalf("state after wrong retry = %v, want unsealed", got)
	}
	// A sealed vault is unsealed by a retry with the right passphrase only.
	s.Seal()
	if err := s.SetupWithPassphrase(ctx, []byte("a different passphrase")); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("sealed retry with another passphrase: %v", err)
	}
	if err := s.SetupWithPassphrase(ctx, pass); err != nil {
		t.Fatalf("sealed retry: %v", err)
	}
	if got := state(t, s); got != StateUnsealed {
		t.Fatalf("state after sealed retry = %v", got)
	}
	if err := s.SetupWithPassphrase(ctx, []byte("short")); !errors.Is(err, ErrWeakPassphrase) {
		t.Fatalf("short passphrase: %v", err)
	}
}
