package vault

import (
	"bytes"
	"errors"
	"testing"
)

// TestBoundSecret: a bound secret opens only with its binding, never
// through GetSecret, and an unbound secret never opens as a bound one
// until it is replaced with a binding (T8).
func TestBoundSecret(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, db := newTestVault(t)
	if err := s.Initialize(ctx, InitOptions{Key: key}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	bindA, bindB := []byte("owner:a"), []byte("owner:b")

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutBoundSecretTx(ctx, tx, nil, []byte("x")); !errors.Is(err, ErrNoBinding) {
		t.Errorf("no binding = %v, want ErrNoBinding", err)
	}
	if err := s.ReplaceBoundSecretTx(ctx, tx, "id", []byte{}, []byte("x")); !errors.Is(err, ErrNoBinding) {
		t.Errorf("empty binding = %v, want ErrNoBinding", err)
	}
	bound, err := s.PutBoundSecretTx(ctx, tx, bindA, []byte("bound"))
	if err != nil {
		t.Fatalf("PutBoundSecretTx: %v", err)
	}
	// Read through the caller's transaction before it commits.
	if got, err := s.BoundSecret(ctx, tx, bound, bindA); err != nil || string(got) != "bound" {
		t.Fatalf("BoundSecret in tx = %q, %v", got, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	legacy, err := s.PutSecret(ctx, []byte("legacy"))
	if err != nil {
		t.Fatal(err)
	}

	if got, err := s.BoundSecret(ctx, db, bound, bindA); err != nil || string(got) != "bound" {
		t.Fatalf("BoundSecret = %q, %v", got, err)
	}
	for name, f := range map[string]func() ([]byte, error){
		"other binding":           func() ([]byte, error) { return s.BoundSecret(ctx, db, bound, bindB) },
		"bound through GetSecret": func() ([]byte, error) { return s.GetSecret(ctx, bound) },
		"unbound with binding":    func() ([]byte, error) { return s.BoundSecret(ctx, db, legacy, bindA) },
		// The legacy AAD is the ID: a binding equal to it must not open.
		"binding equal to ID": func() ([]byte, error) { return s.BoundSecret(ctx, db, legacy, []byte(legacy)) },
	} {
		if got, err := f(); !errors.Is(err, ErrCorrupt) || got != nil {
			t.Errorf("%s = %q, %v, want ErrCorrupt", name, got, err)
		}
	}
	if _, err := s.BoundSecret(ctx, db, bound, nil); !errors.Is(err, ErrNoBinding) {
		t.Errorf("read without binding = %v, want ErrNoBinding", err)
	}
	if _, err := s.BoundSecret(ctx, db, "missing", bindA); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing = %v, want ErrNotFound", err)
	}

	// Replacing binds a legacy secret.
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceBoundSecretTx(ctx, tx, legacy, bindB, []byte("rebound")); err != nil {
		t.Fatalf("ReplaceBoundSecretTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, err := s.BoundSecret(ctx, db, legacy, bindB); err != nil || !bytes.Equal(got, []byte("rebound")) {
		t.Fatalf("rebound = %q, %v", got, err)
	}

	s.Seal()
	if got, err := s.BoundSecret(ctx, db, bound, bindA); !errors.Is(err, ErrSealed) || got != nil {
		t.Fatalf("sealed = %q, %v, want ErrSealed", got, err)
	}
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := s.PutBoundSecretTx(ctx, tx, bindA, []byte("x")); !errors.Is(err, ErrSealed) {
		t.Errorf("put sealed = %v, want ErrSealed", err)
	}
	if err := s.ReplaceBoundSecretTx(ctx, tx, bound, bindA, []byte("x")); !errors.Is(err, ErrSealed) {
		t.Errorf("replace sealed = %v, want ErrSealed", err)
	}
}
