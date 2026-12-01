package vault

import (
	"bytes"
	"errors"
	"testing"
)

func secretCount(t *testing.T, s *Service) int {
	t.Helper()
	var n int
	if err := s.repo.(sqlRepository).db.QueryRowContext(t.Context(), `SELECT count(*) FROM secrets`).Scan(&n); err != nil {
		t.Fatalf("count secrets: %v", err)
	}
	return n
}

func TestSecretTxCommitsAndRollsBackWithCaller(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, db := newTestVault(t)
	if err := s.Initialize(ctx, InitOptions{Key: key}); err != nil {
		t.Fatalf("initialize: %v", err)
	}

	// Rolled back: no row is left behind.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutSecretTx(ctx, tx, []byte("lost")); err != nil {
		t.Fatalf("PutSecretTx: %v", err)
	}
	_ = tx.Rollback()
	if n := secretCount(t, s); n != 0 {
		t.Fatalf("secrets after rollback = %d, want 0", n)
	}

	// Committed: readable, replaceable and deletable in later transactions.
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.PutSecretTx(ctx, tx, []byte("first"))
	if err != nil {
		t.Fatalf("PutSecretTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSecret(ctx, id); err != nil || !bytes.Equal(got, []byte("first")) {
		t.Fatalf("GetSecret = %q, %v", got, err)
	}

	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceSecretTx(ctx, tx, id, []byte("second")); err != nil {
		t.Fatalf("ReplaceSecretTx: %v", err)
	}
	_ = tx.Rollback()
	if got, _ := s.GetSecret(ctx, id); !bytes.Equal(got, []byte("first")) {
		t.Fatalf("after rolled-back replace: %q, want first", got)
	}

	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceSecretTx(ctx, tx, id, []byte("second")); err != nil {
		t.Fatalf("ReplaceSecretTx: %v", err)
	}
	if err := s.DeleteSecretTx(ctx, tx, "no-such-secret"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteSecretTx unknown = %v, want ErrNotFound", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetSecret(ctx, id); !bytes.Equal(got, []byte("second")) {
		t.Fatalf("after replace: %q, want second", got)
	}

	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSecretTx(ctx, tx, id); err != nil {
		t.Fatalf("DeleteSecretTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSecret(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetSecret after delete = %v, want ErrNotFound", err)
	}
}

func TestSecretTxRefusedWhileSealed(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, db := newTestVault(t)
	if err := s.Initialize(ctx, InitOptions{Key: key}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	id, err := s.PutSecret(ctx, []byte("kept"))
	if err != nil {
		t.Fatal(err)
	}
	s.Seal()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := s.PutSecretTx(ctx, tx, []byte("x")); !errors.Is(err, ErrSealed) {
		t.Errorf("PutSecretTx sealed = %v, want ErrSealed", err)
	}
	if err := s.ReplaceSecretTx(ctx, tx, id, []byte("x")); !errors.Is(err, ErrSealed) {
		t.Errorf("ReplaceSecretTx sealed = %v, want ErrSealed", err)
	}
	if err := s.DeleteSecretTx(ctx, tx, id); !errors.Is(err, ErrSealed) {
		t.Errorf("DeleteSecretTx sealed = %v, want ErrSealed", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if n := secretCount(t, s); n != 1 {
		t.Fatalf("secrets = %d, want 1 (nothing written while sealed)", n)
	}
	if _, err := s.PutSecretTx(ctx, nil, bytes.Repeat([]byte{1}, MaxSecretSize+1)); !errors.Is(err, ErrSecretTooLarge) {
		t.Errorf("oversized = %v, want ErrSecretTooLarge", err)
	}
}
