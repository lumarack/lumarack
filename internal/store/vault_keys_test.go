package store

import (
	"path/filepath"
	"testing"
)

// TestRecoverySlotMigration: 0038 keeps the unseal methods of an existing
// vault byte for byte, and the new table still refuses what the old one did.
func TestRecoverySlotMigration(t *testing.T) {
	t.Parallel()
	db, err := Open(t.Context(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	exec := func(q string) error { _, err := db.ExecContext(t.Context(), q); return err }
	sql, err := migrationFiles.ReadFile("migrations/0038_vault_recovery_key.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`CREATE TABLE vault_keys (
		id TEXT PRIMARY KEY, mode TEXT NOT NULL UNIQUE CHECK (mode IN ('passphrase', 'key')), wrapped_dek BLOB NOT NULL,
		kdf_params TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(kdf_params)), CHECK (mode = 'key' OR kdf_params <> '{}')) STRICT`,
		`INSERT INTO vault_keys VALUES ('a', 'passphrase', x'00ff10', '{"t":3}'), ('b', 'key', x'abcd', '{}')`, string(sql)} {
		if err := exec(q); err != nil {
			t.Fatal(err)
		}
	}
	var got string
	if err := db.QueryRowContext(t.Context(), `SELECT group_concat(id || mode || hex(wrapped_dek) || kdf_params, ' ')
		FROM (SELECT * FROM vault_keys ORDER BY id)`).Scan(&got); err != nil || got != `apassphrase00FF10{"t":3} bkeyABCD{}` {
		t.Fatalf("slots after the migration: %s, %v", got, err)
	}
	if err := exec(`INSERT INTO vault_keys VALUES ('c', 'recovery', x'01', '{}')`); err != nil {
		t.Errorf("recovery slot: %v", err)
	}
	for _, bad := range []string{`('d', 'recovery', x'01', '{}')`, `('d', 'other', x'01', '{}')`} {
		if exec(`INSERT INTO vault_keys VALUES `+bad) == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}
