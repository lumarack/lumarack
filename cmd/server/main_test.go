package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenStoreCreatesAndMigrates(t *testing.T) {
	t.Parallel()
	dataDir := filepath.Join(t.TempDir(), "data")

	// The second open must find the schema already applied.
	applied := -1
	for range 2 {
		db, err := openStore(t.Context(), dataDir)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		var n int
		if err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM schema_migrations").Scan(&n); err != nil {
			t.Fatalf("count migrations: %v", err)
		}
		if n < 1 || (applied >= 0 && n != applied) {
			t.Fatalf("applied migrations = %d (previous open: %d)", n, applied)
		}
		applied = n
		if err := db.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, dbFileName)); err != nil {
		t.Fatalf("database file: %v", err)
	}
}
