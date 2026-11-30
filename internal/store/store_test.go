package store

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"testing/fstest"
)

func openTemp(t *testing.T) *DB {
	t.Helper()
	db, err := Open(t.Context(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestOpenSettings(t *testing.T) {
	t.Parallel()
	db := openTemp(t)
	db.SetMaxOpenConns(3)

	// Hold several connections at once so the pragmas are checked on more
	// than one pooled connection.
	for i := range 3 {
		conn, err := db.Conn(t.Context())
		if err != nil {
			t.Fatalf("conn %d: %v", i, err)
		}
		defer func() { _ = conn.Close() }()

		var mode string
		if err := conn.QueryRowContext(t.Context(), "PRAGMA journal_mode").Scan(&mode); err != nil {
			t.Fatalf("journal_mode: %v", err)
		}
		if mode != "wal" {
			t.Errorf("conn %d: journal_mode = %q, want wal", i, mode)
		}
		var fk int
		if err := conn.QueryRowContext(t.Context(), "PRAGMA foreign_keys").Scan(&fk); err != nil {
			t.Fatalf("foreign_keys: %v", err)
		}
		if fk != 1 {
			t.Errorf("conn %d: foreign_keys = %d, want 1", i, fk)
		}
	}
}

func TestOpenCreatesPrivateFile(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix file modes do not apply on Windows")
	}
	path := filepath.Join(t.TempDir(), "test.db")
	db, err := Open(t.Context(), path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("file mode = %o, want 600", perm)
	}
}

func appliedVersions(t *testing.T, db *sql.DB) []int {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), "SELECT version FROM schema_migrations ORDER BY version")
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var versions []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			t.Fatalf("scan: %v", err)
		}
		versions = append(versions, v)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	return versions
}

func tableExists(t *testing.T, db *sql.DB, name string) bool {
	t.Helper()
	var n int
	err := db.QueryRowContext(t.Context(),
		"SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?", name).Scan(&n)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	return n == 1
}

func file(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }

func TestMigrate(t *testing.T) {
	t.Parallel()

	base := fstest.MapFS{
		"0001_one.sql": file("CREATE TABLE one (id INTEGER PRIMARY KEY);"),
		"0002_two.sql": file("CREATE TABLE two (id INTEGER PRIMARY KEY);"),
	}

	t.Run("applies in order and is idempotent", func(t *testing.T) {
		t.Parallel()
		db := openTemp(t)
		for range 2 {
			if err := migrate(t.Context(), db.DB, base); err != nil {
				t.Fatalf("migrate: %v", err)
			}
		}
		if got := appliedVersions(t, db.DB); len(got) != 2 || got[0] != 1 || got[1] != 2 {
			t.Fatalf("applied = %v, want [1 2]", got)
		}
	})

	t.Run("failed migration is rolled back", func(t *testing.T) {
		t.Parallel()
		db := openTemp(t)
		fsys := fstest.MapFS{
			"0001_one.sql": base["0001_one.sql"],
			"0002_bad.sql": file("CREATE TABLE half (id INTEGER); NOT VALID SQL;"),
		}
		if err := migrate(t.Context(), db.DB, fsys); err == nil {
			t.Fatal("migrate succeeded, want error")
		}
		if got := appliedVersions(t, db.DB); len(got) != 1 || got[0] != 1 {
			t.Fatalf("applied = %v, want [1]", got)
		}
		if tableExists(t, db.DB, "half") {
			t.Fatal("table from the failed migration exists")
		}
	})

	t.Run("edited migration is rejected", func(t *testing.T) {
		t.Parallel()
		db := openTemp(t)
		if err := migrate(t.Context(), db.DB, base); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		edited := fstest.MapFS{
			"0001_one.sql": file("CREATE TABLE one (id INTEGER PRIMARY KEY, x TEXT);"),
			"0002_two.sql": base["0002_two.sql"],
		}
		if err := migrate(t.Context(), db.DB, edited); !errors.Is(err, ErrMigrationChanged) {
			t.Fatalf("err = %v, want ErrMigrationChanged", err)
		}
	})

	t.Run("unknown applied version is rejected", func(t *testing.T) {
		t.Parallel()
		db := openTemp(t)
		if err := migrate(t.Context(), db.DB, base); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		older := fstest.MapFS{"0001_one.sql": base["0001_one.sql"]}
		if err := migrate(t.Context(), db.DB, older); !errors.Is(err, ErrUnknownMigration) {
			t.Fatalf("err = %v, want ErrUnknownMigration", err)
		}
	})

	t.Run("invalid file names are rejected", func(t *testing.T) {
		t.Parallel()
		for name, fsys := range map[string]fstest.MapFS{
			"bad name":  {"one.sql": file("SELECT 1;")},
			"version 0": {"0000_zero.sql": file("SELECT 1;")},
			"duplicate": {"0001_a.sql": file("SELECT 1;"), "0001_b.sql": file("SELECT 1;")},
		} {
			db := openTemp(t)
			if err := migrate(t.Context(), db.DB, fsys); err == nil {
				t.Errorf("%s: migrate succeeded, want error", name)
			}
		}
	})
}

func TestOpenRejectsUnsafePath(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"a?mode=memory", "a#b", "a%20b"} {
		path := filepath.Join(t.TempDir(), name)
		if _, err := Open(t.Context(), path); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("Open(%q) err = %v, want ErrUnsafePath", name, err)
		}
		if _, err := os.Stat(path); err == nil {
			t.Errorf("Open(%q) created a file", name)
		}
	}
}
