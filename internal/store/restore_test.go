package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLatestVersion(t *testing.T) {
	t.Parallel()
	db := migratedDB(t)
	got, err := db.SchemaVersion(t.Context())
	if err != nil || got != LatestVersion() || got < 11 {
		t.Fatalf("schema %d, latest %d, %v", got, LatestVersion(), err)
	}
}

// TestOpenRestore: it opens an existing regular file only, creates no
// journal file, and IntegrityCheck tells a sound database from a damaged
// one.
func TestOpenRestore(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := OpenRestore(t.Context(), filepath.Join(dir, "missing.db")); err == nil {
		t.Error("missing file opened")
	}
	if _, err := os.Stat(filepath.Join(dir, "missing.db")); !errors.Is(err, os.ErrNotExist) {
		t.Error("OpenRestore created a file")
	}
	if _, err := OpenRestore(t.Context(), filepath.Join(dir, "a?b.db")); !errors.Is(err, ErrUnsafePath) {
		t.Errorf("unsafe path: %v", err)
	}

	src := migratedDB(t)
	path := filepath.Join(dir, "copy.db")
	if _, err := src.Backup(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	db, err := OpenRestore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.IntegrityCheck(t.Context()); err != nil {
		t.Fatalf("integrity: %v", err)
	}
	if _, err := db.ExecContext(t.Context(), `DELETE FROM sessions`); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-journal", "-wal"} {
		if _, err := os.Stat(path + suffix); err == nil {
			t.Errorf("%s written", suffix)
		}
	}
	_ = db.Close()

	data, err := os.ReadFile(path) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	for i := 4096 * 2; i < len(data) && i < 4096*6; i++ { // damage pages after the schema page
		data[i] ^= 0x5a
	}
	if err := os.WriteFile(path, data, 0o600); err != nil { // #nosec G703 -- test temp file
		t.Fatal(err)
	}
	db, err = OpenRestore(t.Context(), path)
	if err == nil {
		err = db.IntegrityCheck(t.Context())
		_ = db.Close()
	}
	if err == nil {
		t.Error("damaged database passed")
	}
}
