package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// sessionMarker is a session ID that must not survive in an encrypted
// backup's snapshot, not even in free pages.
var sessionMarker = strings.Repeat("5e55", 16)

func seedSessions(t *testing.T, db *DB) {
	t.Helper()
	ctx := t.Context()
	for _, q := range []string{
		`CREATE TABLE sessions (id TEXT PRIMARY KEY, pad TEXT)`,
		`CREATE TABLE kept (v TEXT)`,
		`INSERT INTO kept VALUES ('inventory')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO sessions VALUES (?, ?)`, sessionMarker, strings.Repeat("p", 3000)); err != nil {
		t.Fatal(err)
	}
}

// plainSeal "encrypts" by copying, so the test can read the snapshot.
func plainSeal(_ context.Context, w io.Writer, snapshot io.Reader) error {
	_, err := io.Copy(w, snapshot)
	return err
}

// TestSealedBackup: the snapshot handed to seal is a consistent copy with
// no session left in it, the result is a 0600 file under the final name
// with its size and hash, and no snapshot or partial file stays behind
// (T6.1 Decision 5; T53).
func TestSealedBackup(t *testing.T) {
	t.Parallel()
	db := openTemp(t)
	seedSessions(t, db)
	info, err := db.SealedBackupNamed(t.Context(), "x.lrbk", plainSeal)
	if err != nil {
		t.Fatalf("SealedBackupNamed: %v", err)
	}
	raw, err := os.ReadFile(info.Path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if info.Name != "x.lrbk" || info.Size != int64(len(raw)) || info.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("info = %+v, file %d bytes", info, len(raw))
	}
	if bytes.Contains(raw, []byte(sessionMarker)) {
		t.Error("a session ID survives in the snapshot")
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(info.Path); fi.Mode().Perm() != 0o600 {
			t.Errorf("mode = %04o", fi.Mode().Perm())
		}
	}
	assertOnlyFiles(t, db.BackupDir(), "x.lrbk")
	snap := openBackup(t, info.Path)
	integrityOK(t, snap.DB)
	var sessions, kept int
	if err := snap.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM kept)`).Scan(&sessions, &kept); err != nil {
		t.Fatal(err)
	}
	if sessions != 0 || kept != 1 {
		t.Errorf("sessions = %d, kept = %d", sessions, kept)
	}
	// The live database keeps its sessions.
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM sessions`).Scan(&sessions); err != nil || sessions != 1 {
		t.Errorf("live sessions = %d, %v", sessions, err)
	}
}

// TestSealedBackupFailureLeavesNothing: a failing seal, an existing target
// and a failing snapshot each leave no file but the ones there before.
func TestSealedBackupFailureLeavesNothing(t *testing.T) {
	t.Parallel()
	db := openTemp(t)
	seedSessions(t, db)
	ctx := t.Context()
	boom := errors.New("boom")
	_, err := db.SealedBackupNamed(ctx, "a.lrbk", func(_ context.Context, w io.Writer, s io.Reader) error {
		_, _ = io.CopyN(w, s, 100)
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	assertOnlyFiles(t, db.BackupDir())

	if _, err := db.SealedBackupNamed(ctx, "b.lrbk", plainSeal); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SealedBackupNamed(ctx, "b.lrbk", plainSeal); !errors.Is(err, ErrBackupExists) {
		t.Errorf("existing: %v", err)
	}
	db.vacuum = func(context.Context, string) error { return boom }
	if _, err := db.SealedBackupNamed(ctx, "c.lrbk", plainSeal); !errors.Is(err, boom) {
		t.Errorf("snapshot failure: %v", err)
	}
	assertOnlyFiles(t, db.BackupDir(), "b.lrbk")
	if _, err := db.SealedBackupNamed(ctx, "../d.lrbk", plainSeal); err == nil {
		t.Error("a path was accepted as a name")
	}
}

// TestOpenBackupFile: only a plain name of a regular file opens.
func TestOpenBackupFile(t *testing.T) {
	t.Parallel()
	db := openTemp(t)
	seedSessions(t, db)
	info, err := db.SealedBackupNamed(t.Context(), "x.lrbk", plainSeal)
	if err != nil {
		t.Fatal(err)
	}
	f, got, err := db.OpenBackupFile("x.lrbk")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if got.Size != info.Size {
		t.Errorf("size = %d, want %d", got.Size, info.Size)
	}
	for _, name := range []string{"missing.lrbk", "../test.db", "", "."} {
		if _, _, err := db.OpenBackupFile(name); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if err := os.Mkdir(filepath.Join(db.BackupDir(), "dir.lrbk"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.OpenBackupFile("dir.lrbk"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("directory: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(info.Path, filepath.Join(db.BackupDir(), "link.lrbk")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := db.OpenBackupFile("link.lrbk"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("link: %v", err)
		}
	}
}

func assertOnlyFiles(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("files in %s = %v, want %v", dir, got, want)
	}
}
