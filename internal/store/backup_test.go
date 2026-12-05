package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

// openBackup opens a backup file on its own, outside the pool of the live DB.
func openBackup(t *testing.T, path string) *DB {
	t.Helper()
	db, err := Open(t.Context(), path)
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func integrityOK(t *testing.T, db *sql.DB) {
	t.Helper()
	var res string
	if err := db.QueryRowContext(t.Context(), `PRAGMA integrity_check`).Scan(&res); err != nil || res != "ok" {
		t.Fatalf("integrity_check = %q, %v", res, err)
	}
}

func TestBackupWhileWriting(t *testing.T) {
	t.Parallel()
	db := openTemp(t)
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, `CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)`); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := db.ExecContext(context.Background(), `INSERT INTO t (v) VALUES (?)`, strings.Repeat("x", i%500)); err != nil {
				t.Errorf("insert: %v", err)
				return
			}
		}
	}()
	dir, err := db.EnsureBackupDir()
	if err != nil {
		t.Fatal(err)
	}
	var infos []BackupInfo
	for i := range 3 {
		info, err := db.Backup(ctx, filepath.Join(dir, fmt.Sprintf("b%d.db", i)))
		if err != nil {
			t.Fatalf("Backup: %v", err)
		}
		infos = append(infos, info)
	}
	close(stop)
	wg.Wait()
	for _, info := range infos {
		if info.Size == 0 || len(info.SHA256) != 64 || info.Name != filepath.Base(info.Path) {
			t.Errorf("info = %+v", info)
		}
		b := openBackup(t, info.Path)
		integrityOK(t, b.DB)
		var n int
		if err := b.QueryRowContext(ctx, `SELECT count(*) FROM t`).Scan(&n); err != nil {
			t.Fatalf("count: %v", err)
		}
	}
}

func TestBackupModes(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix file modes do not apply on Windows")
	}
	db := openTemp(t)
	dir, err := db.EnsureBackupDir()
	if err != nil {
		t.Fatal(err)
	}
	info, err := db.Backup(t.Context(), filepath.Join(dir, "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{dir: 0o700, info.Path: 0o600} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Mode().Perm(); got != want {
			t.Errorf("%s mode = %o, want %o", path, got, want)
		}
	}
}

func TestBackupRefusesExisting(t *testing.T) {
	t.Parallel()
	db := openTemp(t)
	path := filepath.Join(t.TempDir(), "out.db")
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Backup(t.Context(), path); !errors.Is(err, ErrBackupExists) {
		t.Fatalf("err = %v, want ErrBackupExists", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "keep" { // #nosec G304 -- test temp file
		t.Fatalf("existing file changed: %q", b)
	}
}

func TestBackupDirNotADirectory(t *testing.T) {
	t.Parallel()
	db := openTemp(t)
	if err := os.WriteFile(db.BackupDir(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EnsureBackupDir(); err == nil {
		t.Fatal("EnsureBackupDir accepted a file")
	}
}

// preFS is a small schema at 0002; withThree adds 0003, so a database can
// sit at an older version.
var preFS = fstest.MapFS{
	"0001_one.sql": file("CREATE TABLE one (id INTEGER PRIMARY KEY);"),
	"0002_two.sql": file("CREATE TABLE two (id INTEGER PRIMARY KEY);"),
}

func withThree() fstest.MapFS {
	fsys := fstest.MapFS{"0003_three.sql": file("CREATE TABLE three (id INTEGER PRIMARY KEY);")}
	for k, v := range preFS {
		fsys[k] = v
	}
	return fsys
}

func fixedNow(s string) func() time.Time {
	ts, _ := time.Parse(BackupTimeLayout, s)
	return func() time.Time { return ts }
}

func TestPreMigrationBackup(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	t.Run("fresh database gets none", func(t *testing.T) {
		t.Parallel()
		db := openTemp(t)
		pm, err := db.migrateFS(ctx, withThree(), time.Now)
		if err != nil || pm.Backup != nil {
			t.Fatalf("pm = %+v, err = %v", pm, err)
		}
		if _, err := os.Stat(db.BackupDir()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("backup directory created for a fresh database: %v", err)
		}
	})

	t.Run("nothing pending gets none", func(t *testing.T) {
		t.Parallel()
		db := openTemp(t)
		if err := migrate(ctx, db.DB, preFS); err != nil {
			t.Fatal(err)
		}
		pm, err := db.migrateFS(ctx, preFS, time.Now)
		if err != nil || pm.Backup != nil {
			t.Fatalf("pm = %+v, err = %v", pm, err)
		}
	})

	t.Run("older database is backed up before migrating", func(t *testing.T) {
		t.Parallel()
		db := openTemp(t)
		if err := migrate(ctx, db.DB, preFS); err != nil {
			t.Fatal(err)
		}
		pm, err := db.migrateFS(ctx, withThree(), fixedNow("20261205T101112Z"))
		if err != nil {
			t.Fatal(err)
		}
		if pm.Backup == nil || pm.From != 2 || pm.To != 3 || pm.PruneErr != nil {
			t.Fatalf("pm = %+v", pm)
		}
		if want := "pre-migrate-v0002-to-v0003-20261205T101112Z.db"; pm.Backup.Name != want {
			t.Fatalf("name = %q, want %q", pm.Backup.Name, want)
		}
		if filepath.Dir(pm.Backup.Path) != db.BackupDir() {
			t.Fatalf("backup at %s, want in %s", pm.Backup.Path, db.BackupDir())
		}
		if got := appliedVersions(t, db.DB); len(got) != 3 {
			t.Fatalf("live applied = %v, want 3 versions", got)
		}
		b := openBackup(t, pm.Backup.Path)
		integrityOK(t, b.DB)
		if v, err := b.SchemaVersion(ctx); err != nil || v != 2 {
			t.Fatalf("backup schema version = %d, %v; want 2", v, err)
		}
		if tableExists(t, b.DB, "three") {
			t.Fatal("backup holds the new migration")
		}
	})

	t.Run("backup failure refuses to migrate", func(t *testing.T) {
		t.Parallel()
		db := openTemp(t)
		if err := migrate(ctx, db.DB, preFS); err != nil {
			t.Fatal(err)
		}
		var partial string
		db.vacuum = func(_ context.Context, path string) error {
			partial = path
			if err := os.WriteFile(path, []byte("partial"), 0o600); err != nil {
				t.Error(err)
			}
			return errors.New("disk I/O error: no space left on device")
		}
		_, err := db.migrateFS(ctx, withThree(), time.Now)
		if !errors.Is(err, ErrPreMigrationBackup) {
			t.Fatalf("err = %v, want ErrPreMigrationBackup", err)
		}
		if !strings.Contains(err.Error(), db.BackupDir()) || !strings.Contains(err.Error(), "free space") {
			t.Errorf("error does not say where to free space: %v", err)
		}
		if got := appliedVersions(t, db.DB); len(got) != 2 {
			t.Fatalf("applied = %v, want unchanged [1 2]", got)
		}
		if tableExists(t, db.DB, "three") {
			t.Fatal("migration ran after a failed backup")
		}
		if partial == "" {
			t.Fatal("injected vacuum not called")
		}
		if _, err := os.Stat(partial); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("partial backup left behind: %v", err)
		}
	})

	t.Run("unwritable backup directory refuses to migrate", func(t *testing.T) {
		t.Parallel()
		db := openTemp(t)
		if err := migrate(ctx, db.DB, preFS); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(db.BackupDir(), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := db.migrateFS(ctx, withThree(), time.Now); !errors.Is(err, ErrPreMigrationBackup) {
			t.Fatalf("err = %v, want ErrPreMigrationBackup", err)
		}
		if got := appliedVersions(t, db.DB); len(got) != 2 {
			t.Fatalf("applied = %v, want unchanged", got)
		}
	})
}

func TestPreMigrationRetention(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openTemp(t)
	if err := migrate(ctx, db.DB, preFS); err != nil {
		t.Fatal(err)
	}
	dir, err := db.EnsureBackupDir()
	if err != nil {
		t.Fatal(err)
	}
	old := []string{
		"pre-migrate-v0001-to-v0002-20250101T000000Z.db",
		"pre-migrate-v0001-to-v0002-20250102T000000Z.db",
		"pre-migrate-v0001-to-v0002-20250103T000000Z.db",
		"pre-migrate-v0001-to-v0002-20250104T000000Z.db",
	}
	others := []string{"lumarack-20200101T000000Z-v0001.db", "pre-migrate-notes.txt"}
	for _, name := range append(append([]string{}, old...), others...) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pm, err := db.migrateFS(ctx, withThree(), fixedNow("20261205T000000Z"))
	if err != nil || pm.PruneErr != nil {
		t.Fatalf("migrate: %v, prune: %v", err, pm.PruneErr)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, e := range entries {
		got[e.Name()] = true
	}
	want := []string{pm.Backup.Name, old[3], old[2]}
	want = append(want, others...)
	if len(got) != len(want) {
		t.Fatalf("files = %v, want %v", got, want)
	}
	for _, name := range want {
		if !got[name] {
			t.Errorf("%s was deleted", name)
		}
	}
}

func TestBackupNamedRefusesPaths(t *testing.T) {
	t.Parallel()
	db := openTemp(t)
	for _, name := range []string{"", ".", "..", "../x.db", "a/b.db", `a\b.db`, "/tmp/x.db", "C:x.db"} {
		if _, err := db.BackupNamed(t.Context(), name); err == nil {
			t.Errorf("BackupNamed(%q) succeeded", name)
		}
		if err := db.RemoveBackup(name); err == nil {
			t.Errorf("RemoveBackup(%q) succeeded", name)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(db.path), "x.db")); err == nil {
		t.Fatal("a backup was written outside the backup directory")
	}
	info, err := db.BackupNamed(t.Context(), "ok.db")
	if err != nil || filepath.Dir(info.Path) != db.BackupDir() {
		t.Fatalf("BackupNamed: %+v, %v", info, err)
	}
	files, err := db.BackupFiles()
	if err != nil || len(files) != 1 || files[0].Name != "ok.db" || files[0].Size != info.Size {
		t.Fatalf("BackupFiles = %+v, %v", files, err)
	}
	if err := db.RemoveBackup("ok.db"); err != nil {
		t.Fatal(err)
	}
}

// A backup just taken is kept even when older backups carry later names,
// as after a clock that was set ahead.
func TestPreMigrationRetentionKeepsCurrent(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db := openTemp(t)
	if err := migrate(ctx, db.DB, preFS); err != nil {
		t.Fatal(err)
	}
	dir, err := db.EnsureBackupDir()
	if err != nil {
		t.Fatal(err)
	}
	future := []string{
		"pre-migrate-v0001-to-v0002-20300101T000000Z.db",
		"pre-migrate-v0001-to-v0002-20300102T000000Z.db",
		"pre-migrate-v0001-to-v0002-20300103T000000Z.db",
	}
	for _, name := range future {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pm, err := db.migrateFS(ctx, withThree(), fixedNow("20261205T000000Z"))
	if err != nil || pm.PruneErr != nil {
		t.Fatalf("migrate: %v, prune: %v", err, pm.PruneErr)
	}
	for name, want := range map[string]bool{pm.Backup.Name: true, future[2]: true, future[1]: true, future[0]: false} {
		_, err := os.Stat(filepath.Join(dir, name))
		if got := err == nil; got != want {
			t.Errorf("%s exists = %v, want %v", name, got, want)
		}
	}
}

// A file swapped in for the backup while it is written is refused, and
// nothing is left under the final name.
func TestBackupRefusesSwappedFile(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not delete a file the backup holds open, so it cannot be swapped")
	}
	db := openTemp(t)
	dir, err := db.EnsureBackupDir()
	if err != nil {
		t.Fatal(err)
	}
	db.vacuum = func(ctx context.Context, path string) error {
		if err := os.Remove(path); err != nil {
			return err
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			return err
		}
		return db.vacuumInto(ctx, path)
	}
	final := filepath.Join(dir, "x.db")
	if _, err := db.Backup(t.Context(), final); err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Fatalf("err = %v, want a replaced-file refusal", err)
	}
	for _, p := range []string{final, final + partialSuffix} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left behind: %v", p, err)
		}
	}
}

// A .partial file left by a crash is never listed as a backup and is
// deleted once stale; a fresh one, maybe another process's, is kept.
func TestStalePartialFiles(t *testing.T) {
	t.Parallel()
	db := openTemp(t)
	dir, err := db.EnsureBackupDir()
	if err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "lumarack-20261205T000000Z-v0011.db"+partialSuffix)
	fresh := filepath.Join(dir, "lumarack-20261205T000001Z-v0011.db"+partialSuffix)
	for _, p := range []string{stale, fresh} {
		if err := os.WriteFile(p, []byte("half"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * stalePartial)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EnsureBackupDir(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stale partial kept: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("fresh partial deleted: %v", err)
	}
}

func TestBackupDirRefusesWritableByOthers(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix file modes do not apply on Windows")
	}
	db := openTemp(t)
	if err := os.Mkdir(db.BackupDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(db.BackupDir(), 0o770); err != nil { // #nosec G302 -- the wide mode under test
		t.Fatal(err)
	}
	if _, err := db.BackupNamed(t.Context(), "x.db"); err == nil {
		t.Fatal("backup into a group-writable directory succeeded")
	}
}
