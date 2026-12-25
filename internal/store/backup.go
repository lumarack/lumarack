package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

// BackupDirName is the directory under the data directory that holds
// backups (T6.1 Decision 6).
const BackupDirName = "backups"

// BackupTimeLayout is the UTC time in backup file names.
const BackupTimeLayout = "20060102T150405Z"

// KeepPreMigration is how many pre-migration backups are kept.
const KeepPreMigration = 3

// Backup errors.
var (
	// ErrBackupExists means the target file already exists. Backup never
	// overwrites a file. The error also matches fs.ErrExist.
	ErrBackupExists = errors.New("backup file already exists")
	// ErrPreMigrationBackup means the backup before migrating failed, so
	// nothing was migrated.
	ErrPreMigrationBackup = errors.New("backup before migrating failed; nothing was migrated")
)

// preMigrationName matches the files written before migrations.
var preMigrationName = regexp.MustCompile(`^pre-migrate-v\d{4}-to-v\d{4}-(\d{8}T\d{6}Z)\.db$`)

// BackupInfo describes a written backup file.
type BackupInfo struct {
	Path   string
	Name   string
	Size   int64
	SHA256 string
}

// PreMigration reports the backup taken before migrating. Backup is nil
// when no migration was pending on a database that had applied ones.
type PreMigration struct {
	Backup *BackupInfo
	From   int
	To     int
	// PruneErr is a failure to delete old pre-migration backups after the
	// migration succeeded. It does not undo the migration.
	PruneErr error
}

// BackupDir is the backup directory beside the database.
func (db *DB) BackupDir() string {
	return filepath.Join(filepath.Dir(db.path), BackupDirName)
}

// partialSuffix marks a backup still being written. Listings and
// retention ignore it; a file left by a crash is deleted after
// stalePartial.
const (
	partialSuffix = ".partial"
	stalePartial  = time.Hour
)

// EnsureBackupDir creates the backup directory with mode 0700 if needed
// and returns it. It refuses a path that is not a directory, including a
// symbolic link, and on Unix a directory that group or others can write,
// where another user could swap a backup file. It deletes .partial files
// older than an hour, left by a crash.
func (db *DB) EnsureBackupDir() (string, error) {
	dir := db.BackupDir()
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("creating backup directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", fmt.Errorf("checking backup directory: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("backup directory %s is not a directory", dir)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("backup directory %s is writable by other users (mode %04o); run chmod 700 on it",
			dir, info.Mode().Perm())
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if (!strings.HasSuffix(e.Name(), partialSuffix) && !strings.Contains(e.Name(), partialSuffix+"-")) || !e.Type().IsRegular() {
				continue
			}
			if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > stalePartial {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	return dir, nil
}

// SchemaVersion is the highest applied migration, or 0.
func (db *DB) SchemaVersion(ctx context.Context) (int, error) {
	var v int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&v); err != nil {
		return 0, fmt.Errorf("reading schema version: %w", err)
	}
	return v, nil
}

// Backup writes a consistent copy of the live database to path with
// VACUUM INTO. The copy goes to path+".partial", created empty with mode
// 0600 and O_EXCL first, so SQLite never creates it with a wider mode and
// never writes an existing file or link. After the copy it must still be
// the file created (not swapped for a link), it is hashed and flushed,
// and only then hard-linked to path, which fails if path exists
// (ErrBackupExists). So a file under the final name is always complete;
// on any failure nothing is left.
func (db *DB) Backup(ctx context.Context, path string) (BackupInfo, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return BackupInfo{}, fmt.Errorf("backup path: %w", err)
	}
	if _, err := os.Lstat(abs); err == nil {
		return BackupInfo{}, fmt.Errorf("%s: %w", abs, ErrBackupExists)
	}
	tmp := abs + partialSuffix
	f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- server-chosen name or the local admin's --out
	if errors.Is(err, fs.ErrExist) {
		return BackupInfo{}, fmt.Errorf("%w: %w", ErrBackupExists, err)
	}
	if err != nil {
		return BackupInfo{}, fmt.Errorf("creating backup file: %w", err)
	}
	info, err := db.fillBackup(ctx, f, tmp)
	if cerr := f.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("closing backup: %w", cerr)
	}
	if err == nil {
		if err = os.Link(tmp, abs); errors.Is(err, fs.ErrExist) {
			err = fmt.Errorf("%w: %w", ErrBackupExists, err)
		} else if err != nil {
			err = fmt.Errorf("naming backup: %w", err)
		}
	}
	_ = os.Remove(tmp)
	if err != nil {
		return BackupInfo{}, err
	}
	info.Path, info.Name = abs, filepath.Base(abs)
	return info, nil
}

// fillBackup copies the database into tmp, which f holds open, and hashes
// and flushes it through f.
func (db *DB) fillBackup(ctx context.Context, f *os.File, tmp string) (BackupInfo, error) {
	created, err := f.Stat()
	if err != nil {
		return BackupInfo{}, fmt.Errorf("checking backup file: %w", err)
	}
	vacuum := db.vacuum
	if vacuum == nil {
		vacuum = db.vacuumInto
	}
	if err := vacuum(ctx, tmp); err != nil {
		return BackupInfo{}, fmt.Errorf("writing backup: %w", err)
	}
	if now, err := os.Lstat(tmp); err != nil || !now.Mode().IsRegular() || !os.SameFile(created, now) {
		return BackupInfo{}, errors.New("writing backup: the backup file was replaced while it was written")
	}
	// Hash, and flush to disk before anyone relies on the copy (a
	// migration runs right after a pre-migration backup).
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return BackupInfo{}, fmt.Errorf("reading backup: %w", err)
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return BackupInfo{}, fmt.Errorf("reading backup: %w", err)
	}
	if err := f.Sync(); err != nil {
		return BackupInfo{}, fmt.Errorf("syncing backup: %w", err)
	}
	return BackupInfo{Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// vacuumInto copies the database into the existing empty file at abs. The
// path is a bound parameter, never formatted into SQL. It is absolute, so
// it never starts with "file:" and is not read as a URI.
func (db *DB) vacuumInto(ctx context.Context, abs string) error {
	_, err := db.ExecContext(ctx, `VACUUM INTO ?`, abs)
	return err
}

// Compact writes the database file anew, so that rows which were replaced or
// deleted are not left in its free pages or in the WAL. It needs free space of
// the database's size and holds up writers while it runs.
func (db *DB) Compact(ctx context.Context) error {
	if _, err := db.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("compacting the database: %w", err)
	}
	// A reader in the way is an answer here, not an error.
	var busy, frames, done int
	if err := db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &done); err != nil {
		return fmt.Errorf("compacting the database: %w", err)
	}
	if busy != 0 {
		return errors.New("compacting the database: somebody reads the old pages")
	}
	return nil
}

// BackupNamed writes a backup as name in the backup directory, creating
// the directory if needed. name must be a plain file name.
func (db *DB) BackupNamed(ctx context.Context, name string) (BackupInfo, error) {
	if !plainName(name) {
		return BackupInfo{}, fmt.Errorf("backup name %q is not a plain file name", name)
	}
	dir, err := db.EnsureBackupDir()
	if err != nil {
		return BackupInfo{}, err
	}
	return db.Backup(ctx, filepath.Join(dir, name))
}

// BackupFiles lists the regular files in the backup directory, with name
// and size only.
func (db *DB) BackupFiles() ([]BackupInfo, error) {
	dir, err := db.EnsureBackupDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("listing backups: %w", err)
	}
	var out []BackupInfo
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, BackupInfo{Path: filepath.Join(dir, e.Name()), Name: e.Name(), Size: info.Size()})
	}
	return out, nil
}

// RemoveBackup deletes the file name from the backup directory.
func (db *DB) RemoveBackup(name string) error {
	if !plainName(name) {
		return fmt.Errorf("backup name %q is not a plain file name", name)
	}
	if err := os.Remove(filepath.Join(db.BackupDir(), name)); err != nil {
		return fmt.Errorf("deleting backup: %w", err)
	}
	return nil
}

// plainName reports whether name is a single local path element.
func plainName(name string) bool {
	return name != "" && name != "." && name != ".." && filepath.Base(name) == name &&
		filepath.IsLocal(name) && !strings.ContainsAny(name, `/\:`)
}

// MigrateReport applies all embedded migrations. When migrations are
// pending on a database that already has applied ones, it first writes
// backups/pre-migrate-v<from>-to-v<to>-<UTC>.db, and refuses to migrate
// if that fails (ErrPreMigrationBackup). There is no way to skip it.
func (db *DB) MigrateReport(ctx context.Context) (PreMigration, error) {
	return db.migrateFS(ctx, embeddedMigrations(), time.Now)
}

func (db *DB) migrateFS(ctx context.Context, fsys fs.FS, now func() time.Time) (PreMigration, error) {
	var pm PreMigration
	err := migrateWith(ctx, db.DB, fsys, func(ctx context.Context, from, to int) error {
		pm.From, pm.To = from, to
		name := fmt.Sprintf("pre-migrate-v%04d-to-v%04d-%s.db", from, to, now().UTC().Format(BackupTimeLayout))
		info, err := db.BackupNamed(ctx, name)
		if err == nil {
			pm.Backup = &info
			return nil
		}
		return fmt.Errorf("%w: %w; free space in %s or move old backups away", ErrPreMigrationBackup, err, db.BackupDir())
	})
	if err != nil {
		return pm, err
	}
	if pm.Backup != nil {
		pm.PruneErr = prunePreMigration(db.BackupDir(), pm.Backup.Name, KeepPreMigration)
	}
	return pm, nil
}

// prunePreMigration keeps current, the backup just taken, and the newest
// keep-1 other pre-migration backups, ordered by the time in their names,
// and deletes the rest. current is never deleted, even if a clock set
// ahead earlier gave older files later names. Only regular files whose
// names match the pattern are considered.
func prunePreMigration(dir, current string, keep int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("listing backups: %w", err)
	}
	type file struct{ name, ts string }
	var files []file
	for _, e := range entries {
		m := preMigrationName.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() || e.Name() == current {
			continue
		}
		files = append(files, file{name: e.Name(), ts: m[1]})
	}
	slices.SortFunc(files, func(a, b file) int {
		return cmp.Or(cmp.Compare(b.ts, a.ts), cmp.Compare(b.name, a.name))
	})
	var errs []error
	for i := keep - 1; i < len(files); i++ {
		if err := os.Remove(filepath.Join(dir, files[i].name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("deleting old backup: %w", err))
		}
	}
	return errors.Join(errs...)
}

// SealFunc writes an encrypted form of snapshot, a consistent copy of the
// database, to w.
type SealFunc func(ctx context.Context, w io.Writer, snapshot io.Reader) error

// snapshotPrefix names the plaintext snapshot an encrypted backup is made
// from. It ends in partialSuffix, so a crash leaves nothing that is listed
// as a backup, and EnsureBackupDir deletes it later.
const snapshotPrefix = "snapshot-*"

// SealedBackup writes an encrypted backup of the live database to path
// (T6.1 Decision 5). The plaintext snapshot is taken with VACUUM INTO into
// a 0600 temporary file in the backup directory (0700), never beside path;
// the copy's sessions are deleted and the copy vacuumed again so that no
// session hash survives in free pages. seal encrypts it into
// path+".partial" (0600, O_EXCL), which is hashed, flushed and hard-linked
// to path only when complete; an existing path is never replaced
// (ErrBackupExists). The snapshot is deleted on success and on failure,
// and so is the partial file.
func (db *DB) SealedBackup(ctx context.Context, path string, seal SealFunc) (BackupInfo, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return BackupInfo{}, fmt.Errorf("backup path: %w", err)
	}
	if _, err := os.Lstat(abs); err == nil {
		return BackupInfo{}, fmt.Errorf("%s: %w", abs, ErrBackupExists)
	}
	snap, err := db.scrubbedSnapshot(ctx)
	if err != nil {
		return BackupInfo{}, err
	}
	defer removeSnapshot(snap)

	in, err := os.Open(snap) // #nosec G304 -- a temporary file this process created in the backup directory
	if err != nil {
		return BackupInfo{}, fmt.Errorf("reading snapshot: %w", err)
	}
	defer func() { _ = in.Close() }()
	if fi, err := in.Stat(); err != nil || !fi.Mode().IsRegular() {
		return BackupInfo{}, errors.New("reading snapshot: not a regular file")
	}

	tmp := abs + partialSuffix
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- server-chosen name or the local admin's --out
	if errors.Is(err, fs.ErrExist) {
		return BackupInfo{}, fmt.Errorf("%w: %w", ErrBackupExists, err)
	}
	if err != nil {
		return BackupInfo{}, fmt.Errorf("creating backup file: %w", err)
	}
	h := sha256.New()
	cw := &countWriter{w: io.MultiWriter(out, h)}
	err = seal(ctx, cw, in)
	if err == nil {
		if err = out.Sync(); err != nil {
			err = fmt.Errorf("syncing backup: %w", err)
		}
	}
	if cerr := out.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("closing backup: %w", cerr)
	}
	if err == nil {
		if err = os.Link(tmp, abs); errors.Is(err, fs.ErrExist) {
			err = fmt.Errorf("%w: %w", ErrBackupExists, err)
		} else if err != nil {
			err = fmt.Errorf("naming backup: %w", err)
		}
	}
	_ = os.Remove(tmp)
	if err != nil {
		return BackupInfo{}, err
	}
	return BackupInfo{Path: abs, Name: filepath.Base(abs), Size: cw.n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// SealedBackupNamed writes an encrypted backup as name in the backup
// directory. name must be a plain file name.
func (db *DB) SealedBackupNamed(ctx context.Context, name string, seal SealFunc) (BackupInfo, error) {
	if !plainName(name) {
		return BackupInfo{}, fmt.Errorf("backup name %q is not a plain file name", name)
	}
	dir, err := db.EnsureBackupDir()
	if err != nil {
		return BackupInfo{}, err
	}
	return db.SealedBackup(ctx, filepath.Join(dir, name), seal)
}

// scrubbedSnapshot copies the database into a new 0600 file in the backup
// directory and deletes the copy's sessions. It returns the file's path;
// the caller removes it with removeSnapshot.
func (db *DB) scrubbedSnapshot(ctx context.Context) (string, error) {
	dir, err := db.EnsureBackupDir()
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, snapshotPrefix+partialSuffix) // 0600, O_EXCL
	if err != nil {
		return "", fmt.Errorf("creating snapshot: %w", err)
	}
	snap := f.Name()
	created, err := f.Stat()
	_ = f.Close()
	if err == nil {
		err = db.snapshotInto(ctx, snap, created)
	}
	if err != nil {
		removeSnapshot(snap)
		return "", err
	}
	return snap, nil
}

func (db *DB) snapshotInto(ctx context.Context, snap string, created fs.FileInfo) error {
	vacuum := db.vacuum
	if vacuum == nil {
		vacuum = db.vacuumInto
	}
	if err := vacuum(ctx, snap); err != nil {
		return fmt.Errorf("writing snapshot: %w", err)
	}
	if now, err := os.Lstat(snap); err != nil || !now.Mode().IsRegular() || !os.SameFile(created, now) {
		return errors.New("writing snapshot: the snapshot file was replaced while it was written")
	}
	if strings.ContainsAny(snap, "?#%") {
		return fmt.Errorf("snapshot path: %w", ErrUnsafePath)
	}
	// A journal and temporary tables in memory, so that no plaintext lands
	// in a -wal or -journal file or in the system temp directory (the copy
	// is thrown away on any failure), and secure
	// delete, so that the deleted rows are overwritten as well.
	dsn := "file:" + filepath.ToSlash(snap) + "?_pragma=journal_mode(MEMORY)&_pragma=temp_store(MEMORY)&_pragma=secure_delete(1)"
	c, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("opening snapshot: %w", err)
	}
	defer func() { _ = c.Close() }()
	c.SetMaxOpenConns(1)
	if _, err := c.ExecContext(ctx, `DELETE FROM sessions`); err != nil {
		return fmt.Errorf("clearing sessions in snapshot: %w", err)
	}
	if _, err := c.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("compacting snapshot: %w", err)
	}
	if err := c.Close(); err != nil {
		return fmt.Errorf("closing snapshot: %w", err)
	}
	return nil
}

// removeSnapshot deletes a snapshot and any journal SQLite left beside it.
func removeSnapshot(snap string) {
	for _, p := range []string{snap, snap + "-journal", snap + "-wal", snap + "-shm"} {
		_ = os.Remove(p)
	}
}

// countWriter counts the bytes written through it.
type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// OpenBackupFile opens name in the backup directory for reading. It must
// be a plain name of a regular file, not a link, and the file opened must
// be the one checked. The caller closes it.
func (db *DB) OpenBackupFile(name string) (*os.File, BackupInfo, error) {
	if !plainName(name) {
		return nil, BackupInfo{}, fmt.Errorf("backup name %q is not a plain file name: %w", name, fs.ErrNotExist)
	}
	path := filepath.Join(db.BackupDir(), name)
	before, err := os.Lstat(path)
	if err != nil {
		return nil, BackupInfo{}, fmt.Errorf("opening backup: %w", err)
	}
	if !before.Mode().IsRegular() {
		return nil, BackupInfo{}, fmt.Errorf("opening backup: not a regular file: %w", fs.ErrNotExist)
	}
	f, err := os.Open(path) // #nosec G304 -- a plain name in the backup directory, checked above
	if err != nil {
		return nil, BackupInfo{}, fmt.Errorf("opening backup: %w", err)
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		_ = f.Close()
		return nil, BackupInfo{}, fmt.Errorf("opening backup: the file changed while it was opened: %w", fs.ErrNotExist)
	}
	return f, BackupInfo{Path: path, Name: name, Size: after.Size()}, nil
}
