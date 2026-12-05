package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/store"
)

// storeSnapshots adapts *store.DB to the backup service.
type storeSnapshots struct{ *store.DB }

func (s storeSnapshots) BackupNamed(ctx context.Context, name string) (ie.BackupFile, error) {
	i, err := s.DB.BackupNamed(ctx, name)
	if errors.Is(err, store.ErrBackupExists) {
		err = fmt.Errorf("%w: %w", ie.ErrBackupExists, err)
	}
	return ie.BackupFile{Name: i.Name, Size: i.Size, SHA256: i.SHA256}, err
}

func (s storeSnapshots) BackupFiles() ([]ie.BackupFile, error) {
	files, err := s.DB.BackupFiles()
	out := make([]ie.BackupFile, 0, len(files))
	for _, f := range files {
		out = append(out, ie.BackupFile{Name: f.Name, Size: f.Size})
	}
	return out, err
}

func (s storeSnapshots) SealedBackupNamed(ctx context.Context, name string, seal func(context.Context, io.Writer, io.Reader) error) (ie.BackupFile, error) {
	i, err := s.DB.SealedBackupNamed(ctx, name, seal)
	if errors.Is(err, store.ErrBackupExists) {
		err = fmt.Errorf("%w: %w", ie.ErrBackupExists, err)
	}
	return ie.BackupFile{Name: i.Name, Size: i.Size, SHA256: i.SHA256}, err
}

func (s storeSnapshots) OpenBackupFile(name string) (io.ReadCloser, ie.BackupFile, error) {
	f, i, err := s.DB.OpenBackupFile(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			err = fmt.Errorf("%w: %w", ie.ErrBackupNotFound, err)
		}
		return nil, ie.BackupFile{}, err
	}
	return f, ie.BackupFile{Name: i.Name, Size: i.Size}, nil
}

// maxWideBackupFiles bounds how many backup files the permission check
// stats.
const maxWideBackupFiles = 1000

// dataPaths are the paths the permission check covers: the data
// directory, the database, the backup directory and the files in it.
func dataPaths(dataDir string) []string {
	backups := filepath.Join(dataDir, store.BackupDirName)
	paths := []string{dataDir, filepath.Join(dataDir, dbFileName), backups}
	entries, _ := os.ReadDir(backups)
	for i, e := range entries {
		if i == maxWideBackupFiles {
			break
		}
		paths = append(paths, filepath.Join(backups, e.Name()))
	}
	return paths
}

// migrateStore migrates db after the pre-migration backup and records
// that backup (recordPreMigration).
func migrateStore(ctx context.Context, db *store.DB, actor string) (store.PreMigration, error) {
	pm, err := db.MigrateReport(ctx)
	if err != nil {
		return pm, fmt.Errorf("migrating database: %w", err)
	}
	if err := recordPreMigration(ctx, db, pm, actor); err != nil {
		// The migration is done; a missing event is reported, not undone.
		pm.PruneErr = errors.Join(pm.PruneErr, err)
	}
	return pm, nil
}

// recordPreMigration writes backup.create (reason pre_migration) for the
// backup taken before migrating, if any, into the migrated database: the
// audit table cannot be written before the backup. actor is "startup"
// (the server) or "cli" (an admin command).
func recordPreMigration(ctx context.Context, db *store.DB, pm store.PreMigration, actor string) error {
	if pm.Backup == nil {
		return nil
	}
	f := ie.BackupFile{Name: pm.Backup.Name, Size: pm.Backup.Size, SHA256: pm.Backup.SHA256}
	ev := ie.BackupEvent("", ie.BackupKindDB, ie.BackupReasonPreMigration, f,
		map[string]any{"from_version": pm.From, "to_version": pm.To, "actor": actor})
	if err := audit.New(db.DB).Append(ctx, ev); err != nil {
		return fmt.Errorf("recording the pre-migration backup: %w", err)
	}
	return nil
}

// logPreMigration logs the backup taken before migrating, if any.
func logPreMigration(pm store.PreMigration, logger *slog.Logger) {
	if pm.Backup == nil {
		return
	}
	logger.Info("database backed up before migrating", "path", pm.Backup.Path, "from_version", pm.From,
		"to_version", pm.To, "size", pm.Backup.Size)
	if pm.PruneErr != nil {
		logger.Error("after migrating", "err", pm.PruneErr)
	}
}

// printPreMigration tells the operator of an admin command about a
// backup taken before migrating.
func printPreMigration(aio adminIO, pm store.PreMigration) {
	if pm.Backup == nil {
		return
	}
	_, _ = fmt.Fprintf(aio.stderr, "Database backed up before migrating (v%04d to v%04d): %s\n", pm.From, pm.To, pm.Backup.Path)
	if pm.PruneErr != nil {
		_, _ = fmt.Fprintf(aio.stderr, "warning: %v\n", pm.PruneErr)
	}
}

// adminBackup runs `lumarack admin backup`: a plain SQLite copy of the
// database (VACUUM INTO), sealed or unsealed, server running or not. The
// copy holds only wrapped keys (G2); restoring it needs the same unseal
// passphrase or key file.
func adminBackup(ctx context.Context, args []string, aio adminIO) int {
	var out, keyFile string
	var encrypted bool
	dataDir, rest, code, ok := parseAdminArgs("lumarack admin backup", args, aio.stderr, func(fs *flag.FlagSet) {
		fs.StringVar(&out, "out", "", "file to write; must not exist (default: DIR/backups/lumarack-<UTC>-v<schema>.db or .lrbk)")
		fs.BoolVar(&encrypted, "encrypted", false, "write an encrypted backup under an export passphrase")
		fs.StringVar(&keyFile, "key-file", "", "with --encrypted: unseal with this key file instead of the passphrase")
	})
	if !ok {
		return code
	}
	if len(rest) > 0 {
		_, _ = fmt.Fprintf(aio.stderr, "unexpected arguments: %v\n", rest)
		return exitUsage
	}
	if keyFile != "" && !encrypted {
		_, _ = fmt.Fprintln(aio.stderr, "--key-file needs --encrypted")
		return exitUsage
	}
	if err := refuseWidePermissions(dataDir); err != nil {
		return failf(aio.stderr, "%v", err)
	}
	if encrypted {
		return adminEncryptedBackup(ctx, dataDir, out, keyFile, aio)
	}
	path := filepath.Join(dataDir, dbFileName)
	if _, err := os.Stat(path); err != nil {
		return failf(aio.stderr, "no database at %s: %v", path, err)
	}
	// Opened without migrating: the copy is of the database as it is.
	db, err := store.Open(ctx, path)
	if err != nil {
		return failf(aio.stderr, "%s", storeError(err))
	}
	defer func() { _ = db.Close() }()

	custom := out != ""
	if !custom {
		version, err := db.SchemaVersion(ctx)
		if err != nil {
			return failf(aio.stderr, "%s", storeError(err))
		}
		dir, err := db.EnsureBackupDir()
		if err != nil {
			return failf(aio.stderr, "%v", err)
		}
		out = filepath.Join(dir, ie.BackupName(time.Now(), version))
	}
	// A copy outside the backup directory is marked, so the audit log
	// tells it apart from one beside the database.
	details := map[string]any{"actor": "cli"}
	if custom {
		details["location"] = "custom"
	}
	log := audit.New(db.DB)
	info, err := db.Backup(ctx, out)
	if err != nil {
		code := "error"
		if errors.Is(err, store.ErrBackupExists) {
			code = "exists"
		}
		fail := audit.Event{Target: "backup", Action: ie.ActionBackupCreate, Result: "failure",
			Details: map[string]any{"kind": ie.BackupKindDB, "reason": ie.BackupReasonManual, "error": code}}
		for k, v := range details {
			fail.Details[k] = v
		}
		_ = log.Append(ctx, fail)
		if code == "exists" {
			return failf(aio.stderr, "%s already exists; choose a new file, nothing was written", out)
		}
		return failf(aio.stderr, "backup failed, nothing was kept: %s", storeError(err))
	}
	f := ie.BackupFile{Name: info.Name, Size: info.Size, SHA256: info.SHA256}
	if err := log.Append(ctx, ie.BackupEvent("", ie.BackupKindDB, ie.BackupReasonManual, f, details)); err != nil {
		_ = os.Remove(info.Path)
		return failf(aio.stderr, "recording the backup in the audit log failed, so it was deleted: %s", storeError(err))
	}
	_, _ = fmt.Fprintf(aio.stdout, "Backup written: %s\n%d bytes, SHA-256 %s\n", info.Path, info.Size, info.SHA256)
	_, _ = fmt.Fprintln(aio.stderr, "It holds only wrapped keys: restoring it needs the same unseal passphrase or key file. "+
		"Keep it as private as the database (docs/RECOVERY.md).")
	return exitOK
}
