package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LatestVersion is the highest migration this binary knows.
func LatestVersion() int {
	ms, err := loadMigrations(embeddedMigrations())
	if err != nil || len(ms) == 0 {
		// The migrations are embedded at build time and tested.
		panic(fmt.Sprintf("loading embedded migrations: %v", err))
	}
	return ms[len(ms)-1].version
}

// ErrIntegrity means a database failed PRAGMA integrity_check.
var ErrIntegrity = errors.New("database failed its integrity check")

// OpenRestore opens the existing regular file at path, a database being
// restored that is not yet in place (T6.1 Decision 5). Its journal and
// temporary tables stay in memory, so no plaintext lands in a -journal
// file or the system temp directory (a failed restore throws the file
// away), and deleted rows are overwritten (secure_delete), so replaced
// vault slots do not survive in free pages. It never creates a file and
// does not migrate.
func OpenRestore(ctx context.Context, path string) (*DB, error) {
	if strings.ContainsAny(path, "?#%") {
		return nil, fmt.Errorf("database path %q: %w", path, ErrUnsafePath)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("opening restored database: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("opening restored database: not a regular file")
	}
	dsn := "file:" + filepath.ToSlash(path) + "?mode=rw&_txlock=immediate" +
		"&_pragma=journal_mode(MEMORY)&_pragma=temp_store(MEMORY)&_pragma=secure_delete(1)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening restored database: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("opening restored database: %w", err)
	}
	return &DB{DB: db, path: path}, nil
}

// IntegrityCheck runs PRAGMA integrity_check and returns ErrIntegrity
// unless it reports ok.
func (db *DB) IntegrityCheck(ctx context.Context) error {
	rows, err := db.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrIntegrity, err)
	}
	defer func() { _ = rows.Close() }()
	var results []string
	for rows.Next() && len(results) < 2 {
		var s string
		if err := rows.Scan(&s); err != nil {
			return fmt.Errorf("%w: %w", ErrIntegrity, err)
		}
		results = append(results, s)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrIntegrity, err)
	}
	if len(results) != 1 || results[0] != "ok" {
		return ErrIntegrity
	}
	return nil
}
