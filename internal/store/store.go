package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	// Registers the cgo-free "sqlite" database/sql driver.
	_ "modernc.org/sqlite"
)

// pragmas are applied to every pooled connection through the DSN.
var pragmas = []string{
	"journal_mode(WAL)",
	"foreign_keys(1)",
	"busy_timeout(5000)",
	"synchronous(NORMAL)",
}

// ErrUnsafePath means the database path contains '?', '#' or '%'.
var ErrUnsafePath = errors.New("path must not contain '?', '#' or '%'")

// DB is the application's SQLite database.
type DB struct {
	*sql.DB
	path string
	// vacuum replaces vacuumInto in tests, to inject a failure.
	vacuum func(ctx context.Context, path string) error
}

// Open opens the SQLite database at path, creating the file with mode 0600
// if it does not exist. It does not run migrations; call Migrate for that.
func Open(ctx context.Context, path string) (*DB, error) {
	// The path is embedded in a file: URI, where these characters would
	// change which file is opened or add connection options.
	if strings.ContainsAny(path, "?#%") {
		return nil, fmt.Errorf("database path %q: %w", path, ErrUnsafePath)
	}
	if err := registerHostOrder(); err != nil {
		return nil, fmt.Errorf("preparing the host order: %w", err)
	}
	if err := createPrivateFile(path); err != nil {
		return nil, err
	}

	q := url.Values{}
	for _, p := range pragmas {
		q.Add("_pragma", p)
	}
	q.Set("_txlock", "immediate")
	dsn := "file:" + filepath.ToSlash(path) + "?" + q.Encode()

	// The pool must allow at least two connections: services authorize
	// (rbac.Authorize, a read through *sql.DB) inside open write
	// transactions, so SetMaxOpenConns(1) would block every such write.
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connecting to database: %w", err)
	}
	return &DB{DB: db, path: path}, nil
}

// createPrivateFile creates path with mode 0600 unless it already exists, so
// SQLite never creates the database with a wider default mode.
func createPrivateFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- path is the operator-configured data directory
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("creating database file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("creating database file: %w", err)
	}
	return nil
}

// Migrate applies all embedded migrations that have not been applied yet,
// after the pre-migration backup that MigrateReport describes.
func (db *DB) Migrate(ctx context.Context) error {
	_, err := db.MigrateReport(ctx)
	return err
}
