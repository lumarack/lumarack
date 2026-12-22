// Package storetest gives tests a database that already has every
// migration. Running the migrations for each test is most of the cost of a
// large package under the race detector, so one is made per test binary and
// copied. Only tests import this package.
package storetest

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/lumarack/lumarack/internal/store"
)

// template is the migrated database, built once. It is not configuration:
// nothing outside a test binary can reach it.
var template = sync.OnceValues(build)

func build() ([]byte, error) {
	dir, err := os.MkdirTemp("", "lumarack-storetest-")
	if err != nil {
		return nil, fmt.Errorf("making the template directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "template.db")
	ctx := context.Background()
	db, err := store.Open(ctx, path)
	if err != nil {
		return nil, err
	}
	err = db.Migrate(ctx)
	// Closing the last connection moves the WAL into the database file.
	if cerr := db.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, fmt.Errorf("migrating the template: %w", err)
	}
	if info, err := os.Stat(path + "-wal"); err == nil && info.Size() > 0 {
		return nil, fmt.Errorf("the template was left with a write-ahead log")
	}
	return os.ReadFile(path) // #nosec G304 -- our own temporary file
}

// Seeded writes a migrated database to path, which must not exist yet, and
// returns path for store.Open. A test
// that then calls Migrate does so for free.
func Seeded(tb testing.TB, path string) string {
	tb.Helper()
	data, err := template()
	if err != nil {
		tb.Fatalf("storetest: %v", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- a path inside the test's temp dir
	if err != nil {
		tb.Fatalf("storetest: %v", err)
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		tb.Fatalf("storetest: %v", err)
	}
	return path
}
