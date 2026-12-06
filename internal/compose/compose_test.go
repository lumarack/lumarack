package compose

import (
	"path/filepath"
	"testing"

	"github.com/lumarack/lumarack/internal/store"
)

// openTestStore opens a migrated database in a temporary directory.
func openTestStore(t *testing.T) (*store.DB, error) {
	t.Helper()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "lumarack.db"))
	if err != nil {
		return nil, err
	}
	if err := db.Migrate(t.Context()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}
