package compose

import (
	"path/filepath"
	"testing"

	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

// openTestStore opens a migrated database in a temporary directory.
func openTestStore(t *testing.T) (*store.DB, error) {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "lumarack.db")))
	if err != nil {
		return nil, err
	}
	if err := db.Migrate(t.Context()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}
