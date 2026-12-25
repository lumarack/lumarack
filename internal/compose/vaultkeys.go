package compose

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/assistant"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/directory"
	"github.com/lumarack/lumarack/internal/core/fleet"
	"github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/notify"
	"github.com/lumarack/lumarack/internal/core/recording"
	"github.com/lumarack/lumarack/internal/core/schedule"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/core/vaultkeys"
	"github.com/lumarack/lumarack/internal/store"
)

// SecretOwners name every secret in the database, for a new data key (T212).
// TestSecretOwners fails for a column that no owner here covers.
var secretOwners = []vault.SecretOwner{credential.StoredSecrets, auth.StoredSecrets, assistant.StoredSecrets, directory.StoredSecrets,
	recording.StoredSecrets, fleet.StoredSecrets, notify.StoredSecrets, schedule.StoredSecrets}

// VaultKeys changes how the vault is unsealed, and its data key. key reads the
// raw key of the vault's key slot, from the key file or the keychain; nil when
// there is none. The returned function stops what cleans the database file, and
// must run before the database closes.
func VaultKeys(v *vault.Service, log *audit.Log, db *store.DB, backups *importexport.Backups, key func(context.Context) ([]byte, error),
	logger *slog.Logger) (*vaultkeys.Service, func()) {
	c := newCompactor(db, logger)
	s := vaultkeys.New(v, log)
	s.Enable(vaultkeys.Rekeying{Key: key, Owners: secretOwners,
		Before: func(ctx context.Context, actorID string, fn func(context.Context) error) (string, error) {
			e, err := backups.Before(ctx, actorID, fn)
			return e.Name, err
		},
		// Beside the answer, which holds the new recovery key and must not wait.
		After:    func(context.Context) { c.kick() },
		Cleaning: c.waiting, DB: db.DB})
	return s, c.close
}

// compactor writes the database file anew after a new data key, so that the
// old key's slots and what it encrypted are not left in free pages (T212). It
// tries until that worked, also after a restart.
type compactor struct {
	db     *store.DB
	logger *slog.Logger
	wake   chan struct{}
	stop   context.CancelFunc
	wg     sync.WaitGroup
}

// compactAgain is the longest pause between two tries. The first come soon: most
// often somebody just read the old pages at that moment.
const compactAgain = 10 * time.Minute

func newCompactor(db *store.DB, logger *slog.Logger) *compactor {
	ctx, stop := context.WithCancel(context.Background())
	c := &compactor{db: db, logger: logger, wake: make(chan struct{}, 1), stop: stop}
	c.wg.Go(func() {
		pause := time.Second
		for {
			var again <-chan time.Time
			if err := c.compact(ctx); err != nil && ctx.Err() == nil {
				logger.Warn("the old rows stay in the database file until it can be written anew; it is tried again", "err", err)
				again = time.After(pause)
				pause = min(2*pause, compactAgain)
			} else {
				pause = time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-c.wake:
			case <-again:
			}
		}
	})
	return c
}

func (c *compactor) kick() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *compactor) close() {
	c.stop()
	c.wg.Wait()
}

// waiting reports whether the file still holds old rows.
func (c *compactor) waiting(ctx context.Context) (bool, error) {
	var n int
	if err := c.db.QueryRowContext(ctx, `SELECT count(*) FROM vault_rekeys WHERE compacted = 0`).Scan(&n); err != nil {
		return false, fmt.Errorf("reading the state of the database file: %w", err)
	}
	return n > 0, nil
}

func (c *compactor) compact(ctx context.Context) error {
	var epoch int
	err := c.db.QueryRowContext(ctx, `SELECT epoch FROM vault_rekeys WHERE compacted = 0`).Scan(&epoch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading the state of the database file: %w", err)
	}
	if err := c.db.Compact(ctx); err != nil {
		return err
	}
	if _, err := c.db.ExecContext(ctx, `UPDATE vault_rekeys SET compacted = 1 WHERE epoch = ?`, epoch); err != nil {
		return fmt.Errorf("recording the state of the database file: %w", err)
	}
	return nil
}
