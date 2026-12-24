package compose

import (
	"context"
	"log/slog"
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
// there is none.
func VaultKeys(v *vault.Service, log *audit.Log, db *store.DB, backups *importexport.Backups, key func(context.Context) ([]byte, error),
	logger *slog.Logger) *vaultkeys.Service {
	s := vaultkeys.New(v, log)
	s.Enable(vaultkeys.Rekeying{Key: key, Owners: secretOwners,
		Before: func(ctx context.Context, actorID string, fn func(context.Context) error) (string, error) {
			e, err := backups.Before(ctx, actorID, fn)
			return e.Name, err
		},
		After: func(ctx context.Context) {
			// Beside the answer, which holds the new recovery key and must not
			// wait.
			go func() {
				ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
				defer cancel()
				if err := db.Compact(ctx); err != nil {
					logger.Warn("the old rows stay in the database file until it is compacted", "err", err)
				}
			}()
		}})
	return s
}
