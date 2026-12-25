package directory

import (
	"context"
	"encoding/json"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// StoredSecrets is a vault.SecretOwner: the service account's password.
func StoredSecrets(ctx context.Context, q vault.SecretQuerier) ([]vault.SecretRef, error) {
	return vault.ListSecrets(ctx, q, `SELECT secret_id, config FROM directory_config WHERE secret_id <> ''`, 1, func(p []string) []byte {
		var c Config
		_ = json.Unmarshal([]byte(p[0]), &c) // a broken one binds to nothing and counts as unreadable
		return c.binding()
	})
}
