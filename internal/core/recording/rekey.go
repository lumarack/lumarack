package recording

import (
	"context"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// StoredSecrets is a vault.SecretOwner: the recordings' keys. The recordings
// themselves stay as they are; each has a key of its own.
func StoredSecrets(ctx context.Context, q vault.SecretQuerier) ([]vault.SecretRef, error) {
	return vault.ListSecrets(ctx, q, `SELECT key_secret, workspace_id, id FROM recordings`, 2, func(p []string) []byte { return binding(p[0], p[1]) })
}
