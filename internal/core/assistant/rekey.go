package assistant

import (
	"context"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// StoredSecrets is a vault.SecretOwner: the providers' API keys.
func StoredSecrets(ctx context.Context, q vault.SecretQuerier) ([]vault.SecretRef, error) {
	return vault.ListSecrets(ctx, q, `SELECT secret_id, provider, base_url FROM assistant_providers WHERE secret_id <> ''`, 2,
		func(p []string) []byte { return keyBinding(p[0], p[1]) })
}
