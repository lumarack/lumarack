package auth

import (
	"context"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// StoredSecrets is a vault.SecretOwner: the users' second factors.
func StoredSecrets(ctx context.Context, q vault.SecretQuerier) ([]vault.SecretRef, error) {
	return vault.ListSecrets(ctx, q, `SELECT totp_secret_ref, id FROM users WHERE totp_secret_ref IS NOT NULL`, 1,
		func(p []string) []byte { return totpBinding(p[0]) })
}
