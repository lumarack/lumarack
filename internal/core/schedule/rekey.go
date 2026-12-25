package schedule

import (
	"context"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// StoredSecrets is a vault.SecretOwner: what the schedules run.
func StoredSecrets(ctx context.Context, q vault.SecretQuerier) ([]vault.SecretRef, error) {
	return vault.ListSecrets(ctx, q, `SELECT spec_secret, workspace_id, id FROM run_schedules`, 2, func(p []string) []byte { return binding(p[0], p[1]) })
}
