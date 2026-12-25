package credential

import (
	"context"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// StoredSecrets is a vault.SecretOwner: the secrets of the profiles and of the
// earlier logins kept for them.
func StoredSecrets(ctx context.Context, q vault.SecretQuerier) ([]vault.SecretRef, error) {
	own := func(p []string) []byte { return binding(p[0], p[1], Kind(p[2]), SecretType(p[3])) }
	now, err := vault.ListSecrets(ctx, q, `SELECT secret_ref, workspace_id, id, kind, secret_type FROM credential_profiles WHERE secret_ref IS NOT NULL`, 4, own)
	if err != nil {
		return nil, err
	}
	before, err := vault.ListSecrets(ctx, q, `SELECT o.secret_ref, p.workspace_id, p.id, p.kind, p.secret_type FROM credential_previous o
		JOIN credential_profiles p ON p.id = o.profile_id`, 4, func(p []string) []byte {
		return previousBinding(Profile{WorkspaceID: p[0], ID: p[1], Kind: Kind(p[2]), SecretType: SecretType(p[3])})
	})
	return append(now, before...), err
}
