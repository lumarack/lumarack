package notify

import (
	"context"
	"encoding/json"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// StoredSecrets is a vault.SecretOwner: the webhooks' addresses and the mail
// servers' passwords.
func StoredSecrets(ctx context.Context, q vault.SecretQuerier) ([]vault.SecretRef, error) {
	return vault.ListSecrets(ctx, q, `SELECT secret_id, workspace_id, id, kind, config FROM notify_channels WHERE secret_id IS NOT NULL`, 4, func(p []string) []byte {
		var st stored
		_ = json.Unmarshal([]byte(p[3]), &st)
		c := Channel{ID: p[1], Kind: Kind(p[2])}
		if st.Mail != nil {
			c.Mail = *st.Mail
		}
		return binding(p[0], c)
	})
}
