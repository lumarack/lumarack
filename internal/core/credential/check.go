package credential

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// SecretReader is what CheckOneSecret needs from a vault: a bound read and,
// for a secret written before binding (T2.3b), an unbound one.
type SecretReader interface {
	BoundSecret(ctx context.Context, q vault.Querier, secretID string, binding []byte) ([]byte, error)
	GetSecret(ctx context.Context, secretID string) ([]byte, error)
}

// ErrSecretCheck means a profile's secret did not decrypt with the vault's
// key.
var ErrSecretCheck = errors.New("a credential secret does not decrypt with this vault's key")

// CheckOneSecret decrypts the secret of one credential profile in db, if
// any has one, to prove that v holds the key the secrets were written
// with. It reports whether a secret was checked. The plaintext is cleared
// at once. It is for the offline restore (T6.1 Decision 5) and needs no
// actor: nothing is revealed.
func CheckOneSecret(ctx context.Context, db *sql.DB, v SecretReader) (bool, error) {
	var p Profile
	var ref string
	err := db.QueryRowContext(ctx, `SELECT id, workspace_id, kind, secret_type, secret_ref FROM credential_profiles
		WHERE secret_ref IS NOT NULL ORDER BY id LIMIT 1`).Scan(&p.ID, &p.WorkspaceID, &p.Kind, &p.SecretType, &ref)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading a credential profile: %w", err)
	}
	secret, err := v.BoundSecret(ctx, db, ref, binding(p.WorkspaceID, p.ID, p.Kind, p.SecretType))
	if errors.Is(err, vault.ErrCorrupt) {
		secret, err = v.GetSecret(ctx, ref) // written before secrets were bound
	}
	clear(secret)
	switch {
	case errors.Is(err, vault.ErrCorrupt), errors.Is(err, vault.ErrNotFound):
		return true, ErrSecretCheck
	case err != nil:
		return true, fmt.Errorf("reading a credential secret: %w", err)
	}
	return true, nil
}
