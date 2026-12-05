package sshx

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// EndpointPinsTx returns the endpoint's pinned and pending SSH host key
// fingerprints ("" when none), read in tx. It is an inventory.PinReader:
// a moved endpoint's event names the keys the ssh_host_keys trigger then
// removes (T18).
func EndpointPinsTx(ctx context.Context, tx *sql.Tx, endpointID string) (pinned, pending string, err error) {
	var p, q sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT pinned_fingerprint, pending_fingerprint FROM ssh_host_keys WHERE endpoint_id = ?`,
		endpointID).Scan(&p, &q)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("reading SSH host keys: %w", err)
	}
	return p.String, q.String, nil
}
