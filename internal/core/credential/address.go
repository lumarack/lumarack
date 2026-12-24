package credential

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Where a saved password may be sent (R0.17, T211). The check is where a
// secret is used, so that no way of assigning a login gets around it: a new
// host, a changed address, an import, a folder's setting or a jump host. Only
// passwords are checked, since a private key never leaves Lumarack: the server
// gets a signature that is good for one connection.

// ErrNewAddress refuses to send a saved password to an address or key that
// nobody confirmed for it.
var ErrNewAddress = errors.New("nobody confirmed this address for the saved password")

// Address is where a secret is about to be sent. Key is the fingerprint the
// server there proved, or "" where nothing proves one.
type Address struct {
	Host string
	Port int
	Key  string
}

// FirstKey stands for the first key an admin confirms at an address.
const FirstKey = "*"

func (a Address) host() string { return strings.ToLower(strings.TrimSpace(a.Host)) }

// AddressUse is a profile and an address that its password goes to.
type AddressUse struct {
	WorkspaceID, ProfileID string
	Address
}

// AddressConfirmed reports whether u may be sent. A login typed with its host
// binds itself to the first key it meets.
func (s *Service) AddressConfirmed(ctx context.Context, u AddressUse) (bool, error) {
	var found, first bool
	err := s.db.QueryRowContext(ctx, `SELECT coalesce(max(host_key = ?4), 0), coalesce(max(host_key = '*'), 0) FROM login_addresses
		WHERE workspace_id = ?1 AND profile_id = ?2 AND address = ?3 AND port = ?5`, u.WorkspaceID, u.ProfileID, u.host(), u.Key, u.Port).Scan(&found, &first)
	if err != nil {
		return false, fmt.Errorf("reading the confirmed addresses: %w", err)
	}
	if found || !first || u.Key == "" || u.Key == FirstKey {
		return found, nil
	}
	// Of two at once with different keys, one wins; the other finds no row.
	res, err := s.db.ExecContext(ctx, `UPDATE OR IGNORE login_addresses SET host_key = ? WHERE workspace_id = ? AND profile_id = ? AND address = ?
		AND port = ? AND host_key = '*'`, u.Key, u.WorkspaceID, u.ProfileID, u.host(), u.Port)
	if err != nil {
		return false, fmt.Errorf("binding a confirmed address: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ConfirmAddressTx records that u may be sent; the caller has checked who
// says so, and audits it.
func (s *Service) ConfirmAddressTx(ctx context.Context, tx *sql.Tx, u AddressUse, by, how string) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO login_addresses (workspace_id, profile_id, address, port, host_key, confirmed_at, confirmed_by, how)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, u.WorkspaceID, u.ProfileID, u.host(), u.Port, u.Key,
		s.now().UTC().Format(time.RFC3339Nano), by, how); err != nil {
		return fmt.Errorf("confirming an address: %w", err)
	}
	return nil
}

// checkAddress refuses a password of p for an address nobody confirmed.
func (s *Service) checkAddress(ctx context.Context, p Profile, to Address) error {
	if p.SecretType != SecretPassword || s.anyAddress {
		return nil
	}
	ok, err := s.AddressConfirmed(ctx, AddressUse{p.WorkspaceID, p.ID, to})
	if err == nil && !ok {
		err = ErrNewAddress
	}
	return err
}
