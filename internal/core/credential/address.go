package credential

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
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
	// Endpoint is the endpoint's ID where it is dialled directly, else "":
	// behind a jump host an address does not say which server answers.
	Endpoint string
}

// FirstKey stands for the first key an admin confirms for an endpoint that is
// dialled directly.
func FirstKey(endpointID string) string { return firstKey + endpointID }

const firstKey = "*"

func (a Address) host() string { return strings.ToLower(strings.TrimSpace(a.Host)) }

// AddressUse is a profile and an address that its password goes to.
type AddressUse struct {
	WorkspaceID, ProfileID string
	Address
}

// AddressConfirmed reports whether u may be sent. It changes nothing.
func (s *Service) AddressConfirmed(ctx context.Context, u AddressUse) (bool, error) {
	found, first, err := s.confirmed(ctx, u)
	return found || first, err
}

// confirmed looks for u's key, and for a login typed together with u's
// endpoint, which binds itself to the first key it meets there.
func (s *Service) confirmed(ctx context.Context, u AddressUse) (found, first bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT coalesce(max(host_key = ?4), 0), coalesce(max(?6 <> '' AND ?4 <> '' AND host_key = '*' || ?6), 0) FROM login_addresses
		WHERE workspace_id = ?1 AND profile_id = ?2 AND address = ?3 AND port = ?5`, u.WorkspaceID, u.ProfileID, u.host(), u.Key, u.Port, u.Endpoint).Scan(&found, &first)
	if err != nil {
		return false, false, fmt.Errorf("reading the confirmed addresses: %w", err)
	}
	if strings.HasPrefix(u.Key, firstKey) {
		return false, false, nil
	}
	return found, first, nil
}

// ActionConfirmAddress records a confirmed address.
const ActionConfirmAddress = "credential.address.confirm"

// bind puts the key a typed login met first in its place, with an event.
func (s *Service) bind(ctx context.Context, u AddressUse) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// Of two at once with different keys, one wins; the other finds no row.
	res, err := tx.ExecContext(ctx, `UPDATE OR REPLACE login_addresses SET host_key = ?, endpoint_id = NULL WHERE workspace_id = ? AND profile_id = ? AND address = ?
		AND port = ? AND host_key = ?`, u.Key, u.WorkspaceID, u.ProfileID, u.host(), u.Port, FirstKey(u.Endpoint))
	if err != nil {
		return false, fmt.Errorf("binding a confirmed address: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	if err := s.audit.AppendTx(ctx, tx, audit.Event{WorkspaceID: u.WorkspaceID, Target: "credential:" + u.ProfileID, Action: ActionConfirmAddress, Result: "success",
		Details: map[string]any{"endpoint": u.Endpoint, "address": u.host(), "port": u.Port, "fingerprint": u.Key, "confirmed_by": "first_key"}}); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("committing: %w", err)
	}
	return true, nil
}

// ConfirmAddressTx records that u may be sent; the caller has checked who
// says so, and audits it.
func (s *Service) ConfirmAddressTx(ctx context.Context, tx *sql.Tx, u AddressUse, by, how string) error {
	var endpoint any // a typed login goes with its endpoint
	if strings.HasPrefix(u.Key, firstKey) {
		endpoint = u.Endpoint
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO login_addresses (workspace_id, profile_id, address, port, host_key, endpoint_id, confirmed_at, confirmed_by, how)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, u.WorkspaceID, u.ProfileID, u.host(), u.Port, u.Key, endpoint,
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
	u := AddressUse{p.WorkspaceID, p.ID, to}
	ok, first, err := s.confirmed(ctx, u)
	if err == nil && !ok && first {
		ok, err = s.bind(ctx, u)
	}
	if err == nil && !ok {
		err = ErrNewAddress
	}
	return err
}
