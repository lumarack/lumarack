// Package loginaddress finds which addresses the hosts of a workspace would
// send a saved password to, and lets an admin confirm the new ones (R0.17,
// T211). The check itself is in the credential package, where a password is
// used; this package only says what is missing and records a yes.
package loginaddress

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/remotex"
)

// ActionConfirm records one confirmed address.
const ActionConfirm = credential.ActionConfirmAddress

// MaxConfirm bounds the addresses one request confirms.
const MaxConfirm = 1000

// How an address was confirmed without a proof.
const (
	howBefore = "in_use_before_0_17"
	howTyped  = "typed_with_host"
)

// ErrNothing means that none of the named addresses waits for a confirmation.
var ErrNothing = errors.New("none of these addresses waits for a confirmation")

// Inventory reads hosts in their workspace (T12).
type Inventory interface {
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
}

// Credentials knows the profiles and what was confirmed for them.
type Credentials interface {
	Profiles(ctx context.Context, workspaceID string) ([]credential.Profile, error)
	AddressConfirmed(ctx context.Context, u credential.AddressUse) (bool, error)
	ConfirmAddressTx(ctx context.Context, tx *sql.Tx, u credential.AddressUse, by, how string) error
}

// Authorizer is rbac.Authorize.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// Service lists and confirms addresses.
type Service struct {
	DB        *sql.DB
	Audit     *audit.Log
	Authz     Authorizer
	Inventory Inventory
	Creds     Credentials
}

// Use is a saved password that a host would send to an address.
type Use struct {
	HostID, HostName, EndpointID, Kind string
	ProfileID, ProfileName, Username   string
	Address                            string
	Port                               int
	// Key is the confirmed key or certificate there; for a VNC server behind
	// SSH that of the SSH server.
	Key string
	// direct: no jump host or tunnel is in between.
	direct bool
}

func (u Use) address(ws string) credential.AddressUse {
	a := credential.Address{Host: u.Address, Port: u.Port, Key: u.Key}
	if u.direct {
		a.Endpoint = u.EndpointID
	}
	return credential.AddressUse{WorkspaceID: ws, ProfileID: u.ProfileID, Address: a}
}

// uses are the passwords the named hosts would send now, or those of every
// host of the workspace when hostIDs is empty. An endpoint without a confirmed
// key gets none and is left out.
func (s *Service) uses(ctx context.Context, ws string, hostIDs []string) ([]Use, error) {
	list, err := s.Creds.Profiles(ctx, ws)
	if err != nil {
		return nil, fmt.Errorf("listing profiles: %w", err)
	}
	profiles := map[string]credential.Profile{}
	for _, p := range list {
		if p.SecretType == credential.SecretPassword {
			profiles[p.ID] = p
		}
	}
	if len(profiles) == 0 {
		return nil, nil
	}
	pins, err := s.pins(ctx, ws)
	if err != nil {
		return nil, err
	}
	if len(hostIDs) == 0 {
		if hostIDs, err = s.hosts(ctx, ws); err != nil {
			return nil, err
		}
	}
	sshKeys := map[string]string{} // of a host's first SSH endpoint
	sshKey := func(id string, eps []inventory.Endpoint) string {
		if k, ok := sshKeys[id]; ok {
			return k
		}
		key := ""
		for _, e := range eps {
			if e.Kind == "ssh" {
				key = pins[e.ID]
				break
			}
		}
		sshKeys[id] = key
		return key
	}
	var out []Use
	for _, id := range hostIDs {
		h, eps, err := s.Inventory.Host(ctx, ws, id)
		if errors.Is(err, inventory.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("reading host: %w", err)
		}
		_, r, err := s.Inventory.HostSettings(ctx, ws, id)
		if err != nil {
			return nil, fmt.Errorf("resolving settings: %w", err)
		}
		for _, e := range eps {
			u := Use{HostID: id, HostName: h.Name, EndpointID: e.ID, Kind: e.Kind, Address: strings.ToLower(e.Address), Port: e.Port, Key: pins[e.ID]}
			var profile *string
			u.direct = direct(e, r)
			switch e.Kind {
			case "ssh":
				profile = r.SSHCredentialProfile.Value
			case "bmc":
				profile = r.BMCCredentialProfile.Value
			case inventory.KindVNC:
				profile = &e.Credential
				if e.Via == inventory.ViaSSH {
					u.Key = sshKey(id, eps)
				} else if j := r.JumpHost.Value; j != nil && *j != "" {
					_, jeps, err := s.Inventory.Host(ctx, ws, *j)
					if errors.Is(err, inventory.ErrNotFound) {
						continue
					}
					if err != nil {
						return nil, fmt.Errorf("reading jump host: %w", err)
					}
					u.Key = sshKey(*j, jeps)
				} else {
					u.Key = "direct"
				}
				if u.Key != "" && u.Key != "direct" {
					u.Key = remotex.ThroughKey(u.Key)
				}
			}
			if profile == nil || u.Key == "" {
				continue
			}
			if u.Key == "direct" {
				u.Key = ""
			}
			p, ok := profiles[*profile]
			if !ok || string(p.Kind) != e.Kind {
				continue
			}
			u.ProfileID, u.ProfileName, u.Username = p.ID, p.Name, p.Username
			out = append(out, u)
		}
	}
	return out, nil
}

// direct reports whether Lumarack itself dials e. A BMC is always dialled so.
func direct(e inventory.Endpoint, r org.ResolvedSettings) bool {
	return e.Kind == "bmc" || e.Kind == "ssh" && (r.JumpHost.Value == nil || *r.JumpHost.Value == "")
}

func (s *Service) hosts(ctx context.Context, ws string) ([]string, error) {
	return column(ctx, s.DB, `SELECT id FROM hosts WHERE workspace_id = ? ORDER BY name COLLATE NOCASE, id`, ws)
}

func column(ctx context.Context, db *sql.DB, query string, args ...any) ([]string, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("listing: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("listing: %w", err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// pins are the confirmed fingerprints of the workspace's endpoints.
func (s *Service) pins(ctx context.Context, ws string) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT e.id, coalesce(k.pinned_fingerprint, t.pinned_fingerprint) FROM endpoints e
		JOIN hosts h ON h.id = e.host_id AND h.workspace_id = ?
		LEFT JOIN ssh_host_keys k ON k.endpoint_id = e.id AND e.kind = 'ssh'
		LEFT JOIN tls_pins t ON t.endpoint_id = e.id AND e.kind <> 'ssh'
		WHERE coalesce(k.pinned_fingerprint, t.pinned_fingerprint) IS NOT NULL`, ws)
	if err != nil {
		return nil, fmt.Errorf("reading pins: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var id, fp string
		if err := rows.Scan(&id, &fp); err != nil {
			return nil, fmt.Errorf("reading pins: %w", err)
		}
		out[id] = fp
	}
	return out, rows.Err()
}

func (s *Service) waiting(ctx context.Context, ws string, hostIDs []string) ([]Use, error) {
	all, err := s.uses(ctx, ws, hostIDs)
	if err != nil {
		return nil, err
	}
	out := []Use{}
	for _, u := range all {
		ok, err := s.Creds.AddressConfirmed(ctx, u.address(ws))
		if err != nil {
			return nil, err
		}
		if !ok {
			out = append(out, u)
		}
	}
	return out, nil
}

// Waiting lists the addresses that a saved password is not sent to yet, of the
// named hosts or of all (manage_credentials).
func (s *Service) Waiting(ctx context.Context, actorID, ws string, hostIDs []string) ([]Use, error) {
	if err := s.Authz.Authorize(ctx, actorID, rbac.PermManageCredentials, ws); err != nil {
		return nil, err
	}
	return s.waiting(ctx, ws, hostIDs)
}

// Confirm says yes to exactly the uses the admin saw (manage_credentials).
// proof is how the admin just proved who they are; without one it returns
// credential.ErrUnconfirmed, the question. One that changed meanwhile is left
// waiting. Each yes is an event in the same transaction.
func (s *Service) Confirm(ctx context.Context, actorID, ws string, seen []Use, proof credential.Confirmation) (int, error) {
	ev := audit.Event{UserID: actorID, WorkspaceID: ws, Target: "workspace:" + ws, Action: ActionConfirm, Result: "failure",
		Details: map[string]any{"addresses": len(seen)}}
	if err := s.Authz.Authorize(ctx, actorID, rbac.PermManageCredentials, ws); err != nil {
		if errors.Is(err, rbac.ErrForbidden) || errors.Is(err, rbac.ErrNotMember) {
			ev.Details["error"] = "permission_denied"
			if aerr := s.Audit.Append(ctx, ev); aerr != nil {
				return 0, errors.Join(err, aerr)
			}
		}
		return 0, err
	}
	if proof == "" {
		return 0, credential.ErrUnconfirmed
	}
	if len(seen) == 0 || len(seen) > MaxConfirm {
		return 0, ErrNothing
	}
	ids := map[string]bool{}
	for _, u := range seen {
		ids[u.HostID] = true
	}
	hosts := make([]string, 0, len(ids))
	for id := range ids {
		hosts = append(hosts, id)
	}
	now, err := s.waiting(ctx, ws, hosts)
	if err != nil {
		return 0, err
	}
	now = slices.DeleteFunc(now, func(u Use) bool {
		return !slices.ContainsFunc(seen, func(x Use) bool {
			return x.EndpointID == u.EndpointID && x.ProfileID == u.ProfileID && x.Address == u.Address && x.Port == u.Port && x.Key == u.Key
		})
	})
	if len(now) == 0 {
		return 0, ErrNothing
	}
	return len(now), s.record(ctx, ws, now, actorID, string(proof))
}

func (s *Service) record(ctx context.Context, ws string, list []Use, by, how string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, u := range list {
		if err := s.Creds.ConfirmAddressTx(ctx, tx, u.address(ws), by, how); err != nil {
			return err
		}
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{UserID: by, WorkspaceID: ws, Target: "credential:" + u.ProfileID, Action: ActionConfirm,
			Result: "success", Details: map[string]any{"host": u.HostID, "endpoint": u.EndpointID, "address": u.Address, "port": u.Port,
				"fingerprint": u.Key, "confirmed_by": how}}); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// Typed confirms where a login goes that was typed together with a host or for
// it: whoever typed the password knows it. Where no key is confirmed yet, the
// first one that is will do, unless something is in between: a jump host can be
// changed, and then the same address is another server.
func (s *Service) Typed(ctx context.Context, actorID, ws, hostID, profileID string) error {
	_, eps, err := s.Inventory.Host(ctx, ws, hostID)
	if err != nil {
		return fmt.Errorf("reading host: %w", err)
	}
	profiles, err := s.Creds.Profiles(ctx, ws)
	if err != nil {
		return fmt.Errorf("listing profiles: %w", err)
	}
	i := slices.IndexFunc(profiles, func(p credential.Profile) bool { return p.ID == profileID })
	if i < 0 || profiles[i].SecretType != credential.SecretPassword {
		return nil
	}
	list, err := s.uses(ctx, ws, []string{hostID})
	if err != nil {
		return err
	}
	list = slices.DeleteFunc(list, func(u Use) bool { return u.ProfileID != profileID })
	_, r, err := s.Inventory.HostSettings(ctx, ws, hostID)
	if err != nil {
		return fmt.Errorf("resolving settings: %w", err)
	}
	for _, e := range eps {
		known := slices.ContainsFunc(list, func(u Use) bool { return u.EndpointID == e.ID })
		if known || e.Kind != string(profiles[i].Kind) || !direct(e, r) {
			continue
		}
		list = append(list, Use{HostID: hostID, EndpointID: e.ID, Kind: e.Kind, ProfileID: profileID,
			Address: strings.ToLower(e.Address), Port: e.Port, Key: credential.FirstKey(e.ID), direct: true})
	}
	if len(list) == 0 {
		return nil
	}
	return s.record(ctx, ws, list, actorID, howTyped)
}

// Seed takes over the addresses that were in use before the check existed,
// once. It must run before anything connects.
func (s *Service) Seed(ctx context.Context) error {
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM login_addresses_seeded`).Scan(&n); err != nil {
		return fmt.Errorf("reading the state of the confirmed addresses: %w", err)
	}
	if n > 0 {
		return nil
	}
	spaces, err := column(ctx, s.DB, `SELECT id FROM workspaces ORDER BY id`)
	if err != nil {
		return err
	}
	found := map[string][]Use{}
	total := 0
	for _, ws := range spaces {
		if found[ws], err = s.uses(ctx, ws, nil); err != nil {
			return err
		}
		total += len(found[ws])
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for ws, list := range found {
		for _, u := range list {
			if err := s.Creds.ConfirmAddressTx(ctx, tx, u.address(ws), "system", howBefore); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO login_addresses_seeded (id, at) VALUES (1, ?)`, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return fmt.Errorf("recording the state of the confirmed addresses: %w", err)
	}
	if total > 0 {
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Target: "credentials", Action: ActionConfirm, Result: "success",
			Details: map[string]any{"addresses": total, "confirmed_by": howBefore}}); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}
