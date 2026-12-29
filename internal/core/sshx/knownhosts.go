package sshx

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx/knownkeys"
)

// Trusting the host keys of a file (R0.19, T223). An admin sees every host
// that a file has a key for and confirms them. A key that differs from a
// confirmed one is listed and never put in its place. A pinned key is compared
// with the server's own at every connection, wherever it came from, so a wrong
// entry stops a connection and never sends a login to another machine.

// ActionHostKeyImport is the audit action of reading a file of host keys; each
// key that is confirmed from it has an ssh.hostkey.confirm of its own.
const ActionHostKeyImport = "ssh.hostkey.import"

// States of an endpoint that a file has a key for.
const (
	// KnownNew: no key is confirmed; this one can be.
	KnownNew = "new"
	// KnownSame: this key, or another of the host's keys, is confirmed already.
	KnownSame = "same"
	// KnownDiffers: another key is confirmed, or was seen on the host.
	KnownDiffers = "differs"
	// KnownUnclear: the file has several keys of one type, or none that is
	// accepted.
	KnownUnclear = "unclear"
	// KnownRevoked: the file says not to trust it.
	KnownRevoked = "revoked"
)

// maxKnownHosts bounds one import; it is more than a workspace holds.
const maxKnownHosts = 50_000

// KnownHost is an endpoint that a file has a key for.
type KnownHost struct {
	HostID, HostName, EndpointID, Address string
	Port                                  int
	// Via is the name of the jump host in front of it: the address may be
	// another machine there than where the file was made.
	Via              string
	State            string
	Type             string
	Fingerprint      string
	OtherFingerprint string // the confirmed or seen one, for KnownDiffers
	key              ssh.PublicKey
	profile, jump    *string
}

// KnownPlan is what a file would change.
type KnownPlan struct {
	Format        string
	Keys, Skipped int
	// Unmatched counts the SSH endpoints the file has nothing about.
	Unmatched int
	Hosts     []KnownHost
}

// KnownChoice is a key an admin confirms: the one that was shown.
type KnownChoice struct{ EndpointID, Fingerprint string }

// PlanKnownHosts reads a file and says which hosts it has keys for
// (trust_host_keys). Nothing is stored.
func (s *Service) PlanKnownHosts(ctx context.Context, actorID, workspaceID string, file []byte) (KnownPlan, error) {
	if err := s.authorize(ctx, actorID, rbac.PermTrustHostKeys, workspaceID); err != nil {
		ev := newEvent(ActionHostKeyImport, actorID, workspaceID, "")
		ev.Target = "workspace:" + auditID(workspaceID)
		return KnownPlan{}, s.auditFailure(ctx, ev, err)
	}
	return s.planKnown(ctx, workspaceID, file)
}

// ConfirmKnownHosts confirms the chosen keys of a file (trust_host_keys). The
// file is read again: only a key that is still new, with the fingerprint that
// was shown, is confirmed. It returns how many were.
func (s *Service) ConfirmKnownHosts(ctx context.Context, actorID, workspaceID string, file []byte, chosen []KnownChoice) (int, error) {
	ev := newEvent(ActionHostKeyImport, actorID, workspaceID, "")
	ev.Target = "workspace:" + auditID(workspaceID)
	if err := s.authorize(ctx, actorID, rbac.PermTrustHostKeys, workspaceID); err != nil {
		return 0, s.auditFailure(ctx, ev, err)
	}
	if len(chosen) > maxKnownHosts {
		return 0, s.auditFailure(ctx, ev, ErrToolInput)
	}
	want := make(map[string]string, len(chosen))
	for _, c := range chosen {
		want[c.EndpointID] = c.Fingerprint
	}
	// Reading and comparing takes time, so it is done before the transaction,
	// which only looks whether anything changed since.
	p, err := s.planKnown(ctx, workspaceID, file)
	if err != nil {
		return 0, s.auditFailure(ctx, ev, err)
	}
	n := 0
	err = s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := s.authorize(ctx, actorID, rbac.PermTrustHostKeys, workspaceID); err != nil {
			return err
		}
		at := s.now().UTC().Format(timeFormat)
		for _, h := range p.Hosts {
			if h.State != KnownNew || want[h.EndpointID] != h.Fingerprint {
				continue
			}
			// The address is still the one the file named, no key was confirmed,
			// and none was seen but this one.
			res, err := tx.ExecContext(ctx, `INSERT INTO ssh_host_keys (endpoint_id, pinned_type, pinned_key, pinned_fingerprint, pinned_at, pinned_by)
				SELECT e.id, ?1, ?2, ?3, ?4, ?5 FROM endpoints e JOIN hosts h ON h.id = e.host_id
				WHERE e.id = ?6 AND h.workspace_id = ?7 AND e.kind = 'ssh' AND e.address = ?8 AND e.port = ?9
				ON CONFLICT (endpoint_id) DO UPDATE SET pinned_type = excluded.pinned_type, pinned_key = excluded.pinned_key,
					pinned_fingerprint = excluded.pinned_fingerprint, pinned_at = excluded.pinned_at, pinned_by = excluded.pinned_by,
					pending_type = NULL, pending_key = NULL, pending_fingerprint = NULL, observed_at = NULL, observed_by = NULL, pending_via = NULL
				WHERE pinned_key IS NULL AND (pending_key IS NULL OR pending_key = excluded.pinned_key OR pending_type <> excluded.pinned_type)`,
				h.Type, h.key.Marshal(), h.Fingerprint, at, actorID, h.EndpointID, workspaceID, h.Address, h.Port)
			if err != nil {
				return fmt.Errorf("pinning host key: %w", err)
			}
			if done, err := res.RowsAffected(); err != nil {
				return fmt.Errorf("pinning host key: %w", err)
			} else if done == 0 {
				continue
			}
			one := newEvent(ActionHostKeyConfirm, actorID, workspaceID, h.EndpointID)
			one.Details["host"], one.Details["fingerprint"], one.Details["key_type"] = auditID(h.HostID), h.Fingerprint, h.Type
			one.Details["from_file"] = p.Format
			one.Details["ssh_credential_profile"], one.Details["jump_host"] = h.profile, h.jump
			if err := s.audit.AppendTx(ctx, tx, one); err != nil {
				return fmt.Errorf("writing audit event: %w", err)
			}
			n++
		}
		ev.Details["format"], ev.Details["confirmed"] = p.Format, n
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// planKnown is matchKnown with the jump host and login of each host.
func (s *Service) planKnown(ctx context.Context, workspaceID string, file []byte) (KnownPlan, error) {
	p, err := matchKnown(ctx, s.db, workspaceID, file)
	if err != nil {
		return KnownPlan{}, err
	}
	names := map[string]string{}
	for i := range p.Hosts {
		h := &p.Hosts[i]
		_, r, err := s.inv.HostSettings(ctx, workspaceID, h.HostID)
		if errors.Is(err, inventory.ErrNotFound) {
			continue
		}
		if err != nil {
			return KnownPlan{}, fmt.Errorf("resolving settings: %w", err)
		}
		h.profile, h.jump = r.SSHCredentialProfile.Value, r.JumpHost.Value
		if h.jump == nil {
			continue
		}
		name, ok := names[*h.jump]
		if !ok {
			name = "a jump host"
			if hv, _, err := s.inv.Host(ctx, workspaceID, *h.jump); err == nil {
				name = hv.Name
			}
			names[*h.jump] = name
		}
		h.Via = name
	}
	return p, nil
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func matchKnown(ctx context.Context, q querier, workspaceID string, file []byte) (KnownPlan, error) {
	f, err := knownkeys.Read(file)
	if err != nil {
		return KnownPlan{}, err
	}
	p := KnownPlan{Format: f.Format, Keys: f.Len(), Skipped: f.Skipped}
	rows, err := q.QueryContext(ctx, `SELECT h.id, h.name, e.id, e.address, e.port, k.pinned_type, k.pinned_key, k.pinned_fingerprint,
		k.pending_type, k.pending_key, k.pending_fingerprint
		FROM endpoints e JOIN hosts h ON h.id = e.host_id LEFT JOIN ssh_host_keys k ON k.endpoint_id = e.id
		WHERE h.workspace_id = ? AND e.kind = 'ssh' ORDER BY host_order(h.name), h.id, e.id LIMIT ?`, workspaceID, maxKnownHosts)
	if err != nil {
		return KnownPlan{}, fmt.Errorf("reading endpoints: %w", err)
	}
	defer func() { _ = rows.Close() }()
	type stored struct {
		KnownHost
		pinned, pending keySlot
	}
	var all []stored
	var places []knownkeys.Place
	for rows.Next() {
		var x stored
		var pt, pf, qt, qf sql.NullString
		if err := rows.Scan(&x.HostID, &x.HostName, &x.EndpointID, &x.Address, &x.Port, &pt, &x.pinned.key, &pf, &qt, &x.pending.key, &qf); err != nil {
			return KnownPlan{}, fmt.Errorf("reading endpoints: %w", err)
		}
		x.pinned.Type, x.pinned.Fingerprint, x.pending.Type, x.pending.Fingerprint = pt.String, pf.String, qt.String, qf.String
		all = append(all, x)
		places = append(places, knownkeys.Place{Host: x.Address, Port: x.Port})
	}
	if err := rows.Err(); err != nil {
		return KnownPlan{}, fmt.Errorf("reading endpoints: %w", err)
	}
	found, err := f.Find(ctx, places)
	if err != nil {
		return KnownPlan{}, err
	}
	for i, x := range all {
		if len(found[i].Keys) == 0 {
			p.Unmatched++
			continue
		}
		h := x.KnownHost
		h.judge(found[i], x.pinned, x.pending)
		p.Hosts = append(p.Hosts, h)
	}
	return p, nil
}

// judge decides what a file's keys for h mean beside the keys that are stored.
func (h *KnownHost) judge(f knownkeys.Found, pinned, pending keySlot) {
	show := func(state string, k ssh.PublicKey) {
		h.State, h.key, h.Type, h.Fingerprint = state, k, k.Type(), ssh.FingerprintSHA256(k)
	}
	byType := map[string][]ssh.PublicKey{}
	twice := false
	for _, k := range f.Keys {
		for _, r := range f.Revoked {
			if keysEqual(r.Marshal(), k.Marshal()) {
				show(KnownRevoked, k)
				return
			}
		}
		if checkKey(k) == nil {
			byType[k.Type()] = append(byType[k.Type()], k)
			twice = twice || len(byType[k.Type()]) > 1
		}
	}
	for _, s := range []keySlot{pinned, pending} {
		ks := byType[s.Type]
		if s.key == nil || len(ks) == 0 {
			continue
		}
		if !slices.ContainsFunc(ks, func(k ssh.PublicKey) bool { return keysEqual(s.key, k.Marshal()) }) {
			show(KnownDiffers, ks[0])
			h.OtherFingerprint = s.Fingerprint
			return
		}
	}
	if pinned.key != nil {
		h.State, h.Type, h.Fingerprint = KnownSame, pinned.Type, pinned.Fingerprint
		return
	}
	if twice || len(byType) == 0 {
		show(KnownUnclear, f.Keys[0])
		return
	}
	// The type a connection asks for first.
	for _, t := range []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA} {
		if ks := byType[t]; len(ks) > 0 {
			show(KnownNew, ks[0])
			return
		}
	}
}
