package sshx

import (
	"context"
	"crypto/rsa"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Host key bounds.
const (
	minRSABits = 2048
	maxRSABits = 16384
	// maxFingerprintBytes bounds a submitted fingerprint before comparing.
	maxFingerprintBytes = 128
)

const timeFormat = time.RFC3339Nano

// KeyInfo describes one stored host key. Fingerprints and key types are
// public; the key itself is never returned.
type KeyInfo struct {
	Type        string
	Fingerprint string
	At          time.Time
	By          string
}

// keySlot is a stored host key.
type keySlot struct {
	KeyInfo
	key []byte
}

// pins are an endpoint's pinned and pending keys; either may be nil.
type pins struct {
	pinned, pending *keySlot
	// via is the pending key's jump chain (viaOf), or "" if unknown.
	via string
}

// target is an SSH endpoint of a host of the workspace.
type target struct {
	host inventory.Host
	ep   inventory.Endpoint
}

// target loads an SSH endpoint of a host of the workspace. Another
// workspace's host, another host's endpoint or a non-SSH endpoint is
// ErrNotFound (T12).
func (s *Service) target(ctx context.Context, workspaceID, hostID, endpointID string) (target, error) {
	hv, eps, err := s.inv.Host(ctx, workspaceID, hostID)
	if errors.Is(err, inventory.ErrNotFound) {
		return target{}, ErrNotFound
	}
	if err != nil {
		return target{}, fmt.Errorf("reading host: %w", err)
	}
	for _, e := range eps {
		if e.ID == endpointID && e.Kind == "ssh" {
			return target{host: hv.Host, ep: e}, nil
		}
	}
	return target{}, ErrNotFound
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// loadPins reads an endpoint's keys. The join through hosts keeps it to the
// workspace (T12).
func loadPins(ctx context.Context, q queryRower, workspaceID, endpointID string) (pins, error) {
	var pt, pf, pa, pb, qt, qf, qa, qb, via sql.NullString
	var pk, qk []byte
	err := q.QueryRowContext(ctx, `SELECT k.pinned_type, k.pinned_key, k.pinned_fingerprint, k.pinned_at, k.pinned_by,
		k.pending_type, k.pending_key, k.pending_fingerprint, k.observed_at, k.observed_by, k.pending_via
		FROM ssh_host_keys k JOIN endpoints e ON e.id = k.endpoint_id JOIN hosts h ON h.id = e.host_id
		WHERE h.workspace_id = ? AND k.endpoint_id = ?`, workspaceID, endpointID).
		Scan(&pt, &pk, &pf, &pa, &pb, &qt, &qk, &qf, &qa, &qb, &via)
	if errors.Is(err, sql.ErrNoRows) {
		return pins{}, nil
	}
	if err != nil {
		return pins{}, fmt.Errorf("reading host keys: %w", err)
	}
	p := pins{via: via.String}
	if p.pinned, err = slot(pt, pk, pf, pa, pb); err != nil {
		return pins{}, err
	}
	if p.pending, err = slot(qt, qk, qf, qa, qb); err != nil {
		return pins{}, err
	}
	return p, nil
}

func slot(typ sql.NullString, key []byte, fp, at, by sql.NullString) (*keySlot, error) {
	if !typ.Valid {
		return nil, nil
	}
	t, err := time.Parse(timeFormat, at.String)
	if err != nil {
		return nil, fmt.Errorf("reading host key time: %w", err)
	}
	return &keySlot{KeyInfo: KeyInfo{Type: typ.String, Fingerprint: fp.String, At: t, By: by.String}, key: key}, nil
}

// checkKey refuses host key types other than Ed25519, ECDSA and RSA of
// 2048 bits or more. Certificates and security-key types are refused too.
func checkKey(k ssh.PublicKey) error {
	if len(k.Marshal()) > maxKeyBytes {
		return ErrHostKeyType
	}
	switch k.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		return nil
	case ssh.KeyAlgoRSA:
		ck, ok := k.(ssh.CryptoPublicKey)
		if !ok {
			return ErrHostKeyType
		}
		rk, ok := ck.CryptoPublicKey().(*rsa.PublicKey)
		if !ok || rk.N.BitLen() < minRSABits || rk.N.BitLen() > maxRSABits {
			return ErrHostKeyType
		}
		return nil
	}
	return ErrHostKeyType
}

// hostKeyAlgorithms are the algorithms offered for the server's host key,
// in order of preference. With a pin, the pinned key's type comes first, so
// a server holding several keys presents the pinned one (the client's order
// decides), and a server that no longer holds a key of that type presents
// another, which is then a changed key rather than a failed handshake. RSA
// uses SHA-2 signatures only.
func hostKeyAlgorithms(pinned *keySlot) []string {
	all := []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	if pinned == nil {
		return all
	}
	first := []string{pinned.Type}
	if pinned.Type == ssh.KeyAlgoRSA {
		first = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	out := append([]string{}, first...)
	for _, a := range all {
		if !slices.Contains(first, a) {
			out = append(out, a)
		}
	}
	return out
}

// recordPending stores k as the endpoint's pending key, unless it is the
// pinned key by now.
func (s *Service) recordPending(ctx context.Context, tx *sql.Tx, workspaceID, endpointID, actorID, via string, k ssh.PublicKey) error {
	p, err := loadPins(ctx, tx, workspaceID, endpointID)
	if err != nil {
		return err
	}
	if p.pinned != nil && keysEqual(p.pinned.key, k.Marshal()) {
		return nil
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO ssh_host_keys
		(endpoint_id, pending_type, pending_key, pending_fingerprint, observed_at, observed_by, pending_via)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (endpoint_id) DO UPDATE SET pending_type = excluded.pending_type,
			pending_key = excluded.pending_key, pending_fingerprint = excluded.pending_fingerprint,
			observed_at = excluded.observed_at, observed_by = excluded.observed_by, pending_via = excluded.pending_via`,
		endpointID, k.Type(), k.Marshal(), ssh.FingerprintSHA256(k), s.now().UTC().Format(timeFormat), actorID, via)
	if err != nil {
		return fmt.Errorf("storing pending host key: %w", err)
	}
	return nil
}

// ProfileRef names a credential profile. Name and Username are empty if the
// profile is missing.
type ProfileRef struct {
	ID, Name, Username string
}

// HostRef names a host. Name is empty if the host is missing.
type HostRef struct {
	ID, Name string
}

// HostKeyView is what an admin sees before confirming a host key: the keys,
// and the credential that would go to the device once it is pinned (T45).
type HostKeyView struct {
	HostID, HostName, EndpointID, Address string
	Port                                  int
	Pinned, Pending                       *KeyInfo
	// SSHProfile is the host's resolved SSH credential profile, or nil.
	SSHProfile *ProfileRef
	// SSHUser is the resolved ssh_user setting, or "".
	SSHUser string
	// JumpChain are the jump hosts in front of the host, nearest first.
	JumpChain []HostRef
	// JumpChainRefused is true if Connect refuses the chain
	// (ErrJumpChain); JumpChain then ends with the offending host.
	JumpChainRefused bool
	// ChainChanged is true if the pending key was read through other jump
	// hosts than the host now uses, or before they were recorded; it must
	// be fetched again before it can be confirmed.
	ChainChanged bool
}

// HostKey returns an endpoint's keys and the resolved settings that decide
// which credential goes to it (view).
func (s *Service) HostKey(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (HostKeyView, error) {
	if err := s.authorize(ctx, actorID, rbac.PermView, workspaceID); err != nil {
		return HostKeyView{}, err
	}
	t, err := s.target(ctx, workspaceID, hostID, endpointID)
	if err != nil {
		return HostKeyView{}, err
	}
	p, err := loadPins(ctx, s.db, workspaceID, endpointID)
	if err != nil {
		return HostKeyView{}, err
	}
	v := HostKeyView{HostID: t.host.ID, HostName: t.host.Name, EndpointID: t.ep.ID, Address: t.ep.Address, Port: t.ep.Port}
	if p.pinned != nil {
		v.Pinned = &p.pinned.KeyInfo
	}
	if p.pending != nil {
		v.Pending = &p.pending.KeyInfo
	}
	_, r, err := s.inv.HostSettings(ctx, workspaceID, hostID)
	if err != nil {
		return HostKeyView{}, fmt.Errorf("resolving settings: %w", err)
	}
	if r.SSHCredentialProfile.Value != nil {
		ref := &ProfileRef{ID: *r.SSHCredentialProfile.Value}
		pr, err := s.creds.Profile(ctx, workspaceID, ref.ID)
		switch {
		case err == nil:
			ref.Name, ref.Username = pr.Name, pr.Username
		case !errors.Is(err, credential.ErrNotFound):
			return HostKeyView{}, fmt.Errorf("reading profile: %w", err)
		}
		v.SSHProfile = ref
	}
	if r.SSHUser.Value != nil {
		v.SSHUser = *r.SSHUser.Value
	}
	jumps, err := s.jumpChain(ctx, workspaceID, t, r.JumpHost.Value)
	if err != nil && !errors.Is(err, ErrJumpChain) {
		return HostKeyView{}, err
	}
	v.JumpChainRefused = err != nil
	for _, j := range jumps {
		v.JumpChain = append(v.JumpChain, HostRef{ID: j.host.ID, Name: j.host.Name})
	}
	v.ChainChanged = p.pending != nil && (v.JumpChainRefused || p.via != chainVia(jumps))
	return v, nil
}

// ConfirmHostKey pins the endpoint's pending key (trust_host_keys). The
// admin names the fingerprint they were shown; a pending key that changed
// since is refused (ErrFingerprintMismatch). Audited with the old and new
// fingerprints and the resolved SSH profile (T44, T45).
func (s *Service) ConfirmHostKey(ctx context.Context, actorID, workspaceID, hostID, endpointID, fingerprint string) error {
	ev := newEvent(ActionHostKeyConfirm, actorID, workspaceID, endpointID)
	ev.Details["host"] = auditID(hostID)
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := s.authorize(ctx, actorID, rbac.PermTrustHostKeys, workspaceID); err != nil {
			return err
		}
		t, err := s.target(ctx, workspaceID, hostID, endpointID)
		if err != nil {
			return err
		}
		p, err := loadPins(ctx, tx, workspaceID, endpointID)
		if err != nil {
			return err
		}
		if p.pending == nil {
			return ErrNoPendingKey
		}
		if len(fingerprint) > maxFingerprintBytes || fingerprint != p.pending.Fingerprint {
			return ErrFingerprintMismatch
		}
		ev.Details["fingerprint"], ev.Details["key_type"] = p.pending.Fingerprint, p.pending.Type
		ev.Details["observed_by"] = auditID(p.pending.By)
		if p.pinned != nil {
			ev.Details["previous_fingerprint"] = p.pinned.Fingerprint
		}
		_, r, err := s.inv.HostSettings(ctx, workspaceID, hostID)
		if err != nil {
			return fmt.Errorf("resolving settings: %w", err)
		}
		ev.Details["ssh_credential_profile"] = r.SSHCredentialProfile.Value
		ev.Details["jump_host"] = r.JumpHost.Value
		ev.Details["observed_via"] = p.via
		// The key must have been read through the chain the host uses now,
		// or the admin confirms a key some other jump host forwarded to.
		jumps, err := s.jumpChain(ctx, workspaceID, t, r.JumpHost.Value)
		if errors.Is(err, ErrJumpChain) || err == nil && p.via != chainVia(jumps) {
			return ErrChainChanged
		}
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE ssh_host_keys SET pinned_type = pending_type, pinned_key = pending_key,
			pinned_fingerprint = pending_fingerprint, pinned_at = ?, pinned_by = ?,
			pending_type = NULL, pending_key = NULL, pending_fingerprint = NULL, observed_at = NULL, observed_by = NULL,
			pending_via = NULL
			WHERE endpoint_id = ?`, s.now().UTC().Format(timeFormat), actorID, endpointID)
		if err != nil {
			return fmt.Errorf("pinning host key: %w", err)
		}
		return nil
	})
}

// ResetHostKey removes an endpoint's pinned and pending keys
// (trust_host_keys); the next connection needs a confirmed first pin.
func (s *Service) ResetHostKey(ctx context.Context, actorID, workspaceID, hostID, endpointID string) error {
	ev := newEvent(ActionHostKeyReset, actorID, workspaceID, endpointID)
	ev.Details["host"] = auditID(hostID)
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := s.authorize(ctx, actorID, rbac.PermTrustHostKeys, workspaceID); err != nil {
			return err
		}
		if _, err := s.target(ctx, workspaceID, hostID, endpointID); err != nil {
			return err
		}
		p, err := loadPins(ctx, tx, workspaceID, endpointID)
		if err != nil {
			return err
		}
		ev.Details["pinned_fingerprint"], ev.Details["pending_fingerprint"] = nil, nil
		if p.pinned != nil {
			ev.Details["pinned_fingerprint"] = p.pinned.Fingerprint
		}
		if p.pending != nil {
			ev.Details["pending_fingerprint"] = p.pending.Fingerprint
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM ssh_host_keys WHERE endpoint_id = ?`, endpointID); err != nil {
			return fmt.Errorf("removing host keys: %w", err)
		}
		return nil
	})
}

// viaOf records the jump hosts a key was read through, in dial order, as
// stored in pending_via.
func viaOf(jumps []target) string {
	ids := make([]string, len(jumps))
	for i, j := range jumps {
		ids[i] = j.host.ID + "/" + j.ep.ID
	}
	b, _ := json.Marshal(ids) //nolint:errchkjson // a list of strings
	return string(b)
}

// chainVia is viaOf for a jump chain as jumpChain returns it, nearest
// first.
func chainVia(jumps []chainHost) string {
	ts := make([]target, len(jumps))
	for i, j := range jumps {
		ts[len(jumps)-1-i] = j.target
	}
	return viaOf(ts)
}

// hopVia is viaOf for the hops of a connection before index n.
func hopVia(hops []hop, n int) string {
	ts := make([]target, n)
	for i := range ts {
		ts[i] = hops[i].target
	}
	return viaOf(ts)
}
