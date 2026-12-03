package tlslegacy

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// CertView is one stored certificate as an admin sees it. Fingerprint is
// the pin; the other certificate details are for comparison only.
type CertView struct {
	CertInfo
	Profile Profile
	Version string
	Suite   string
	// At and By are when and by whom it was observed (pending) or
	// confirmed (pinned).
	At time.Time
	By string
	// Revision names this exact record: the certificate, profile, version
	// and suite, time and observer. A confirm names the revision the admin
	// was shown, so a pending certificate re-observed meanwhile, even with
	// the same key over another protocol, is never pinned unseen.
	Revision string
}

// ProfileRef names a credential profile. Name and Username are empty if the
// profile is missing.
type ProfileRef struct {
	ID, Name, Username string
}

// PinView is what an admin sees before confirming a certificate: the
// certificates, the endpoint, and the credential that would go to the
// device once it is pinned (T45).
type PinView struct {
	HostID, HostName                  string
	EndpointID, Kind, Driver, Address string
	Port                              int
	Pinned, Pending                   *CertView
	// BMCProfile is the host's resolved BMC credential profile, or nil.
	BMCProfile *ProfileRef
}

// Pin returns an endpoint's certificates and the resolved BMC credential
// profile (view).
func (s *PinService) Pin(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (PinView, error) {
	if err := s.authorize(ctx, actorID, rbac.PermView, workspaceID); err != nil {
		return PinView{}, err
	}
	t, err := s.target(ctx, workspaceID, hostID, endpointID)
	if err != nil {
		return PinView{}, err
	}
	p, err := loadPins(ctx, s.db, workspaceID, endpointID)
	if err != nil {
		return PinView{}, err
	}
	v := PinView{HostID: t.host.ID, HostName: t.host.Name, EndpointID: t.ep.ID, Kind: t.ep.Kind,
		Driver: t.ep.Driver, Address: t.ep.Address, Port: t.ep.Port}
	if v.Pinned, err = certView(p.pinned); err != nil {
		return PinView{}, err
	}
	if v.Pending, err = certView(p.pending); err != nil {
		return PinView{}, err
	}
	_, r, err := s.inv.HostSettings(ctx, workspaceID, hostID)
	if err != nil {
		return PinView{}, fmt.Errorf("resolving settings: %w", err)
	}
	if r.BMCCredentialProfile.Value != nil {
		ref := &ProfileRef{ID: *r.BMCCredentialProfile.Value}
		pr, err := s.creds.Profile(ctx, workspaceID, ref.ID)
		switch {
		case err == nil:
			ref.Name, ref.Username = pr.Name, pr.Username
		case !errors.Is(err, credential.ErrNotFound):
			return PinView{}, fmt.Errorf("reading profile: %w", err)
		}
		v.BMCProfile = ref
	}
	return v, nil
}

func certView(c *certSlot) (*CertView, error) {
	if c == nil {
		return nil, nil
	}
	cert, err := x509.ParseCertificate(c.der)
	if err != nil {
		return nil, fmt.Errorf("parsing stored certificate: %w", err)
	}
	v := &CertView{CertInfo: Describe(cert), Profile: c.Profile, At: c.At, By: c.By, Revision: c.revision()}
	// The stored fingerprint is the one confirmed or to confirm.
	v.Fingerprint = c.Fingerprint
	v.Version, v.Suite = splitTLS(c.TLS)
	return v, nil
}

// revision is the SHA-256 of every field of the slot, each prefixed with
// its length.
func (c *certSlot) revision() string {
	h := sha256.New()
	for _, f := range []string{c.Fingerprint, string(c.Profile), c.TLS, c.At.UTC().Format(timeFormat), c.By, string(c.der)} {
		h.Write([]byte(strconv.Itoa(len(f)) + ":" + f))
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// ConfirmPin pins the endpoint's pending certificate (trust_host_keys).
// The admin names the fingerprint and the revision they were shown; a
// pending certificate that changed since, or was observed again with
// another profile, version, suite, time or observer, is refused
// (ErrFingerprintMismatch). Audited with the
// old and new fingerprints, the profile and suite, the observer and the
// resolved BMC credential profile (T44, T45). The endpoint's pooled
// connections are closed, busy ones included, so the next request checks
// the new pin.
func (s *PinService) ConfirmPin(ctx context.Context, actorID, workspaceID, hostID, endpointID, fingerprint, revision string) error {
	ev := newEvent(ActionPinConfirm, actorID, workspaceID, hostID, endpointID)
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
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
			return ErrNoPending
		}
		if len(fingerprint) > maxFingerprintBytes || !samePin(fingerprint, p.pending.Fingerprint) ||
			len(revision) > maxFingerprintBytes || !samePin(revision, p.pending.revision()) {
			return ErrFingerprintMismatch
		}
		ev.Details["address"], ev.Details["port"] = t.ep.Address, t.ep.Port
		ev.Details["fingerprint"], ev.Details["profile"] = p.pending.Fingerprint, string(p.pending.Profile)
		ev.Details["version"], ev.Details["suite"] = splitTLS(p.pending.TLS)
		ev.Details["observed_by"] = auditID(p.pending.By)
		ev.Details["previous_fingerprint"] = nil
		if p.pinned != nil {
			ev.Details["previous_fingerprint"] = p.pinned.Fingerprint
		}
		_, r, err := s.inv.HostSettings(ctx, workspaceID, hostID)
		if err != nil {
			return fmt.Errorf("resolving settings: %w", err)
		}
		ev.Details["bmc_credential_profile"] = r.BMCCredentialProfile.Value
		_, err = tx.ExecContext(ctx, `UPDATE tls_pins SET pinned_fingerprint = pending_fingerprint,
			pinned_cert = pending_cert, pinned_profile = pending_profile, pinned_tls = pending_tls,
			pinned_at = ?, pinned_by = ?,
			pending_fingerprint = NULL, pending_cert = NULL, pending_profile = NULL, pending_tls = NULL,
			observed_at = NULL, observed_by = NULL
			WHERE endpoint_id = ?`, s.now().UTC().Format(timeFormat), actorID, endpointID)
		if err != nil {
			return fmt.Errorf("pinning certificate: %w", err)
		}
		return nil
	})
	if err == nil {
		s.retire(endpointID)
	}
	return err
}

// ResetPin removes an endpoint's pinned and pending certificates
// (trust_host_keys); the next connection needs a confirmed first pin.
// The endpoint's pooled connections are closed, busy ones included.
func (s *PinService) ResetPin(ctx context.Context, actorID, workspaceID, hostID, endpointID string) error {
	ev := newEvent(ActionPinReset, actorID, workspaceID, hostID, endpointID)
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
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
		if _, err := tx.ExecContext(ctx, `DELETE FROM tls_pins WHERE endpoint_id = ?`, endpointID); err != nil {
			return fmt.Errorf("removing pins: %w", err)
		}
		return nil
	})
	if err == nil {
		s.retire(endpointID)
	}
	return err
}
