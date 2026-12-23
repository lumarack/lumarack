package tlslegacy

import (
	"context"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Ready describes a BMC or HTTPS endpoint that may be connected to: the
// actor holds connect, the vault is unsealed and the endpoint has a
// confirmed pin with no different certificate seen since.
type Ready struct {
	HostName                          string
	EndpointID, Kind, Driver, Address string
	Port                              int
	// ExperimentalLogin is the endpoint's switch for untried drivers (T173).
	ExperimentalLogin bool
	// Fingerprint and Profile are the confirmed pin's.
	Fingerprint string
	Profile     Profile
}

// Ready checks, without dialing, that actorID may connect to the endpoint
// now (T4.2): connect through rbac, an unsealed vault (G9), the endpoint
// in the workspace (T12) and a confirmed pin (T44). A pinned endpoint
// whose device has since shown another key is ErrPinChanged, since every
// dial would be refused.
func (s *PinService) Ready(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (Ready, error) {
	if err := s.authorizeHost(ctx, actorID, rbac.PermConnect, workspaceID, hostID); err != nil {
		return Ready{}, err
	}
	if err := s.unsealed(ctx); err != nil {
		return Ready{}, err
	}
	t, err := s.target(ctx, workspaceID, hostID, endpointID)
	if err != nil {
		return Ready{}, err
	}
	p, err := loadPins(ctx, s.db, workspaceID, endpointID)
	if err != nil {
		return Ready{}, err
	}
	switch {
	case p.pinned == nil:
		return Ready{}, ErrPinUnconfirmed
	case p.pending != nil:
		return Ready{}, ErrPinChanged
	}
	return Ready{HostName: t.host.Name, EndpointID: t.ep.ID, Kind: t.ep.Kind, Driver: t.ep.Driver,
		Address: t.ep.Address, Port: t.ep.Port, Fingerprint: p.pinned.Fingerprint, Profile: p.pinned.Profile,
		ExperimentalLogin: t.ep.ExperimentalLogin}, nil
}

// ExperimentalLogin returns the endpoint's switch as it is now, for the
// session pool, which ends its sessions once it is off (T173), and the
// driver it is for, which ends them when it is another. It checks no
// permission: the switch is no secret and gives nothing by itself.
func (s *PinService) ExperimentalLogin(ctx context.Context, workspaceID, hostID, endpointID string) (driver string, on bool, err error) {
	t, err := s.target(ctx, workspaceID, hostID, endpointID)
	if err != nil {
		return "", false, err
	}
	return t.ep.Driver, t.ep.ExperimentalLogin, nil
}

// PinState returns the fingerprint of a BMC endpoint's confirmed pin, for
// the Redfish collector, which acts for no user (T5.1, T49). It checks no
// permission and reads only: it dials nothing, reads no credential and
// writes no pending certificate or event. An endpoint with no confirmed pin
// is ErrPinUnconfirmed; one whose device has since shown another
// certificate is ErrPinChanged; another workspace's endpoint, or one that
// is not a BMC, is ErrNotFound (T12). A fingerprint is not a secret, so no
// caller allowlist applies; using the endpoint still needs
// CollectorClient, which re-checks the seal and the pin.
func (s *PinService) PinState(ctx context.Context, workspaceID, hostID, endpointID string) (string, error) {
	t, err := s.target(ctx, workspaceID, hostID, endpointID)
	if err != nil {
		return "", err
	}
	if t.ep.Kind != "bmc" {
		return "", ErrNotFound
	}
	p, err := loadPins(ctx, s.db, workspaceID, endpointID)
	if err != nil {
		return "", err
	}
	switch {
	case p.pinned == nil:
		return "", ErrPinUnconfirmed
	case p.pending != nil:
		return "", ErrPinChanged
	}
	return p.pinned.Fingerprint, nil
}
