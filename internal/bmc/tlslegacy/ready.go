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
	if err := s.authorize(ctx, actorID, rbac.PermConnect, workspaceID); err != nil {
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
		Address: t.ep.Address, Port: t.ep.Port, Fingerprint: p.pinned.Fingerprint, Profile: p.pinned.Profile}, nil
}
