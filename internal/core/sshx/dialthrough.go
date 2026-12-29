package sshx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/lumarack/lumarack/internal/core/inventory"
)

// ThroughDialTimeout bounds opening the direct-tcpip channel once the SSH
// connection is up (T9.7 Decision 4).
const ThroughDialTimeout = DialTimeout

// ThroughConn is a TCP connection opened as a direct-tcpip channel through
// an SSH connection. Closing it closes the channel and the SSH connection
// with its whole chain. Connection is the ID of the ssh.connect event.
type ThroughConn struct {
	net.Conn
	Connection string
	client     *Client
	s          *Service
	once       sync.Once
}

// Recheck is the check every SSH session runs on its connection: the
// user still has connect, the vault is unsealed, and every hop is still
// pinned to the key it presented. It returns rbac.ErrForbidden,
// rbac.ErrNotMember, ErrSealed or ErrPinRevoked when not (G7, G9, T14).
func (c *ThroughConn) Recheck(ctx context.Context) error {
	return c.s.recheck(ctx, c.client.actorID, c.client.workspaceID, c.client)
}

// HostKey is the fingerprint the SSH server at the end of the chain proved.
func (c *ThroughConn) HostKey() string { return c.client.Fingerprint }

// Close closes the channel, then the SSH connection.
func (c *ThroughConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		_ = c.client.Close()
	})
	return err
}

// DialThrough opens a TCP connection to dest as a direct-tcpip channel
// through jumpHostID, a host of the workspace with exactly one SSH
// endpoint (T9.7 Decision 4), for a connection to forHostID, the host whose
// resolved jump host it must be (anything else is ErrJumpChain, so the
// caller cannot pick the jump host). The user needs connect on forHostID, not on
// the jump host, which is transit (T10.1 Decision 5), and every recheck
// asks about forHostID. The SSH connection is Connect's, with its checks:
// the vault unsealed, the jump host's own jump chain, and every hop's
// pinned key before its credential (G7, G9, T34); it writes ssh.connect
// with for_host. dest is resolved by the jump host, as for a hop behind a
// jump host; an IP literal must pass inventory.DeniedAddr. The jump host's
// refusal text is not passed on. The caller closes the returned
// connection.
func (s *Service) DialThrough(ctx context.Context, actorID, workspaceID, forHostID, jumpHostID string, dest Destination) (*ThroughConn, error) {
	if err := s.authorizeOpen(ctx, actorID, workspaceID, forHostID); err != nil {
		return nil, err
	}
	if err := ValidDestination(dest); err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(dest.Host); err == nil && inventory.DeniedAddr(ip) {
		return nil, ErrDeniedAddress
	}
	// The jump host must be the one forHostID resolves now: the permission
	// was checked on forHostID only, so a caller cannot name another host
	// to tunnel through (T10.1b2a review M1). Any mismatch, a missing host
	// or none set is the same ErrJumpChain.
	_, r, err := s.inv.HostSettings(ctx, workspaceID, forHostID)
	if errors.Is(err, inventory.ErrNotFound) {
		return nil, ErrJumpChain
	}
	if err != nil {
		return nil, fmt.Errorf("resolving settings: %w", err)
	}
	if r.JumpHost.Value == nil || *r.JumpHost.Value != jumpHostID {
		return nil, ErrJumpChain
	}
	_, eps, err := s.inv.Host(ctx, workspaceID, jumpHostID)
	if errors.Is(err, inventory.ErrNotFound) {
		return nil, ErrJumpChain
	}
	if err != nil {
		return nil, fmt.Errorf("reading jump host: %w", err)
	}
	endpointID, n := "", 0
	for _, e := range eps {
		if e.Kind == "ssh" {
			endpointID, n = e.ID, n+1
		}
	}
	if n != 1 {
		return nil, ErrJumpChain
	}
	c, err := s.connect(ctx, actorID, workspaceID, forHostID, jumpHostID, endpointID, opening{})
	if err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, ThroughDialTimeout)
	conn, err := c.client.DialContext(dctx, "tcp", dest.String())
	cancel()
	if err != nil {
		_ = c.Close()
		return nil, ErrUnreachable
	}
	return &ThroughConn{Conn: conn, Connection: c.ID, client: c, s: s}, nil
}

// DialFrom opens dest from hostID itself, over the host's own SSH
// connection (R0.11: a VNC or RDP server that listens on the host, often on
// its loopback only). The user needs connect on the host; the pins, the
// jump chain, the credential and the seal are Connect's. The returned
// connection is rechecked and closed as DialThrough's.
func (s *Service) DialFrom(ctx context.Context, actorID, workspaceID, hostID string, dest Destination) (*ThroughConn, error) {
	if err := s.authorizeOpen(ctx, actorID, workspaceID, hostID); err != nil {
		return nil, err
	}
	if err := ValidDestination(dest); err != nil {
		return nil, err
	}
	// The host's own loopback is what this is often for; other denied
	// addresses stay denied, whatever was stored.
	if ip, err := netip.ParseAddr(dest.Host); err == nil && !ip.IsLoopback() && inventory.DeniedAddr(ip) {
		return nil, ErrDeniedAddress
	}
	_, eps, err := s.inv.Host(ctx, workspaceID, hostID)
	if errors.Is(err, inventory.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading host: %w", err)
	}
	endpointID := ""
	for _, e := range eps {
		if e.Kind == "ssh" {
			endpointID = e.ID
			break
		}
	}
	if endpointID == "" {
		return nil, ErrNotFound
	}
	c, err := s.Connect(ctx, actorID, workspaceID, hostID, endpointID)
	if err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, ThroughDialTimeout)
	conn, err := c.client.DialContext(dctx, "tcp", dest.String())
	cancel()
	if err != nil {
		_ = c.Close()
		return nil, ErrUnreachable
	}
	return &ThroughConn{Conn: conn, Connection: c.ID, client: c, s: s}, nil
}
