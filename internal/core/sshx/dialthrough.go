package sshx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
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
// endpoint (T9.7 Decision 4). The SSH connection is Connect's, with its
// checks: connect, the vault unsealed, the jump host's own jump chain, and
// every hop's pinned key before its credential (G7, G9, T34); Connect
// writes ssh.connect. dest is resolved by the jump host, as for a hop
// behind a jump host; an IP literal must pass inventory.DeniedAddr. The
// jump host's refusal text is not passed on. The caller closes the
// returned connection.
func (s *Service) DialThrough(ctx context.Context, actorID, workspaceID, jumpHostID string, dest Destination) (*ThroughConn, error) {
	if err := s.authorize(ctx, actorID, rbac.PermConnect, workspaceID); err != nil {
		return nil, err
	}
	if err := ValidDestination(dest); err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(dest.Host); err == nil && inventory.DeniedAddr(ip) {
		return nil, ErrDeniedAddress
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
	c, err := s.Connect(ctx, actorID, workspaceID, jumpHostID, endpointID)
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
