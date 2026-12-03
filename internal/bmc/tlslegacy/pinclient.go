package tlslegacy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// ErrPinRevoked refuses a request after the endpoint's pin was reset or
// replaced while the client was in use; a new client dials again.
var ErrPinRevoked = errors.New("the endpoint's pin changed or was reset; connect again")

// actorKey carries the user a shared transport's dial is made for.
type actorKey struct{}

// sharedTransport is an endpoint's connection pool, shared by every
// client of the endpoint so that MaxConnsPerEndpoint holds per endpoint.
// It serves one workspace, host, address, port and pin; once any of them
// changes it is retired: every connection it opened, busy or idle, is
// closed and it opens no more.
type sharedTransport struct {
	workspaceID, hostID, endpointID, own, pin string
	tr                                        *http.Transport

	mu      sync.Mutex
	retired bool
	conns   map[*trackedConn]struct{}
}

// trackedConn is a pooled connection its transport can close.
type trackedConn struct {
	net.Conn
	st   *sharedTransport
	once sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.st.mu.Lock()
		delete(c.st.conns, c)
		c.st.mu.Unlock()
	})
	return c.Conn.Close()
}

// track registers a new connection, or refuses it once retired.
func (st *sharedTransport) track(nc net.Conn) (net.Conn, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.retired {
		return nil, ErrPinRevoked
	}
	c := &trackedConn{Conn: nc, st: st}
	st.conns[c] = struct{}{}
	return c, nil
}

// retire closes every connection and stops new ones.
func (st *sharedTransport) retire() {
	st.mu.Lock()
	st.retired = true
	conns := make([]*trackedConn, 0, len(st.conns))
	for c := range st.conns {
		conns = append(conns, c)
	}
	st.mu.Unlock()
	st.tr.CloseIdleConnections()
	for _, c := range conns {
		_ = c.Conn.Close()
	}
}

// Client returns an HTTP client for a BMC or HTTPS endpoint (connect), for
// T4.2 to T4.7. Clients of one endpoint share one connection pool. Every
// request checks again, as sshx does for its connections, that the actor
// may connect, the vault is unsealed (G9), the endpoint still has the
// address and port the client was made for, and the pin the pool's
// connections matched is still the endpoint's pin (G7, T29); otherwise it
// is refused and the pool's connections are closed, busy ones included.
// New connections come from Dialer's checks. cfg's Address, Port and Dial
// are ignored; its limits apply to this client's requests.
func (s *PinService) Client(ctx context.Context, actorID, workspaceID, hostID, endpointID string, cfg ClientConfig) (*http.Client, error) {
	if err := s.authorize(ctx, actorID, rbac.PermConnect, workspaceID); err != nil {
		return nil, err
	}
	t, err := s.target(ctx, workspaceID, hostID, endpointID)
	if err != nil {
		return nil, err
	}
	own := hostPort(t.ep.Address, strconv.Itoa(t.ep.Port))
	g := &guard{closeIdle: func() { s.closeIdle(endpointID) }}
	g.pick = func(ctx context.Context) (context.Context, *http.Transport, error) {
		ctx = context.WithValue(ctx, actorKey{}, actorID)
		tr, err := s.current(ctx, actorID, workspaceID, hostID, endpointID, own)
		return ctx, tr, err
	}
	return newClient(own, cfg, g), nil
}

// current does a request's checks and returns the endpoint's pool,
// retiring one made for another address, port or pin.
func (s *PinService) current(ctx context.Context, actorID, workspaceID, hostID, endpointID, own string) (*http.Transport, error) {
	if err := s.authorize(ctx, actorID, rbac.PermConnect, workspaceID); err != nil {
		return nil, err
	}
	if err := s.unsealed(ctx); err != nil {
		s.retire(endpointID)
		return nil, err
	}
	t, err := s.target(ctx, workspaceID, hostID, endpointID)
	if err != nil {
		s.retire(endpointID)
		return nil, err
	}
	if hostPort(t.ep.Address, strconv.Itoa(t.ep.Port)) != own {
		s.retire(endpointID)
		return nil, ErrEndpointChanged
	}
	p, err := loadPins(ctx, s.db, workspaceID, endpointID)
	if err != nil {
		return nil, err
	}
	if p.pinned == nil {
		s.retire(endpointID)
		return nil, ErrPinUnconfirmed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.transports[endpointID]
	if st != nil && st.workspaceID == workspaceID && st.hostID == hostID && st.own == own &&
		samePin(st.pin, p.pinned.Fingerprint) {
		return st.tr, nil
	}
	if st != nil {
		delete(s.transports, endpointID)
		go st.retire()
	}
	want := t.ep
	st = &sharedTransport{workspaceID: workspaceID, hostID: hostID, endpointID: endpointID, own: own,
		pin: p.pinned.Fingerprint, conns: map[*trackedConn]struct{}{}}
	st.tr = newTransport(own, func(ctx context.Context) (*Conn, error) {
		actorID, _ := ctx.Value(actorKey{}).(string)
		if actorID == "" {
			return nil, rbac.ErrForbidden
		}
		c, err := s.dial(ctx, actorID, workspaceID, hostID, endpointID, &want)
		if err == nil && !samePin(c.Fingerprint(), st.pin) {
			// The pin changed between the check and the dial.
			_ = c.Close()
			return nil, ErrPinRevoked
		}
		return c, err
	}, st.track)
	s.transports[endpointID] = st
	return st.tr, nil
}

// retire closes an endpoint's pool, busy connections included, after its
// pin changed or was reset or a request found it stale.
func (s *PinService) retire(endpointID string) {
	s.mu.Lock()
	st := s.transports[endpointID]
	delete(s.transports, endpointID)
	s.mu.Unlock()
	if st != nil {
		st.retire()
	}
}

// closeIdle closes an endpoint's idle pooled connections.
func (s *PinService) closeIdle(endpointID string) {
	s.mu.Lock()
	st := s.transports[endpointID]
	s.mu.Unlock()
	if st != nil {
		st.tr.CloseIdleConnections()
	}
}
