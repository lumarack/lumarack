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

// poolKey marks the requests of a SessionClient, which act for no user.
// Only SessionClient sets it. It is read in one place only, the shared
// transport's dial, and only when no actor is set; a user's client always
// sets its actor, and every other entry point checks its actor's
// permission whatever the context holds.
type poolKey struct{}

// forPool reports whether ctx belongs to a SessionClient request.
func forPool(ctx context.Context) bool {
	v, _ := ctx.Value(poolKey{}).(bool)
	return v
}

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
	if err := s.authorizeHost(ctx, actorID, rbac.PermConnect, workspaceID, hostID); err != nil {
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
		st, err := s.shared(ctx, actorID, false, workspaceID, hostID, endpointID, own)
		if err != nil {
			return ctx, nil, err
		}
		if cfg.Fingerprint != "" && !samePin(st.pin, cfg.Fingerprint) {
			return ctx, nil, ErrPinRevoked
		}
		return ctx, st.tr, nil
	}
	return newClient(own, cfg, g), nil
}

// SessionClient returns a client for the BMC session pool's own requests
// (T4.3): KeepAlive and Logout of a BMC session that a user's login
// created and that several users share. No user owns such a session, so
// no permission is checked. Every request still checks that the vault is
// unsealed (G9), that the endpoint has the address and port it had when
// the client was made, and that its pin is still fingerprint (G7, T29);
// otherwise it is refused before anything is sent, and the endpoint's
// pool is retired as for Client. It shares the endpoint's pool with
// Client. It must never carry a credential: logins use Client, as the
// user. A dial it makes that tlslegacy refuses records no pending
// certificate and no event; the pool's own event records the end.
func (s *PinService) SessionClient(ctx context.Context, workspaceID, hostID, endpointID, fingerprint string, cfg ClientConfig) (*http.Client, error) {
	return s.poolClient(ctx, workspaceID, hostID, endpointID, fingerprint, cfg)
}

// CollectorClient returns a client for the Redfish collector's polls
// (T5.1, T49), which no user makes. It does SessionClient's checks on
// every request (seal, endpoint, address, port, and fingerprint as the
// endpoint's pin, inside the handshake), and unlike SessionClient it may
// carry the host's own resolved BMC credential, because the pin check
// runs before anything is written (G7). Its only caller is
// internal/bmc/redfish (enforced by TestUnattendedCallers); power actions
// use Client, as their user.
func (s *PinService) CollectorClient(ctx context.Context, workspaceID, hostID, endpointID, fingerprint string, cfg ClientConfig) (*http.Client, error) {
	// The pin is checked here too, so the caller reads no credential for
	// an endpoint whose pin is not confirmed or not fingerprint.
	p, err := loadPins(ctx, s.db, workspaceID, endpointID)
	if err != nil {
		return nil, err
	}
	switch {
	case p.pinned == nil:
		return nil, ErrPinUnconfirmed
	case !samePin(p.pinned.Fingerprint, fingerprint):
		return nil, ErrPinRevoked
	case p.pending != nil:
		return nil, ErrPinChanged
	}
	return s.poolClient(ctx, workspaceID, hostID, endpointID, fingerprint, cfg)
}

// poolClient is SessionClient and CollectorClient: a client acting for no
// user, bound to fingerprint.
func (s *PinService) poolClient(ctx context.Context, workspaceID, hostID, endpointID, fingerprint string, cfg ClientConfig) (*http.Client, error) {
	if err := s.unsealed(ctx); err != nil {
		return nil, err
	}
	t, err := s.target(ctx, workspaceID, hostID, endpointID)
	if err != nil {
		return nil, err
	}
	own := hostPort(t.ep.Address, strconv.Itoa(t.ep.Port))
	g := &guard{closeIdle: func() { s.closeIdle(endpointID) }}
	g.pick = func(ctx context.Context) (context.Context, *http.Transport, error) {
		ctx = context.WithValue(ctx, poolKey{}, true)
		st, err := s.shared(ctx, "", true, workspaceID, hostID, endpointID, own)
		if err != nil {
			return ctx, nil, err
		}
		if !samePin(st.pin, fingerprint) {
			return ctx, nil, ErrPinRevoked
		}
		return ctx, st.tr, nil
	}
	return newClient(own, cfg, g), nil
}

// current does a request's checks and returns the endpoint's pool,
// retiring one made for another address, port or pin.
func (s *PinService) current(ctx context.Context, actorID, workspaceID, hostID, endpointID, own string) (*http.Transport, error) {
	st, err := s.shared(ctx, actorID, false, workspaceID, hostID, endpointID, own)
	if err != nil {
		return nil, err
	}
	return st.tr, nil
}

// shared is current, returning the pool with its pin.
// pool skips the permission check, for SessionClient only.
func (s *PinService) shared(ctx context.Context, actorID string, pool bool, workspaceID, hostID, endpointID, own string) (*sharedTransport, error) {
	if !pool {
		if err := s.authorizeHost(ctx, actorID, rbac.PermConnect, workspaceID, hostID); err != nil {
			return nil, err
		}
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
		return st, nil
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
		pool := actorID == "" && forPool(ctx)
		if actorID == "" && !pool {
			return nil, rbac.ErrForbidden
		}
		c, err := s.dial(ctx, actorID, pool, workspaceID, hostID, endpointID, &want)
		if err == nil && !samePin(c.Fingerprint(), st.pin) {
			// The pin changed between the check and the dial.
			_ = c.Close()
			return nil, ErrPinRevoked
		}
		return c, err
	}, st.track)
	s.transports[endpointID] = st
	return st, nil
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
