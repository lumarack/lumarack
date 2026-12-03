// Package proxy is the subdomain-based BMC reverse proxy: it validates access tickets, rewrites headers, keeps BMC cookies server-side and relays KVM WebSocket connections.
//
// Every BMC or HTTPS endpoint is served on its own origin,
// <endpoint-id>.<domain>, never on the app's (G6, T25). The app issues a
// short-lived, single-use ticket (T23, T26); redeeming it on the
// endpoint's host sets a host-only proxy session cookie bound to that
// endpoint (T27). Access is checked again on redemption and every 30 s.
package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
)

// ActionProxy is the audit action of proxy sessions and refused
// redemptions.
const ActionProxy = "bmc.proxy"

// Errors a SessionCheck returns for an app session that may no longer
// open BMC panels.
var (
	ErrSessionEnded   = errors.New("the app session ended")
	ErrPasswordChange = errors.New("the user must change their password")
)

// SessionCheck checks the app session a ticket was issued from, marking it
// active only when active is set (a panel navigation), and returns its
// user. It returns ErrSessionEnded or ErrPasswordChange when the session
// may no longer be used.
type SessionCheck func(ctx context.Context, active bool) (userID string, err error)

// Pins is what the proxy needs from the TLS pin service.
type Pins interface {
	Ready(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (tlslegacy.Ready, error)
}

// AuditLog receives the proxy's events.
type AuditLog interface {
	Append(ctx context.Context, e audit.Event) error
}

// Config holds the proxy's settings and dependencies.
type Config struct {
	// Domain is the parent of the proxy hosts and Port its port, as
	// ParseDomain returns them; Scheme is "https", or "http" for a
	// .localhost domain on a loopback listener.
	Domain, Port, Scheme string
	Pins                 Pins
	Audit                AuditLog
	// Upstreams opens the BMC side of each proxy session: Direct over the
	// pin service, or the session pool (T4.3), whose Run and Close the
	// service's own call.
	Upstreams Upstreams
	Logger    *slog.Logger
	// ClientIP returns the client address of a request for audit events;
	// nil uses the remote address.
	ClientIP func(*http.Request) string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// CheckInterval is how often sessions are checked again; zero means
	// 30 s.
	CheckInterval time.Duration
}

// Service issues tickets and serves the BMC proxy hosts.
type Service struct {
	cfg      Config
	port     string // the port proxy hosts must name, never empty
	tickets  *tickets
	sessions *sessions
	refusals *gate
	// redeems limits redemptions per client address.
	redeems *addrLimiter
	bounds  bounds
	// running tracks the relays, so shutdown can wait for their end
	// events.
	running tracker
	// consoles holds the console locks (T4.3b).
	consoles *consoles
}

// New returns a proxy service for cfg.
func New(cfg Config) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = checkInterval
	}
	if cfg.ClientIP == nil {
		cfg.ClientIP = func(r *http.Request) string {
			if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
				return h
			}
			return r.RemoteAddr
		}
	}
	port := cfg.Port
	if port == "" {
		port = defaultPort(cfg.Scheme)
	}
	return &Service{cfg: cfg, port: port, tickets: newTickets(), sessions: newSessions(cfg.Now),
		refusals: newGate(time.Minute, 1024, cfg.Now),
		redeems:  newAddrLimiter(redeemsPerAddr, time.Minute, maxLimitedAddrs, cfg.Now), bounds: defaultBounds,
		consoles: newConsoles()}
}

// EndpointOf returns the endpoint ID a proxy host names: a canonical UUID
// label directly under the domain, on the domain's port. Upper-case
// letters are accepted and lowered; anything else is not a proxy host.
func (s *Service) EndpointOf(host string) (string, bool) {
	host = strings.ToLower(host)
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		name, port = host, defaultPort(s.cfg.Scheme)
	}
	if port != s.port {
		return "", false
	}
	label, ok := strings.CutSuffix(name, "."+s.cfg.Domain)
	if !ok || !isUUID(label) {
		return "", false
	}
	return label, true
}

// Covers reports whether a TLS server name is under the domain, so it gets
// the BMC hosts' certificate.
func (s *Service) Covers(serverName string) bool {
	return strings.HasSuffix(strings.ToLower(serverName), "."+s.cfg.Domain)
}

// origin is the proxy origin of an endpoint.
func (s *Service) origin(endpointID string) string {
	o := s.cfg.Scheme + "://" + endpointID + "." + s.cfg.Domain
	if s.port != defaultPort(s.cfg.Scheme) {
		o += ":" + s.port
	}
	return o
}

// TicketRequest asks for a ticket: the user and app session asking, and
// the endpoint.
type TicketRequest struct {
	UserID string
	// AppRef names the app session (its token's SHA-256), so that logout
	// ends the panels it opened.
	AppRef                          string
	WorkspaceID, HostID, EndpointID string
	Check                           SessionCheck
}

// Issue checks that the user may open the endpoint's panel now (connect,
// an unsealed vault, a confirmed pin) and returns the URL that redeems a
// new ticket on the endpoint's own host. The client never names a host,
// port or URL (T26). Refusals are the pin service's errors, or
// ErrTooManyTickets.
func (s *Service) Issue(ctx context.Context, req TicketRequest) (string, error) {
	if _, err := s.cfg.Pins.Ready(ctx, req.UserID, req.WorkspaceID, req.HostID, req.EndpointID); err != nil {
		return "", err
	}
	if !isUUID(req.EndpointID) {
		// Endpoint IDs are UUIDs; one that is not could not name a host.
		return "", tlslegacy.ErrNotFound
	}
	now := s.cfg.Now()
	v, err := s.tickets.add(&ticket{userID: req.UserID, appRef: req.AppRef, workspaceID: req.WorkspaceID,
		hostID: req.HostID, endpoint: req.EndpointID, purpose: purposePanel, check: req.Check,
		expires: now.Add(TicketTTL)}, now)
	if err != nil {
		return "", err
	}
	return s.origin(req.EndpointID) + redeemPath + "?ticket=" + v, nil
}

// EndAppSession ends the proxy sessions and drops the tickets of an app
// session, at logout.
func (s *Service) EndAppSession(ctx context.Context, appRef string) {
	s.tickets.dropApp(appRef)
	for _, ps := range s.sessions.endApp(appRef) {
		s.end(ctx, ps, endLogout)
	}
}

// Run checks every session again each CheckInterval until ctx ends.
func (s *Service) Run(ctx context.Context) {
	if lc, ok := s.cfg.Upstreams.(lifecycle); ok {
		go lc.Run(ctx)
	}
	t := time.NewTicker(s.cfg.CheckInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.recheckAll(ctx)
		}
	}
}

// Wait waits until every relay has written its end event, or ctx ends.
func (s *Service) Wait(ctx context.Context) { s.running.wait(ctx) }

// Close ends every session, at shutdown, and writes their end events. A
// redemption still running ends its session instead of publishing it.
func (s *Service) Close(ctx context.Context) {
	for _, ps := range s.sessions.close() {
		s.end(ctx, ps, endShutdown)
	}
	// The pool logs out its BMC sessions once no proxy session uses them.
	if lc, ok := s.cfg.Upstreams.(lifecycle); ok {
		lc.Close(ctx)
	}
}
