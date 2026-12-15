package telnetx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/id"
)

// Paths a session takes (T9.7 Decision 4).
const (
	PathDirect = "direct"
	PathJump   = "jump"
)

// EndReason says why a session ended. It is recorded in the end event.
type EndReason string

// End reasons.
const (
	EndClientClosed  EndReason = "client_closed"
	EndRemoteClosed  EndReason = "remote_closed"
	EndIdle          EndReason = "idle"
	EndSessionEnded  EndReason = "session_ended"
	EndAccessRevoked EndReason = "access_revoked"
	EndDisabled      EndReason = "telnet_disabled"
	EndSealed        EndReason = "sealed"
	EndTargetChanged EndReason = "target_changed"
	EndPinRevoked    EndReason = "pin_revoked"
	EndShutdown      EndReason = "shutdown"
	EndError         EndReason = "error"
	// EndExpired and EndRecordingFailed are the terminal route's: the
	// login expired, or the recording had to stop.
	EndExpired         EndReason = "expired"
	EndRecordingFailed EndReason = "recording_failed"
)

func (r EndReason) valid() bool {
	switch r {
	case EndClientClosed, EndRemoteClosed, EndIdle, EndSessionEnded, EndAccessRevoked, EndDisabled, EndSealed,
		EndTargetChanged, EndPinRevoked, EndShutdown, EndError, EndExpired, EndRecordingFailed:
		return true
	}
	return false
}

// Session is an open Telnet terminal: Read, Write and Resize are its Conn's.
// It formats and logs as its IDs; it holds no secret.
type Session struct {
	*Conn
	// ID names the session in its telnet.connect and telnet.session
	// events. Path is PathDirect or PathJump; Via is the jump host's ID and
	// Connection the ssh.connect event's ID on the jump path. Dialed is
	// the address and port dialed directly, or the target as the jump host
	// was asked for it.
	ID, HostID, TargetID, Path, Via, Connection, Dialed string
	Address                                             string
	Port                                                int
	Started                                             time.Time

	s                    *Service
	actorID, workspaceID string
	stop                 chan struct{}
	mu                   sync.Mutex
	reason               EndReason // set when the session ended on its own
	closed               bool
	tunnel               Tunnel // the jump path's connection
}

// Open opens a Telnet session to a target of a host (connect): the policy
// must be on and the vault unsealed (G9); the target is read with the
// workspace (T12). With a resolved jump host it goes through
// sshx.DialThrough; otherwise it dials directly, at a checked address. No
// credential is read on either path for the device itself (G7). Every
// outcome writes telnet.connect, refusals at most once per user, target
// and reason a minute; success also writes telnet.session start. The
// caller calls Close once.
func (s *Service) Open(ctx context.Context, actorID, workspaceID, hostID, targetID string, size Size) (*Session, error) {
	sess := &Session{ID: id.New(), HostID: hostID, TargetID: targetID, s: s, actorID: actorID, workspaceID: workspaceID,
		stop: make(chan struct{})}
	ev := newEvent(ActionConnect, actorID, workspaceID, "telnet:"+auditID(targetID))
	ev.Details["host"], ev.Details["session"] = auditID(hostID), sess.ID
	conn, err := s.open(ctx, sess, &ev)
	if err != nil {
		// Keyed on the user, workspace and code, not on IDs the client
		// chose, so that made-up IDs cannot add events.
		if code := Code(err); limitedCodes[code] && s.limited(auditID(actorID), auditID(workspaceID), code) {
			return nil, err
		}
		return nil, s.failure(ctx, ev, err)
	}
	c, err := NewConn(conn, size)
	if err != nil {
		_ = conn.Close()
		return nil, s.failure(ctx, ev, ErrUnreachable)
	}
	c.now = s.cfg.Now
	c.touch()
	sess.Conn, sess.Started = c, s.cfg.Now()
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := s.cfg.Audit.Append(wctx, ev); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("writing audit event: %w", err)
	}
	if err := s.cfg.Audit.Append(wctx, sess.event("start")); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("writing audit event: %w", err)
	}
	go sess.watch(s.idle)
	return sess, nil
}

// open does Open's checks and dials, recording the path in ev.
func (s *Service) open(ctx context.Context, sess *Session, ev *audit.Event) (net.Conn, error) {
	// connect on the target's host (T10.1b2); a host hidden from a
	// folder-scoped member answers as a missing one.
	err := s.authorizeHost(ctx, sess.actorID, rbac.PermConnect, sess.workspaceID, sess.HostID)
	if errors.Is(err, rbac.ErrNotVisible) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := s.unsealed(ctx); err != nil {
		return nil, err
	}
	if err := s.enabled(ctx, s.cfg.DB, sess.workspaceID); err != nil {
		return nil, err
	}
	t, err := target(ctx, s.cfg.DB, sess.workspaceID, sess.HostID, sess.TargetID)
	if err != nil {
		return nil, err
	}
	sess.Address, sess.Port = t.Address, t.Port
	ev.Details["address"], ev.Details["port"] = t.Address, t.Port
	_, r, err := s.cfg.Inventory.HostSettings(ctx, sess.workspaceID, sess.HostID)
	if err != nil {
		return nil, fmt.Errorf("resolving settings: %w", err)
	}
	if jump := r.JumpHost.Value; jump != nil && *jump != "" {
		sess.Path, sess.Via = PathJump, *jump
		ev.Details["path"], ev.Details["via"] = PathJump, auditID(*jump)
		tc, err := s.cfg.SSH.DialThrough(ctx, sess.actorID, sess.workspaceID, sess.HostID, *jump,
			sshx.Destination{Host: t.Address, Port: t.Port})
		if err != nil {
			return nil, err
		}
		sess.tunnel, sess.Connection = tc, tc.ConnectionID()
		sess.Dialed = net.JoinHostPort(t.Address, strconv.Itoa(t.Port))
		ev.Details["connection"], ev.Details["dialed"] = sess.Connection, sess.Dialed
		return tc, nil
	}
	sess.Path = PathDirect
	ev.Details["path"] = PathDirect
	conn, dialed, err := s.dialDirect(ctx, t.Address, t.Port)
	if dialed != "" {
		ev.Details["dialed"] = dialed
	}
	if err != nil {
		return nil, err
	}
	sess.Dialed = dialed
	return conn, nil
}

// dialDirect resolves address once, refuses it if any resolved address is
// one DeniedAddr refuses or one of the server's own, and dials the checked
// addresses in turn, each within DialTimeout. The name is never resolved
// again, so DNS rebinding cannot swap the address (T9.7 Decision 4).
func (s *Service) dialDirect(ctx context.Context, address string, port int) (net.Conn, string, error) {
	addrs, err := s.resolve(ctx, address)
	if err != nil {
		return nil, "", err
	}
	self, err := s.selfAddrs(ctx)
	if err != nil {
		return nil, "", err
	}
	for _, a := range addrs {
		if self(a) {
			return nil, "", ErrDeniedAddress
		}
	}
	last := ""
	for _, a := range addrs {
		last = netip.AddrPortFrom(a, uint16(port)).String() //nolint:gosec // port is 1 to 65535 (schema CHECK)
		dctx, cancel := context.WithTimeout(ctx, DialTimeout)
		c, err := s.cfg.Dialer.DialContext(dctx, "tcp", last)
		cancel()
		if err == nil {
			return c, last, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last, ErrUnreachable
}

// resolve returns the checked addresses for address: an IP literal as it
// is, or a name resolved once, every address of which must pass
// inventory.DeniedAddr.
func (s *Service) resolve(ctx context.Context, address string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(address); err == nil {
		if ip.Zone() != "" || inventory.DeniedAddr(ip) {
			return nil, ErrDeniedAddress
		}
		return []netip.Addr{ip.Unmap()}, nil
	}
	rctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	addrs, err := s.cfg.Resolver.LookupNetIP(rctx, "ip", address)
	if err != nil || len(addrs) == 0 {
		return nil, ErrUnreachable
	}
	out := make([]netip.Addr, 0, min(len(addrs), maxResolvedAddrs))
	for _, a := range addrs {
		if a.Zone() != "" || inventory.DeniedAddr(a) {
			return nil, ErrDeniedAddress
		}
		if len(out) < maxResolvedAddrs {
			out = append(out, a.Unmap())
		}
	}
	return out, nil
}

// Recheck reports whether sess may go on: the user still has connect on
// the target's host (a revoked grant, or the host moved out of a
// folder-scoped member's grants, ends it as access revoked, T10.1b2), the
// vault is unsealed, the policy is on, and the target still exists at the
// same address and port. T9.7b calls it every 15 s and ends the session
// with the returned reason.
func (s *Service) Recheck(ctx context.Context, sess *Session) (EndReason, error) {
	if err := s.authorizeHost(ctx, sess.actorID, rbac.PermConnect, sess.workspaceID, sess.HostID); err != nil {
		if errors.Is(err, rbac.ErrForbidden) || errors.Is(err, rbac.ErrNotMember) {
			return EndAccessRevoked, err
		}
		return EndError, err
	}
	if err := s.unsealed(ctx); err != nil {
		if errors.Is(err, ErrSealed) {
			return EndSealed, err
		}
		return EndError, err
	}
	if err := s.enabled(ctx, s.cfg.DB, sess.workspaceID); err != nil {
		if errors.Is(err, ErrDisabled) {
			return EndDisabled, err
		}
		return EndError, err
	}
	t, err := target(ctx, s.cfg.DB, sess.workspaceID, sess.HostID, sess.TargetID)
	if errors.Is(err, ErrNotFound) || err == nil && (t.Address != sess.Address || t.Port != sess.Port) {
		return EndTargetChanged, ErrNotFound
	}
	if err != nil {
		return EndError, err
	}
	// The path must still be the one taken: the same jump host, or none.
	_, r, err := s.cfg.Inventory.HostSettings(ctx, sess.workspaceID, sess.HostID)
	if err != nil {
		return EndError, fmt.Errorf("resolving settings: %w", err)
	}
	via := ""
	if r.JumpHost.Value != nil {
		via = *r.JumpHost.Value
	}
	if via != sess.Via {
		return EndTargetChanged, ErrNotFound
	}
	if sess.tunnel != nil {
		if err := sess.tunnel.Recheck(ctx); err != nil {
			switch {
			case errors.Is(err, sshx.ErrPinRevoked):
				return EndPinRevoked, err
			case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
				return EndAccessRevoked, err
			case errors.Is(err, ErrSealed):
				return EndSealed, err
			}
			return EndError, err
		}
	}
	return "", nil
}

// watch closes the connection after idle without traffic either way.
func (x *Session) watch(idle time.Duration) {
	every := min(idle/4, time.Minute)
	t := time.NewTicker(max(every, time.Millisecond))
	defer t.Stop()
	for {
		select {
		case <-x.stop:
			return
		case <-t.C:
			if x.s.cfg.Now().Sub(x.LastActivity()) >= idle {
				x.end(EndIdle)
				return
			}
		}
	}
}

// end closes the connection for a reason of its own; Read then fails, and
// EndReason says why.
func (x *Session) end(r EndReason) {
	x.mu.Lock()
	if x.reason == "" && !x.closed {
		x.reason = r
	}
	x.mu.Unlock()
	_ = x.Conn.Close()
}

// EndReason is why the session ended on its own, or "".
func (x *Session) EndReason() EndReason {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.reason
}

// Close closes the connection and writes telnet.session end with the byte
// counts and the reason: the session's own reason when it ended on its
// own, else reason. Later calls do nothing.
func (x *Session) Close(reason EndReason) error {
	x.mu.Lock()
	if x.closed {
		x.mu.Unlock()
		return nil
	}
	x.closed = true
	if x.reason != "" {
		reason = x.reason
	}
	if !reason.valid() {
		reason = EndError
	}
	x.mu.Unlock()
	close(x.stop)
	_ = x.Conn.Close()
	ev := x.event("end")
	in, out := x.Counts()
	ev.Details["reason"], ev.Details["bytes_in"], ev.Details["bytes_out"] = string(reason), in, out
	ev.Details["duration_ms"] = x.s.cfg.Now().Sub(x.Started).Milliseconds()
	ctx, cancel := context.WithTimeout(context.Background(), failureAuditTimeout)
	defer cancel()
	if err := x.s.cfg.Audit.Append(ctx, ev); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	return nil
}

func (x *Session) event(phase string) audit.Event {
	ev := newEvent(ActionSession, x.actorID, x.workspaceID, "telnet:"+auditID(x.TargetID))
	ev.Details["host"], ev.Details["session"], ev.Details["phase"], ev.Details["path"] =
		auditID(x.HostID), x.ID, phase, x.Path
	if x.Via != "" {
		ev.Details["via"], ev.Details["connection"] = auditID(x.Via), x.Connection
	}
	return ev
}

func (x *Session) String() string {
	return fmt.Sprintf("telnetx.Session{ID:%s HostID:%s TargetID:%s Path:%s}", x.ID, x.HostID, x.TargetID, x.Path)
}

// GoString implements fmt.GoStringer for %#v.
func (x *Session) GoString() string { return x.String() }

// Format writes the String form for every verb.
func (x *Session) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, x.String()) }

// LogValue implements slog.LogValuer.
func (x *Session) LogValue() slog.Value {
	return slog.GroupValue(slog.String("session", x.ID), slog.String("host", x.HostID),
		slog.String("target", x.TargetID), slog.String("path", x.Path))
}
