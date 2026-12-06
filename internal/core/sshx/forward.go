package sshx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// ActionForward is the audit action of a local port forward (T8.D2
// Decision 4): one event when it starts, one when it ends, with counts.
// No event is written per connection, and no payload ever.
const ActionForward = "ssh.forward"

// Forward bounds.
const (
	// MaxForwardConns is how many connections a forward carries at once;
	// one more is closed at once and counted as refused.
	MaxForwardConns = 32
	// ForwardDialTimeout bounds opening each channel to the destination.
	ForwardDialTimeout = 15 * time.Second
	// ForwardCheckInterval is how often a forward checks access, the seal,
	// the pins and the app session again.
	ForwardCheckInterval = 30 * time.Second
	// maxDestinationHost bounds a destination name.
	maxDestinationHost = 253
)

// ErrBadDestination refuses a destination that is not a host name or IP
// address and a port from 1 to 65535.
var ErrBadDestination = errors.New("the destination must be a host name or IP address and a port from 1 to 65535")

// Destination is where a forward's connections go, as seen from the SSH
// host: it is resolved there, as with ssh -L.
type Destination struct {
	Host string
	Port int
}

func (d Destination) String() string { return net.JoinHostPort(d.Host, strconv.Itoa(d.Port)) }

// ValidDestination checks d: a lower-case DNS name of letters, digits,
// hyphens and dots, or an IP literal, and a port from 1 to 65535.
func ValidDestination(d Destination) error {
	if d.Port < 1 || d.Port > 65535 || d.Host == "" || len(d.Host) > maxDestinationHost {
		return ErrBadDestination
	}
	if ip, err := netip.ParseAddr(d.Host); err == nil {
		if ip.Zone() != "" {
			return ErrBadDestination
		}
		return nil
	}
	for _, l := range strings.Split(d.Host, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return ErrBadDestination
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return ErrBadDestination
			}
		}
	}
	return nil
}

// ForwardOptions configures OpenForward.
type ForwardOptions struct {
	// Listener is the local side, opened by the caller on loopback only
	// (desktop.ListenLoopback). The forward owns it from then on and closes
	// it when it ends, also when OpenForward fails.
	Listener    net.Listener
	Destination Destination
	// SessionCheck, if set, is checked with the other rechecks; an error
	// ends the forward as EndSessionEnded.
	SessionCheck func(ctx context.Context) error
	// CheckInterval overrides ForwardCheckInterval (tests).
	CheckInterval time.Duration
}

// Forward is a running local port forward: every connection accepted on
// its listener becomes one direct-tcpip channel to the destination through
// the SSH connection Connect opened. It formats and logs as its IDs.
type Forward struct {
	// ID names the forward for its owner; Connection is the ID of the
	// ssh.connect event.
	ID, Connection, HostID, EndpointID string
	LocalPort                          int
	Destination                        Destination
	Started                            time.Time

	s                    *Service
	actorID, workspaceID string
	client               *Client
	ln                   net.Listener
	check                func(context.Context) error
	interval             time.Duration

	life   context.Context // ends when the forward ends
	cancel context.CancelFunc
	slots  chan struct{}
	wg     sync.WaitGroup

	mu    sync.Mutex
	conns map[net.Conn]struct{}

	accepted, refused, sent, received atomic.Int64

	reason  EndReason
	endOnce sync.Once
	ended   chan struct{}
	closed  sync.Once
}

// OpenForward starts a local port forward from opts.Listener to
// opts.Destination through the endpoint (connect). The host key, jump
// chain, credential and seal rules are Connect's, and Connect writes
// ssh.connect; then the ssh.forward start event is written (G4, G7, G9).
// The forward runs until Close, a failed recheck or a lost connection;
// the caller must call Close once, also after Done.
func (s *Service) OpenForward(ctx context.Context, actorID, workspaceID, hostID, endpointID string,
	opts ForwardOptions) (*Forward, error) {
	ln := opts.Listener
	if err := ValidDestination(opts.Destination); err != nil {
		_ = ln.Close()
		return nil, err
	}
	port := 0
	if a, ok := ln.Addr().(*net.TCPAddr); ok {
		port = a.Port
	}
	cctx, cancel := context.WithTimeout(ctx, connectBudget)
	defer cancel()
	c, err := s.Connect(cctx, actorID, workspaceID, hostID, endpointID)
	if err != nil {
		_ = ln.Close()
		ev := newEvent(ActionForward, actorID, workspaceID, endpointID)
		ev.Details["phase"] = "start"
		ev.Details["host"] = auditID(hostID)
		ev.Details["local_port"] = port
		ev.Details["destination_host"] = opts.Destination.Host
		ev.Details["destination_port"] = opts.Destination.Port
		// Connect audited its own failure; this one adds the destination.
		return nil, s.auditFailure(ctx, ev, err)
	}
	f := &Forward{ID: id.New(), Connection: c.ID, HostID: c.HostID, EndpointID: c.EndpointID, LocalPort: port,
		Destination: opts.Destination, s: s, actorID: actorID, workspaceID: workspaceID, client: c, ln: ln,
		check: opts.SessionCheck, interval: opts.CheckInterval, slots: make(chan struct{}, MaxForwardConns),
		conns: map[net.Conn]struct{}{}, ended: make(chan struct{})}
	if f.interval <= 0 {
		f.interval = ForwardCheckInterval
	}
	f.life, f.cancel = context.WithCancel(context.Background())
	f.Started = s.now()
	ev := f.event()
	ev.Details["phase"] = "start"
	actx, acancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer acancel()
	if err := s.audit.Append(actx, ev); err != nil {
		f.cancel()
		_ = ln.Close()
		_ = c.Close()
		return nil, fmt.Errorf("writing audit event: %w", err)
	}
	go keepalive(c, s.keepalive, f.ended, f.end)
	go f.recheckLoop()
	f.wg.Add(1)
	go f.serve()
	return f, nil
}

func (f *Forward) event() auditEvent {
	ev := newEvent(ActionForward, f.actorID, f.workspaceID, f.EndpointID)
	ev.Details["host"] = auditID(f.HostID)
	ev.Details["connection"] = f.Connection
	ev.Details["forward"] = f.ID
	ev.Details["local_port"] = f.LocalPort
	ev.Details["destination_host"] = f.Destination.Host
	ev.Details["destination_port"] = f.Destination.Port
	return ev
}

// serve accepts local connections until the listener closes.
func (f *Forward) serve() {
	defer f.wg.Done()
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			f.end(EndError) // a no-op once the forward ended
			return
		}
		select {
		case f.slots <- struct{}{}:
		default:
			f.refused.Add(1)
			_ = conn.Close()
			continue
		}
		if !f.track(conn) {
			<-f.slots
			_ = conn.Close()
			return
		}
		f.accepted.Add(1)
		f.wg.Add(1)
		go f.pipe(conn)
	}
}

// track registers conn, unless the forward is ending.
func (f *Forward) track(conn net.Conn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.life.Err() != nil {
		return false
	}
	f.conns[conn] = struct{}{}
	return true
}

func (f *Forward) untrack(conn net.Conn) {
	f.mu.Lock()
	delete(f.conns, conn)
	f.mu.Unlock()
	_ = conn.Close()
	<-f.slots
}

// pipe carries one local connection over a new direct-tcpip channel.
func (f *Forward) pipe(conn net.Conn) {
	defer f.wg.Done()
	defer f.untrack(conn)
	dctx, cancel := context.WithTimeout(f.life, ForwardDialTimeout)
	remote, err := f.client.client.DialContext(dctx, "tcp", f.Destination.String())
	cancel()
	if err != nil {
		return
	}
	defer func() { _ = remote.Close() }()
	done := make(chan struct{}, 2)
	go func() {
		n, _ := io.Copy(remote, conn)
		f.sent.Add(n)
		closeWrite(remote)
		done <- struct{}{}
	}()
	go func() {
		n, _ := io.Copy(conn, remote)
		f.received.Add(n)
		closeWrite(conn)
		done <- struct{}{}
	}()
	finished := 0
	select {
	case <-done:
		finished++
		// One side finished; wait for the other or the end.
		select {
		case <-done:
			finished++
		case <-f.life.Done():
		}
	case <-f.life.Done():
	}
	// Unblock the copies that still run and wait for them, so their bytes
	// are counted before the end event is written.
	_ = conn.Close()
	_ = remote.Close()
	for ; finished < 2; finished++ {
		<-done
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// recheckLoop checks access, the seal, the pins and the app session every
// interval, and ends the forward on the first failure.
func (f *Forward) recheckLoop() {
	t := time.NewTicker(f.interval)
	defer t.Stop()
	for {
		select {
		case <-f.ended:
			return
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(f.life, failureAuditTimeout)
		reason := f.recheck(ctx)
		cancel()
		if reason != "" {
			f.end(reason)
			return
		}
	}
}

func (f *Forward) recheck(ctx context.Context) EndReason {
	if f.check != nil {
		if err := f.check(ctx); err != nil {
			return EndSessionEnded
		}
	}
	err := f.s.recheck(ctx, f.actorID, f.workspaceID, f.client)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrSealed):
		return EndSealed
	case errors.Is(err, ErrPinRevoked):
		return EndPinRevoked
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return EndAccessRevoked
	case f.life.Err() != nil:
		return ""
	default:
		return EndError
	}
}

// end marks the forward ended for reason and stops it: the listener, the
// connections and the SSH connection close. Close writes the end event.
func (f *Forward) end(reason EndReason) {
	f.endOnce.Do(func() {
		f.mu.Lock()
		f.reason = reason
		f.cancel()
		conns := make([]net.Conn, 0, len(f.conns))
		for c := range f.conns {
			conns = append(conns, c)
		}
		f.mu.Unlock()
		close(f.ended)
		_ = f.ln.Close()
		for _, c := range conns {
			_ = c.Close()
		}
		_ = f.client.Close()
	})
}

// Done is closed when the forward ended on its own or Close started.
func (f *Forward) Done() <-chan struct{} { return f.ended }

// EndReason is why the forward ended, or "" while it runs.
func (f *Forward) EndReason() EndReason {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reason
}

// Counts are a forward's totals so far.
type Counts struct {
	Connections, Refused, BytesSent, BytesReceived int64
}

// Counts returns the forward's totals so far.
func (f *Forward) Counts() Counts {
	return Counts{Connections: f.accepted.Load(), Refused: f.refused.Load(), BytesSent: f.sent.Load(),
		BytesReceived: f.received.Load()}
}

// Close ends the forward for reason, if it has not ended yet, waits for
// its connections, and writes the end event with the reason, the duration
// and the counts. Only the first call does anything; it returns an error
// only if the event could not be written.
func (f *Forward) Close(reason EndReason) error {
	var err error
	f.closed.Do(func() {
		if !reason.valid() {
			reason = EndError
		}
		f.end(reason)
		done := make(chan struct{})
		go func() {
			f.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(opsWait):
		}
		ev := f.event()
		ev.Details["phase"] = "end"
		ev.Details["reason"] = string(f.EndReason())
		ev.Details["duration_ms"] = f.s.now().Sub(f.Started).Milliseconds()
		c := f.Counts()
		ev.Details["connections"] = c.Connections
		ev.Details["refused"] = c.Refused
		ev.Details["bytes_sent"] = c.BytesSent
		ev.Details["bytes_received"] = c.BytesReceived
		ctx, cancel := context.WithTimeout(context.Background(), failureAuditTimeout)
		defer cancel()
		if aerr := f.s.audit.Append(ctx, ev); aerr != nil {
			err = fmt.Errorf("writing audit event: %w", aerr)
		}
	})
	return err
}

func (f *Forward) String() string {
	return fmt.Sprintf("sshx.Forward{ID:%s Connection:%s HostID:%s EndpointID:%s LocalPort:%d}", f.ID, f.Connection,
		f.HostID, f.EndpointID, f.LocalPort)
}

// GoString implements fmt.GoStringer for %#v.
func (f *Forward) GoString() string { return f.String() }

// Format writes the String form for every verb.
func (f *Forward) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, f.String()) }

// LogValue implements slog.LogValuer.
func (f *Forward) LogValue() slog.Value {
	return slog.GroupValue(slog.String("forward", f.ID), slog.String("connection", f.Connection),
		slog.String("host", f.HostID), slog.String("endpoint", f.EndpointID), slog.Int("local_port", f.LocalPort))
}
