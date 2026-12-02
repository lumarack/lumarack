package sshx

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// ActionSession is the audit action for a terminal session's start and
// end. Its events carry the connection ID of their ssh.connect event.
const ActionSession = "ssh.session"

// Terminal bounds.
const (
	MaxTerminalCols = 500
	MaxTerminalRows = 200
	// KeepaliveInterval is how often an idle connection is probed.
	KeepaliveInterval = 30 * time.Second
	// keepaliveMisses unanswered probes in a row end the terminal.
	keepaliveMisses = 3
	// connectBudget bounds opening a terminal through the longest chain;
	// each hop also has its own dial and handshake bounds.
	connectBudget = min(time.Duration(MaxJumpHosts+1)*(DialTimeout+HandshakeTimeout), 2*time.Minute)
	// terminalTerm is the TERM the PTY announces (xterm.js).
	terminalTerm = "xterm-256color"
)

// Terminal errors.
var (
	ErrTerminalSize   = errors.New("the terminal size is out of range")
	ErrSessionRefused = errors.New("the device refused the terminal session")
	// ErrPinRevoked: a host key the connection was checked against is no
	// longer pinned (reset, replaced, or its endpoint or host deleted).
	ErrPinRevoked = errors.New("a host key pin of the connection was reset or changed")
)

// EndReason says why a terminal ended. It is recorded in the end event.
type EndReason string

// End reasons.
const (
	EndClientClosed  EndReason = "client_closed"
	EndRemoteExit    EndReason = "remote_exit"
	EndSessionEnded  EndReason = "session_ended"
	EndExpired       EndReason = "expired"
	EndAccessRevoked EndReason = "access_revoked"
	EndPinRevoked    EndReason = "pin_revoked"
	EndSealed        EndReason = "sealed"
	EndKeepalive     EndReason = "keepalive"
	EndShutdown      EndReason = "shutdown"
	EndError         EndReason = "error"
)

func (r EndReason) valid() bool {
	switch r {
	case EndClientClosed, EndRemoteExit, EndSessionEnded, EndExpired, EndAccessRevoked, EndPinRevoked, EndSealed,
		EndKeepalive,
		EndShutdown, EndError:
		return true
	}
	return false
}

// TerminalSize is a PTY's size in character cells.
type TerminalSize struct {
	Cols, Rows int
}

// Valid reports whether the size is within the terminal bounds.
func (z TerminalSize) Valid() bool {
	return z.Cols >= 1 && z.Cols <= MaxTerminalCols && z.Rows >= 1 && z.Rows <= MaxTerminalRows
}

// Terminal is an interactive shell on an endpoint, over a connection that
// Connect opened. Read returns the PTY's output and Write sends input.
// Close ends it and writes its end event; the caller must call Close once
// it is done, also after Done. Nothing it reads or writes is logged or
// audited, only byte counts. It formats and logs as its IDs.
type Terminal struct {
	// Connection is the ID of the ssh.connect event.
	Connection, HostID, EndpointID string

	s                    *Service
	actorID, workspaceID string
	client               *Client
	sess                 *ssh.Session
	stdin                io.WriteCloser
	out                  *io.PipeReader
	started              time.Time
	bytesIn, bytesOut    atomic.Int64

	endOnce sync.Once
	ended   chan struct{}
	mu      sync.Mutex
	reason  EndReason // why it ended on its own
	exit    *int
	closed  sync.Once
}

// OpenTerminal opens a shell with a PTY of the given size on an endpoint
// (connect), through Connect: the host key, jump chain and credential rules
// are Connect's, and Connect writes ssh.connect. The shell gets no
// environment variables, agent or X11 forwarding. A start event is written
// once the shell runs, or a failure event if the device refuses it (G4,
// T18).
func (s *Service) OpenTerminal(ctx context.Context, actorID, workspaceID, hostID, endpointID string,
	size TerminalSize) (*Terminal, error) {
	if !size.Valid() {
		return nil, ErrTerminalSize
	}
	cctx, cancel := context.WithTimeout(ctx, connectBudget)
	defer cancel()
	c, err := s.Connect(cctx, actorID, workspaceID, hostID, endpointID)
	if err != nil {
		return nil, err
	}
	ev := newEvent(ActionSession, actorID, workspaceID, c.EndpointID)
	ev.Details["host"] = auditID(c.HostID)
	ev.Details["connection"] = c.ID
	ev.Details["phase"] = "start"
	t := &Terminal{Connection: c.ID, HostID: c.HostID, EndpointID: c.EndpointID, s: s, actorID: actorID,
		workspaceID: workspaceID, client: c, ended: make(chan struct{})}
	if err := t.start(cctx, size); err != nil {
		_ = c.Close()
		return nil, s.auditFailure(ctx, ev, err)
	}
	t.started = s.now()
	actx, acancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer acancel()
	if err := s.audit.Append(actx, ev); err != nil {
		t.teardown()
		return nil, fmt.Errorf("writing audit event: %w", err)
	}
	go t.wait()
	go t.keepalive(s.keepalive)
	return t, nil
}

// start opens the session, its PTY and the shell. A device that does not
// answer is cut off with the handshake's bound. The device's refusal text
// is not returned.
func (t *Terminal) start(ctx context.Context, size TerminalSize) error {
	sctx, cancel := context.WithTimeout(ctx, HandshakeTimeout)
	defer cancel()
	stop := context.AfterFunc(sctx, func() { _ = t.client.Close() })
	err := t.open(size)
	if !stop() || err != nil {
		// Ends the goroutine that closes the output pipe, if it started.
		t.end(EndError)
		if t.sess != nil {
			_ = t.sess.Close()
		}
		if ctx.Err() != nil {
			// Cancelled (logout, shutdown, the connect budget): not the
			// device's refusal.
			return fmt.Errorf("opening terminal session: %w", ctx.Err())
		}
		return ErrSessionRefused
	}
	return nil
}

func (t *Terminal) open(size TerminalSize) error {
	sess, err := t.client.NewSession()
	if err != nil {
		return err
	}
	t.sess = sess
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400}
	if err := sess.RequestPty(terminalTerm, size.Rows, size.Cols, modes); err != nil {
		return err
	}
	// With a PTY the device merges stderr into stdout; anything sent on
	// stderr anyway goes to the same stream.
	pr, pw := io.Pipe()
	sess.Stdout, sess.Stderr = pw, pw
	t.out = pr
	if t.stdin, err = sess.StdinPipe(); err != nil {
		return err
	}
	if err := sess.Shell(); err != nil {
		return err
	}
	go func() {
		<-t.ended
		_ = pw.Close()
	}()
	return nil
}

// wait records the shell's exit status when it ends.
func (t *Terminal) wait() {
	err := t.sess.Wait()
	var ee *ssh.ExitError
	var missing *ssh.ExitMissingError
	switch {
	case err == nil:
		code := 0
		t.setExit(&code)
	case errors.As(err, &ee):
		code := ee.ExitStatus()
		t.setExit(&code)
	case errors.As(err, &missing):
	default:
		// The connection broke rather than the shell ending.
		t.end(EndError)
		return
	}
	t.end(EndRemoteExit)
}

func (t *Terminal) setExit(code *int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.exit = code
}

// keepalive probes the connection every interval; keepaliveMisses probes in
// a row without an answer end the terminal. Any answer counts, a refusal
// included.
func (t *Terminal) keepalive(interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	var pending chan error
	misses := 0
	for {
		select {
		case <-t.ended:
			return
		case <-tick.C:
		}
		if pending != nil {
			select {
			case err := <-pending:
				misses = 0
				if err != nil {
					t.end(EndKeepalive)
					return
				}
			default:
				if misses++; misses >= keepaliveMisses {
					t.end(EndKeepalive)
					_ = t.client.Close()
					return
				}
				continue
			}
		}
		pending = make(chan error, 1)
		go func(ch chan<- error) {
			_, _, err := t.client.client.SendRequest("keepalive@openssh.com", true, nil)
			ch <- err
		}(pending)
	}
}

// end marks the terminal ended for reason, if it has not ended yet.
func (t *Terminal) end(reason EndReason) {
	t.endOnce.Do(func() {
		t.mu.Lock()
		t.reason = reason
		t.mu.Unlock()
		close(t.ended)
	})
}

// Done is closed when the terminal ended on its own: the shell exited or
// the connection stopped answering. EndReason then says which.
func (t *Terminal) Done() <-chan struct{} { return t.ended }

// EndReason is why the terminal ended on its own, or "" while it runs.
func (t *Terminal) EndReason() EndReason {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.reason
}

// Read reads the PTY's output. It returns io.EOF once the shell ended.
func (t *Terminal) Read(p []byte) (int, error) {
	n, err := t.out.Read(p)
	t.bytesOut.Add(int64(n))
	if errors.Is(err, io.ErrClosedPipe) {
		err = io.EOF
	}
	return n, err
}

// Write sends input to the shell.
func (t *Terminal) Write(p []byte) (int, error) {
	n, err := t.stdin.Write(p)
	t.bytesIn.Add(int64(n))
	return n, err
}

// Resize changes the PTY's size.
func (t *Terminal) Resize(size TerminalSize) error {
	if !size.Valid() {
		return ErrTerminalSize
	}
	if err := t.sess.WindowChange(size.Rows, size.Cols); err != nil {
		return fmt.Errorf("resizing terminal: %w", err)
	}
	return nil
}

// Recheck checks again that the terminal's user may still connect in its
// workspace, that the vault is unsealed (T14, G9), and that every host of
// the chain is still pinned to the key it presented (G7): an admin's reset,
// or deleting the endpoint or host, ends the terminal. It returns
// rbac.ErrForbidden, rbac.ErrNotMember, ErrSealed or ErrPinRevoked when
// not.
func (t *Terminal) Recheck(ctx context.Context) error {
	if err := t.s.authorize(ctx, t.actorID, rbac.PermConnect, t.workspaceID); err != nil {
		return err
	}
	if err := t.s.unsealed(ctx); err != nil {
		return err
	}
	for _, h := range t.client.Hops {
		p, err := loadPins(ctx, t.s.db, t.workspaceID, h.EndpointID)
		if err != nil {
			return err
		}
		if p.pinned == nil || subtle.ConstantTimeCompare([]byte(p.pinned.Fingerprint), []byte(h.Fingerprint)) != 1 {
			return ErrPinRevoked
		}
	}
	return nil
}

// Close ends the terminal and its whole connection chain, and writes the
// end event with reason, the duration, the byte counts and the exit status
// if the shell sent one. Only the first call does anything; it returns an
// error only if the event could not be written.
func (t *Terminal) Close(reason EndReason) error {
	var err error
	t.closed.Do(func() {
		if !reason.valid() {
			reason = EndError
		}
		t.end(reason)
		t.teardown()
		ev := newEvent(ActionSession, t.actorID, t.workspaceID, t.EndpointID)
		ev.Details["host"] = auditID(t.HostID)
		ev.Details["connection"] = t.Connection
		ev.Details["phase"] = "end"
		ev.Details["reason"] = string(t.EndReason())
		ev.Details["duration_ms"] = t.s.now().Sub(t.started).Milliseconds()
		ev.Details["bytes_in"] = t.bytesIn.Load()
		ev.Details["bytes_out"] = t.bytesOut.Load()
		t.mu.Lock()
		if t.exit != nil {
			ev.Details["exit_status"] = *t.exit
		}
		t.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), failureAuditTimeout)
		defer cancel()
		if aerr := t.s.audit.Append(ctx, ev); aerr != nil {
			err = fmt.Errorf("writing audit event: %w", aerr)
		}
	})
	return err
}

// teardown closes the session and the connection chain.
func (t *Terminal) teardown() {
	t.end(EndError)
	if t.out != nil {
		_ = t.out.Close()
	}
	_ = t.sess.Close()
	_ = t.client.Close()
}

func (t *Terminal) String() string {
	return fmt.Sprintf("sshx.Terminal{Connection:%s HostID:%s EndpointID:%s}", t.Connection, t.HostID, t.EndpointID)
}

// GoString implements fmt.GoStringer for %#v.
func (t *Terminal) GoString() string { return t.String() }

// Format writes the String form for every verb.
func (t *Terminal) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, t.String()) }

// LogValue implements slog.LogValuer.
func (t *Terminal) LogValue() slog.Value {
	return slog.GroupValue(slog.String("connection", t.Connection), slog.String("host", t.HostID),
		slog.String("endpoint", t.EndpointID))
}
