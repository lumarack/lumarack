package sshx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/shellprompt"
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
	// ErrDetached: Detach on a detached terminal, or Attach on an attached
	// one (T9.2a).
	ErrDetached = errors.New("the terminal is already detached or attached")
	// ErrTerminalEnded: the shell or its connection is gone, so input was
	// not delivered; Done and EndReason say why the terminal ended.
	ErrTerminalEnded = errors.New("the terminal ended")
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
	// EndRecordingFailed: the terminal had to be recorded and its
	// recording failed or reached a limit (T8.D3 Decision 5).
	EndRecordingFailed EndReason = "recording_failed"
	// EndRecordingUnavailable: the terminal had to be recorded and its
	// recording could not start.
	EndRecordingUnavailable EndReason = "recording_unavailable"
	// EndDetachExpired: the terminal was detached from its window and no
	// other window attached it in time (T9.2a).
	EndDetachExpired EndReason = "detach_expired"
)

func (r EndReason) valid() bool {
	switch r {
	case EndClientClosed, EndRemoteExit, EndSessionEnded, EndExpired, EndAccessRevoked, EndPinRevoked, EndSealed,
		EndKeepalive, EndShutdown, EndError, EndIdle, EndRecordingFailed, EndRecordingUnavailable,
		EndDetachExpired:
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
	// closing is set once Close was called: input after it fails.
	closing atomic.Bool

	// gate is closed while the terminal is attached to a window; Read
	// waits on it, so nothing is read while it is detached (T9.2a).
	gateMu sync.Mutex
	gate   chan struct{}

	// stats runs the host statistics (T9.1), created on first use.
	statsOnce sync.Once
	stats     *statsSampler
}

// Prompt is what the user wants of the Lumarack prompt for one terminal
// (R0.12). The zero value leaves the shell as it is.
type Prompt struct {
	Style shellprompt.Style
	// ByDefault applies the style where the host's shell_prompt setting is
	// unset and the host is not prod.
	ByDefault bool
	// Root sets up the root shells that sudo starts too (R0.19).
	Root bool
}

// probeCommand asks a host for its login shell; the fixed command is the
// only one a terminal's start runs (G11, T134).
const probeCommand = shellprompt.Probe

// Bounds of the shell probe.
var probeLimits = execLimits{Output: 4 << 10, Timeout: 5 * time.Second}

// promptCommand returns the command that starts the host's shell with the
// prompt, or "" for a plain shell. It asks the host for its shell only when
// the prompt is wanted there (T134): an unknown answer changes nothing.
// probed reports that the host was asked, whatever it answered.
func (s *Service) promptCommand(ctx context.Context, c *Client, workspaceID string, p Prompt) (command string, probed bool) {
	if p.Style == shellprompt.Off {
		return "", false
	}
	_, r, err := s.inv.HostSettings(ctx, workspaceID, c.HostID)
	if err != nil {
		return "", false
	}
	env := ""
	if r.Environment.Value != nil {
		env = *r.Environment.Value
	}
	on := r.ShellPrompt.Value
	switch {
	case on != nil && !*on, on == nil && (!p.ByDefault || env == "prod"):
		return "", false
	}
	res, err := exec(ctx, c, probeCommand, probeLimits, nil)
	if err != nil {
		return "", true
	}
	path, name, ok := shellprompt.ProbedShell(res.Stdout)
	if !ok {
		return "", true
	}
	return shellprompt.Command(path, name, shellprompt.Look{Style: p.Style, Env: env, Root: p.Root}), true
}

// OpenTerminal opens a shell with a PTY of the given size on an endpoint
// (connect), through Connect: the host key, jump chain and credential rules
// are Connect's, and Connect writes ssh.connect. The shell gets no
// environment variables, agent or X11 forwarding. A start event is written
// once the shell runs, or a failure event if the device refuses it (G4,
// T18).
func (s *Service) OpenTerminal(ctx context.Context, actorID, workspaceID, hostID, endpointID string,
	size TerminalSize, prompt ...Prompt) (*Terminal, error) {
	return s.openTerminal(ctx, actorID, workspaceID, hostID, endpointID, opening{}, size, prompt...)
}

// OpenTerminalAsked is OpenTerminal for a person who can be asked, as
// OpenFilesAsked is OpenFiles.
func (s *Service) OpenTerminalAsked(ctx context.Context, actorID, workspaceID, hostID, endpointID string,
	login *credential.Credential, size TerminalSize, prompt ...Prompt) (*Terminal, error) {
	return s.openTerminal(ctx, actorID, workspaceID, hostID, endpointID, opening{asking: true, typed: login}, size, prompt...)
}

func (s *Service) openTerminal(ctx context.Context, actorID, workspaceID, hostID, endpointID string, how opening,
	size TerminalSize, prompt ...Prompt) (*Terminal, error) {
	if !size.Valid() {
		return nil, ErrTerminalSize
	}
	cctx, cancel := context.WithTimeout(ctx, connectBudget)
	defer cancel()
	c, err := s.connect(cctx, actorID, workspaceID, hostID, hostID, endpointID, how)
	if err != nil {
		return nil, err
	}
	ev := newEvent(ActionSession, actorID, workspaceID, c.EndpointID)
	ev.Details["host"] = auditID(c.HostID)
	ev.Details["connection"] = c.ID
	ev.Details["phase"] = "start"
	t := &Terminal{Connection: c.ID, HostID: c.HostID, EndpointID: c.EndpointID, s: s, actorID: actorID,
		workspaceID: workspaceID, client: c, ended: make(chan struct{}), gate: make(chan struct{})}
	close(t.gate)
	var command string
	var probed bool
	if len(prompt) > 0 {
		command, probed = s.promptCommand(cctx, c, workspaceID, prompt[0])
	}
	switch {
	case command != "":
		ev.Details["prompt"] = string(prompt[0].Style)
		if prompt[0].Root {
			ev.Details["prompt_root"] = true
		}
	case probed:
		ev.Details["prompt"] = "not set up"
	}
	err = t.start(cctx, size, command)
	// A device that takes the probe badly still gets its plain shell: once
	// more, without asking.
	if err != nil && probed && cctx.Err() == nil {
		_ = c.Close()
		c2, cerr := s.connect(cctx, actorID, workspaceID, hostID, hostID, endpointID, how)
		if cerr != nil {
			return nil, s.auditFailure(ctx, ev, cerr)
		}
		c = c2
		t = &Terminal{Connection: c.ID, HostID: c.HostID, EndpointID: c.EndpointID, s: s, actorID: actorID,
			workspaceID: workspaceID, client: c, ended: make(chan struct{}), gate: make(chan struct{})}
		close(t.gate)
		ev.Details["connection"], ev.Details["prompt"] = c.ID, "not set up"
		err = t.start(cctx, size, "")
	}
	if err != nil {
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
func (t *Terminal) start(ctx context.Context, size TerminalSize, command string) error {
	sctx, cancel := context.WithTimeout(ctx, HandshakeTimeout)
	defer cancel()
	stop := context.AfterFunc(sctx, func() { _ = t.client.Close() })
	err := t.open(size, command)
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

func (t *Terminal) open(size TerminalSize, command string) error {
	sess, err := t.client.newSession()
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
	if command == "" {
		err = sess.Shell()
	} else {
		err = sess.Start(command)
	}
	if err != nil {
		return err
	}
	go func() {
		<-t.ended
		_ = pw.Close()
	}()
	return nil
}

// ServerVersion is the version banner of the terminal's host, as it sent
// it: hostile text, only for matching against a fixed list (T109).
func (t *Terminal) ServerVersion() string {
	if t.client == nil || t.client.client == nil {
		return ""
	}
	return string(t.client.client.ServerVersion())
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
		// No status is also what a lost connection looks like. A host
		// that closed the connection in order logged the user out, which
		// is not lost: nothing may reconnect after it (T100).
		if !answers(t.client, t.s.probeWait) && !closedInOrder(t.client) {
			t.end(EndError)
			return
		}
	default:
		// The connection broke rather than the shell ending.
		t.end(EndError)
		return
	}
	t.end(EndRemoteExit)
}

// probeTimeout bounds answers; closeGrace is how long a connection that
// failed to answer has to say why it stopped.
const (
	probeTimeout = 5 * time.Second
	closeGrace   = time.Second
)

// answers reports whether the connection still replies to a request. Only an
// answer matters, not what it says.
func answers(c *Client, timeout time.Duration) bool {
	reply := make(chan error, 1)
	go func() {
		_, _, err := c.client.SendRequest("keepalive@openssh.com", true, nil)
		reply <- err
	}()
	select {
	case err := <-reply:
		return err == nil
	case <-time.After(timeout):
		return false
	}
}

// closedInOrder reports whether the target ended its connection, by closing
// it or with a disconnect message, while every jump host's stayed up. A
// reset, a timeout, silence or a jump host that went is not in order.
func closedInOrder(c *Client) bool {
	stopped, err := stoppedWith(c.client, closeGrace)
	if !stopped || (!errors.Is(err, io.EOF) && !disconnected(err)) {
		return false
	}
	for _, j := range c.jumps {
		if stopped, _ := stoppedWith(j, 0); stopped {
			return false
		}
	}
	return true
}

// disconnected reports whether err is a disconnect message, whose type
// x/crypto does not export.
func disconnected(err error) bool {
	return strings.Contains(err.Error(), "ssh: disconnect, reason")
}

// stoppedWith reports whether conn stops within wait, and why. The goroutine
// left behind for a live one ends when the terminal closes its chain.
func stoppedWith(conn *ssh.Client, wait time.Duration) (bool, error) {
	done := make(chan error, 1)
	go func() { done <- conn.Wait() }()
	select {
	case err := <-done:
		return true, err
	case <-time.After(max(wait, 50*time.Millisecond)):
		return false, nil
	}
}

// inputError is the error of input the shell did not take. Unless Close was
// called, it is ErrTerminalEnded: input fails as soon as the channel or
// connection is gone, and wait, not the caller, says why the terminal ended.
func (t *Terminal) inputError(err error) error {
	if t.closing.Load() {
		return err
	}
	return fmt.Errorf("%w: %w", ErrTerminalEnded, err)
}

func (t *Terminal) setExit(code *int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.exit = code
}

// keepalive probes the connection every interval; keepaliveMisses probes in
// a row without an answer end the terminal.
func (t *Terminal) keepalive(interval time.Duration) {
	keepalive(t.client, interval, t.ended, t.end)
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
// While the terminal is detached, Read waits until it is attached again or
// ends: nothing is read, so the SSH channel's window applies back-pressure
// and no output is buffered (T9.2a).
func (t *Terminal) Read(p []byte) (int, error) {
	t.gateMu.Lock()
	gate := t.gate
	t.gateMu.Unlock()
	select {
	case <-gate:
	case <-t.ended:
	}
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
	if err != nil {
		return n, t.inputError(err)
	}
	return n, nil
}

// Resize changes the PTY's size.
func (t *Terminal) Resize(size TerminalSize) error {
	if !size.Valid() {
		return ErrTerminalSize
	}
	if err := t.sess.WindowChange(size.Rows, size.Cols); err != nil {
		return fmt.Errorf("resizing terminal: %w", t.inputError(err))
	}
	return nil
}

// Recheck checks again that the terminal's user may still connect in its
// workspace, that the vault is unsealed (T14, G9), and that every host of
// the chain is still pinned to the key it presented (G7): an admin's reset,
// or deleting the endpoint or host, ends the terminal. It returns
// rbac.ErrForbidden, rbac.ErrNotMember, ErrSealed or ErrPinRevoked when
// not.
//
// Running statistics stop when the host's host_stats setting is off now
// (T9.1 Decision 9); the terminal itself goes on.
func (t *Terminal) Recheck(ctx context.Context) error {
	if err := t.s.recheck(ctx, t.actorID, t.workspaceID, t.client); err != nil {
		return err
	}
	t.sampler().recheck(ctx)
	return nil
}

// Detach stops reading the terminal's output until Attach, turns its host
// statistics off, which frees their slot in the per-user cap, and writes the
// ssh.session event with phase detach (T9.2a). A Read already running
// returns what it reads. The caller bounds how long the terminal stays
// detached. It returns ErrDetached if the terminal is detached already, and
// an error, leaving it attached, if the event could not be written.
func (t *Terminal) Detach(ctx context.Context) error {
	t.gateMu.Lock()
	defer t.gateMu.Unlock()
	if !isClosed(t.gate) {
		return ErrDetached
	}
	if err := t.moveEvent(ctx, "detach"); err != nil {
		return err
	}
	t.gate = make(chan struct{})
	t.SetStats(ctx, false, nil)
	return nil
}

// Attach resumes reading after Detach and writes the ssh.session event with
// phase attach. It returns ErrDetached if the terminal is attached, and an
// error, leaving it detached, if the event could not be written.
func (t *Terminal) Attach(ctx context.Context) error {
	t.gateMu.Lock()
	defer t.gateMu.Unlock()
	if isClosed(t.gate) {
		return ErrDetached
	}
	if err := t.moveEvent(ctx, "attach"); err != nil {
		return err
	}
	close(t.gate)
	return nil
}

// AttachRefused records that actorID offered a valid ticket for this
// terminal but was refused, because the user, app session or route did not
// match it: an ssh.session failure event with phase attach in the
// terminal's workspace, so its owner's trail shows the attempt (T71). code
// is a constant word, never the ticket.
func (t *Terminal) AttachRefused(ctx context.Context, actorID, code string) error {
	ev := newEvent(ActionSession, actorID, t.workspaceID, t.EndpointID)
	ev.Details["host"] = auditID(t.HostID)
	ev.Details["connection"] = t.Connection
	ev.Details["phase"] = "attach"
	ev.Details["error"] = auditID(code)
	ev.Result = "failure"
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := t.s.audit.Append(actx, ev); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	return nil
}

// moveEvent writes the ssh.session event of a detach or attach, with the
// connection ID of the terminal's ssh.connect event.
func (t *Terminal) moveEvent(ctx context.Context, phase string) error {
	ev := newEvent(ActionSession, t.actorID, t.workspaceID, t.EndpointID)
	ev.Details["host"] = auditID(t.HostID)
	ev.Details["connection"] = t.Connection
	ev.Details["phase"] = phase
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := t.s.audit.Append(actx, ev); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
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
		t.closing.Store(true)
		if !reason.valid() {
			reason = EndError
		}
		t.end(reason)
		t.teardown()
		// Statistics end with the terminal, their end event first.
		statsErr := t.closeStats()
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
		err = errors.Join(statsErr, err)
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
