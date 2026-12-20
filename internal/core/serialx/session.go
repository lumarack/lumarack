package serialx

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// EndReason is why a session ended.
type EndReason string

// End reasons.
const (
	EndClosed        EndReason = "closed"
	EndLocked        EndReason = "locked"
	EndSessionEnded  EndReason = "session_ended"
	EndQuit          EndReason = "quit"
	EndIdle          EndReason = "idle"
	EndDevice        EndReason = "device"
	EndAccessRevoked EndReason = "access_revoked"
	EndError         EndReason = "error"
)

func (r EndReason) valid() bool {
	switch r {
	case EndClosed, EndLocked, EndSessionEnded, EndQuit, EndIdle, EndDevice, EndAccessRevoked, EndError:
		return true
	}
	return false
}

// Session is an open serial port. Read, Write, SendBreak and Close may be
// called from different goroutines.
type Session struct {
	ID      string
	Label   string
	Started time.Time

	s           *Service
	dev         Device
	actorID     string
	workspaceID string
	hostID      string
	ref         string
	idle        time.Duration
	stop        chan struct{}

	in, out    atomic.Int64
	breaks     atomic.Int64
	mu         sync.Mutex
	settings   Settings
	lastActive time.Time
	reason     EndReason
	closed     bool
	breakMu    sync.Mutex
}

// Settings returns the line settings now in effect.
func (x *Session) Settings() Settings {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.settings
}

// Read reads at most MaxChunk bytes of device output. When the device
// fails (unplugged), the session ends as EndDevice.
func (x *Session) Read(p []byte) (int, error) {
	if len(p) > MaxChunk {
		p = p[:MaxChunk]
	}
	n, err := x.dev.Read(p)
	if n > 0 {
		x.in.Add(int64(n))
		x.touch()
	}
	if err != nil && err != io.EOF { //nolint:errorlint // io.EOF is returned as is
		x.markEnded(EndDevice)
	}
	return n, err
}

// Write writes p to the device. A p over MaxWrite is refused whole.
func (x *Session) Write(p []byte) (int, error) {
	if len(p) > MaxWrite {
		return 0, ErrTooLarge
	}
	n, err := x.dev.Write(p)
	if n > 0 {
		x.out.Add(int64(n))
		x.touch()
	}
	if err != nil {
		x.markEnded(EndDevice)
	}
	return n, err
}

// Apply changes the line settings; they are validated first.
func (x *Session) Apply(s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if err := x.dev.Apply(s); err != nil {
		return fmt.Errorf("applying serial settings: %w", err)
	}
	x.mu.Lock()
	x.settings = s
	x.mu.Unlock()
	x.touch()
	return nil
}

// SendBreak holds BREAK for BreakDuration. It does nothing unless
// confirmed is true, which the caller sets only after the user confirmed
// a dialog that names the risk. The attempt is audited.
func (x *Session) SendBreak(ctx context.Context, confirmed bool) error {
	if !confirmed {
		x.s.refuseBreak(ctx, x)
		return ErrBreakUnconfirm
	}
	x.breakMu.Lock()
	defer x.breakMu.Unlock()
	x.mu.Lock()
	closed := x.closed
	x.mu.Unlock()
	if closed {
		return ErrClosed
	}
	ev := x.eventFor(ActionBreak, "")
	if err := x.dev.Break(ctx, BreakDuration); err != nil {
		ev.Result = "failure"
		ev.Details["error"] = "device"
		_ = x.s.audit(ctx, ev)
		return fmt.Errorf("sending BREAK: %w", err)
	}
	x.breaks.Add(1)
	x.touch()
	if err := x.s.audit(ctx, ev); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	return nil
}

// EndReason is why the session ended on its own, or "".
func (x *Session) EndReason() EndReason {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.reason
}

// Counts returns the bytes read from and written to the device.
func (x *Session) Counts() (in, out int64) { return x.in.Load(), x.out.Load() }

func (x *Session) touch() {
	now := x.s.cfg.Now()
	x.mu.Lock()
	x.lastActive = now
	x.mu.Unlock()
}

func (x *Session) markEnded(r EndReason) {
	x.mu.Lock()
	if x.reason == "" && !x.closed {
		x.reason = r
	}
	x.mu.Unlock()
}

func (x *Session) watch() {
	t := time.NewTicker(max(min(x.idle/4, time.Minute), time.Millisecond))
	defer t.Stop()
	for {
		select {
		case <-x.stop:
			return
		case <-t.C:
			x.mu.Lock()
			quiet := x.s.cfg.Now().Sub(x.lastActive)
			x.mu.Unlock()
			if quiet >= x.idle && x.breakMu.TryLock() { // not during a BREAK
				x.markEnded(EndIdle)
				_ = x.dev.Close() // Read fails; the owner calls Close
				x.breakMu.Unlock()
				return
			}
		}
	}
}

// Close closes the port, releases it and writes the end event with the
// reason (the session's own when it ended on its own) and byte counts.
// Later calls do nothing.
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
	// Wait for a BREAK in progress (at most BreakDuration) so that it is
	// cleared before the port closes; SendBreak refuses once closed.
	x.breakMu.Lock()
	x.breakMu.Unlock() //nolint:staticcheck // SA2001: a barrier, not a critical section
	closeErr := x.dev.Close()
	x.s.release(x)
	ev := x.event("end")
	in, out := x.Counts()
	ev.Details["reason"], ev.Details["bytes_in"], ev.Details["bytes_out"] = string(reason), in, out
	ev.Details["breaks"] = x.breaks.Load()
	ev.Details["duration_ms"] = x.s.cfg.Now().Sub(x.Started).Milliseconds()
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	if err := x.s.cfg.Audit.Append(ctx, ev); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("closing serial port: %w", closeErr)
	}
	return nil
}

func (x *Session) event(phase string) audit.Event {
	ev := x.eventFor(ActionSession, phase)
	st := x.Settings()
	ev.Details["baud"], ev.Details["data_bits"], ev.Details["parity"] = st.Baud, st.DataBits, st.Parity
	ev.Details["stop_bits"], ev.Details["flow"] = st.StopBits, st.Flow
	return ev
}

func (x *Session) eventFor(action, phase string) audit.Event {
	ev := newEvent(action, x.actorID, x.workspaceID, "serial:"+x.Label)
	ev.Details["session"], ev.Details["port"] = x.ID, x.Label
	if x.hostID != "" {
		ev.Details["host"] = auditID(x.hostID)
	}
	if phase != "" {
		ev.Details["phase"] = phase
	}
	return ev
}

// refuseBreak audits a BREAK asked for without confirmation, once a minute.
func (s *Service) refuseBreak(ctx context.Context, x *Session) {
	if s.limited(auditID(x.actorID), auditID(x.workspaceID), "break_unconfirmed") {
		return
	}
	ev := x.eventFor(ActionBreak, "")
	ev.Result = "failure"
	ev.Details["error"] = "break_unconfirmed"
	_ = s.audit(ctx, ev)
}

func (s *Service) audit(ctx context.Context, ev audit.Event) error {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	return s.cfg.Audit.Append(actx, ev)
}

func (x *Session) String() string {
	return fmt.Sprintf("serialx.Session{ID:%s Port:%s}", x.ID, x.Label)
}

// GoString implements fmt.GoStringer for %#v.
func (x *Session) GoString() string { return x.String() }

// Format writes the String form for every verb.
func (x *Session) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, x.String()) }

// LogValue implements slog.LogValuer.
func (x *Session) LogValue() slog.Value {
	return slog.GroupValue(slog.String("session", x.ID), slog.String("port", x.Label))
}
