//go:build desktop

package localterm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/id"
	"github.com/lumarack/lumarack/internal/shellprompt"
)

// SettingFile marks the local terminal as turned on. It is a file in the
// data directory, not a database row, so that no restore, import or API
// body can create it: only SetEnabled does, after the user's answer.
const SettingFile = "local-terminal.enabled"

// Limits.
const (
	// MaxSessions is the most local shells open at once.
	MaxSessions = 16
	// MaxWrite is the most input one write takes.
	MaxWrite = 64 << 10
	// declinePause is how long after the first declined or failed
	// confirmation the next may be shown, so that the page cannot pile up
	// dialogs; after the second it is longPause, and after maxDeclines none
	// is shown again until the app restarts (T111).
	declinePause = 10 * time.Second
	longPause    = time.Minute
	maxDeclines  = 3
	auditTimeout = 5 * time.Second
)

// Audit actions.
const (
	ActionSession = "local.session"
	ActionSetting = "local.setting"
)

// Errors. Code maps them to the constant words the API answers with.
var (
	ErrDisabled     = errors.New("local terminal is turned off")
	ErrUnknownShell = errors.New("no such local shell")
	ErrDeclined     = errors.New("turning on the local terminal was not confirmed")
	ErrBusy         = errors.New("a confirmation is open or was just answered")
	ErrClosed       = errors.New("local terminals are closed")
	ErrLimit        = errors.New("too many local terminals")
	ErrUnsupported  = errors.New("local terminals are not supported here")
	// ErrTimedOut is returned by Config.Confirm when nobody answered.
	ErrTimedOut = errors.New("the confirmation was not answered in time")
	ErrBlocked  = errors.New("no further confirmation until the app restarts")
	ErrTooLarge = errors.New("input too large")
)

// Code is the constant word for err.
func Code(err error) string {
	switch {
	case errors.Is(err, ErrDisabled):
		return "disabled"
	case errors.Is(err, ErrUnknownShell):
		return "unknown_shell"
	case errors.Is(err, ErrDeclined):
		return "declined"
	case errors.Is(err, ErrBusy):
		return "busy"
	case errors.Is(err, ErrTimedOut):
		return "timed_out"
	case errors.Is(err, ErrBlocked):
		return "blocked"
	case errors.Is(err, ErrClosed):
		return "closed"
	case errors.Is(err, ErrLimit):
		return "limit"
	case errors.Is(err, ErrUnsupported):
		return "unsupported"
	}
	return "internal"
}

// Shell is one entry of the fixed list. The page learns ID and Label only.
type Shell struct {
	ID    string
	Label string
	// path and args are what is run: an absolute path found by this
	// package and fixed arguments.
	path string
	args []string
}

var shellID = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// Process is a running shell on a pseudo terminal. Close ends it and every
// process it started, and makes Read return.
type Process interface {
	io.ReadWriter
	Resize(cols, rows int) error
	Close() error
}

// Backend finds and starts shells; the OS's is NewBackend.
type Backend interface {
	Shells() ([]Shell, error)
	Start(s Shell, cols, rows int, setup Setup) (Process, error)
	Elevated() bool
}

// Auditor appends audit events.
type Auditor interface {
	Append(ctx context.Context, e audit.Event) error
}

// Config configures New.
type Config struct {
	Backend Backend
	Audit   Auditor
	// Dir is the private data directory, where the setting is kept.
	Dir string
	// Confirm asks the user, in a dialog of the operating system that page
	// script cannot answer, whether to turn the local terminal on. Nil
	// refuses.
	Confirm func(ctx context.Context) (bool, error)
	Now     func() time.Time
}

// Service opens local shells.
type Service struct {
	cfg Config

	mu       sync.Mutex
	sessions map[*Session]bool
	closing  bool
	asking   bool
	declined time.Time
	declines int
	// busyLogged limits the events of refused requests to one per pause.
	busyLogged time.Time
	// locks counts CloseAll calls, so that a shell started across one is
	// ended and not handed out.
	locks uint64
}

// New builds the service.
func New(cfg Config) (*Service, error) {
	if cfg.Backend == nil || cfg.Audit == nil || !filepath.IsAbs(cfg.Dir) {
		return nil, errors.New("local terminal: incomplete configuration")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Service{cfg: cfg, sessions: map[*Session]bool{}}, nil
}

// Shells is the list of shells on this computer.
func (s *Service) Shells() ([]Shell, error) { return s.cfg.Backend.Shells() }

// Elevated says whether the app, and so every shell, runs elevated.
func (s *Service) Elevated() bool { return s.cfg.Backend.Elevated() }

func (s *Service) settingPath() string { return filepath.Join(s.cfg.Dir, SettingFile) }

// Enabled says whether the user turned the local terminal on. Anything but
// a regular file means off.
func (s *Service) Enabled() bool {
	fi, err := os.Lstat(s.settingPath())
	return err == nil && fi.Mode().IsRegular()
}

// SetEnabled turns the local terminal on, after the user confirmed it in the
// operating system's dialog, or off, which needs no dialog and ends every
// open shell.
func (s *Service) SetEnabled(ctx context.Context, actorID string, on bool) error {
	if !on {
		if err := os.Remove(s.settingPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("turning off the local terminal: %w", err)
		}
		s.CloseAll("disabled")
		return s.settingEvent(ctx, actorID, "success", "off")
	}
	if s.Enabled() {
		return nil
	}
	if s.cfg.Confirm == nil {
		return ErrUnsupported
	}
	s.mu.Lock()
	now := s.cfg.Now()
	pause := declinePause
	if s.declines > 1 {
		pause = longPause
	}
	blocked := !s.asking && s.declines >= maxDeclines
	if s.asking || blocked || s.declines > 0 && now.Sub(s.declined) < pause {
		log := now.Sub(s.busyLogged) >= longPause
		if log {
			s.busyLogged = now
		}
		s.mu.Unlock()
		if log {
			if err := s.settingEvent(ctx, actorID, "denied", "busy"); err != nil {
				return err
			}
		}
		if blocked {
			return ErrBlocked
		}
		return ErrBusy
	}
	s.asking = true
	locks := s.locks
	s.mu.Unlock()
	ok, err := s.cfg.Confirm(ctx)
	s.mu.Lock()
	s.asking = false
	if err != nil || !ok {
		s.declined, s.declines = s.cfg.Now(), s.declines+1
	}
	s.mu.Unlock()
	switch {
	case errors.Is(err, ErrTimedOut):
		if err := s.settingEvent(ctx, actorID, "denied", "timeout"); err != nil {
			return err
		}
		return ErrTimedOut
	case err != nil:
		_ = s.settingEvent(ctx, actorID, "failure", "dialog")
		return fmt.Errorf("asking to turn on the local terminal: %w", err)
	case !ok:
		if err := s.settingEvent(ctx, actorID, "denied", "on"); err != nil {
			return err
		}
		return ErrDeclined
	}
	// Audit first: without the record it stays off.
	if err := s.settingEvent(ctx, actorID, "success", "on"); err != nil {
		return err
	}
	// An answer that arrives after the request gave up, or after a Lock, is
	// void. Under the lock, so that no Lock comes between test and write.
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locks != locks || s.closing || ctx.Err() != nil {
		_ = s.settingEvent(ctx, actorID, "failure", "void")
		return ErrClosed
	}
	if err := os.WriteFile(s.settingPath(), nil, 0o600); err != nil {
		_ = s.settingEvent(ctx, actorID, "failure", "write")
		return fmt.Errorf("turning on the local terminal: %w", err)
	}
	s.declines = 0
	return nil
}

func (s *Service) settingEvent(ctx context.Context, actorID, result, to string) error {
	return s.append(ctx, audit.Event{UserID: actorID, Target: "local-terminal", Action: ActionSetting,
		Result: result, Details: map[string]any{"set": to}})
}

func (s *Service) append(ctx context.Context, ev audit.Event) error {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if err := s.cfg.Audit.Append(actx, ev); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	return nil
}

// Request names the shell to open.
type Request struct {
	ActorID, WorkspaceID, ShellID string
	Cols, Rows                    int
	// Prompt is the Lumarack prompt the user wants, or off.
	Prompt shellprompt.Style
}

// Open starts the shell named by the request's ID. The caller has checked
// connect on the workspace and that the vault is unsealed.
func (s *Service) Open(ctx context.Context, req Request) (*Session, error) {
	refuse := func(err error) (*Session, error) {
		_ = s.append(ctx, audit.Event{UserID: req.ActorID, WorkspaceID: req.WorkspaceID, Target: "local",
			Action: ActionSession, Result: "failure", Details: map[string]any{"error": Code(err)}})
		return nil, err
	}
	// Read before the setting: turning it off or a Lock from here on ends
	// the shell this call starts.
	s.mu.Lock()
	before := s.locks
	s.mu.Unlock()
	if !s.Enabled() {
		return refuse(ErrDisabled)
	}
	if !shellID.MatchString(req.ShellID) {
		return refuse(ErrUnknownShell)
	}
	shells, err := s.cfg.Backend.Shells()
	if err != nil {
		return refuse(err)
	}
	var shell *Shell
	for i := range shells {
		if shells[i].ID == req.ShellID {
			shell = &shells[i]
		}
	}
	if shell == nil {
		return refuse(ErrUnknownShell)
	}
	x := &Session{ID: id.New(), Label: shell.Label, ShellID: shell.ID, s: s, actorID: req.ActorID,
		workspaceID: req.WorkspaceID, elevated: s.Elevated()}
	s.mu.Lock()
	switch {
	case s.closing:
		s.mu.Unlock()
		return refuse(ErrClosed)
	case len(s.sessions) >= MaxSessions:
		s.mu.Unlock()
		return refuse(ErrLimit)
	}
	s.sessions[x] = true
	s.mu.Unlock()
	// The record comes before the process: a shell that cannot be recorded
	// in the log does not start.
	if err := s.append(ctx, x.event("start", "success")); err != nil {
		s.release(x)
		return nil, err
	}
	// A prompt that cannot be set up is left out; the shell still starts.
	setup, err := s.setup(req.Prompt)
	if err != nil {
		setup = Setup{}
	}
	proc, err := s.cfg.Backend.Start(*shell, req.Cols, req.Rows, setup)
	if err != nil {
		s.release(x)
		_ = s.append(ctx, x.event("end", "failure"))
		return nil, fmt.Errorf("starting %s: %w", shell.ID, err)
	}
	x.started = s.cfg.Now()
	s.mu.Lock()
	x.proc = proc
	stale := s.locks != before || s.closing
	s.mu.Unlock()
	if stale {
		_ = x.Close("locked")
		return nil, ErrClosed
	}
	return x, nil
}

func (s *Service) release(x *Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, x)
}

// CloseAll ends every open shell: at Lock, sign-out, turning the setting off
// and quit.
func (s *Service) CloseAll(reason string) {
	s.mu.Lock()
	s.locks++
	open := make([]*Session, 0, len(s.sessions))
	for x := range s.sessions {
		if x.proc != nil {
			open = append(open, x)
		}
	}
	s.mu.Unlock()
	for _, x := range open {
		_ = x.Close(reason)
	}
}

// Shutdown ends every shell and refuses new ones.
func (s *Service) Shutdown() {
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	s.CloseAll("quit")
}

// Session is one open shell. Input and output are never logged or audited.
type Session struct {
	ID, Label, ShellID string

	s                    *Service
	proc                 Process
	actorID, workspaceID string
	elevated             bool
	started              time.Time
	in, out              atomic.Int64
	once                 sync.Once
	closeErr             error
}

// SessionID names the session in the audit log.
func (x *Session) SessionID() string { return x.ID }

// Read reads the shell's output.
func (x *Session) Read(p []byte) (int, error) {
	n, err := x.proc.Read(p)
	x.in.Add(int64(n))
	return n, err
}

// Write sends typed input to the shell.
func (x *Session) Write(p []byte) (int, error) {
	if len(p) > MaxWrite {
		return 0, ErrTooLarge
	}
	n, err := x.proc.Write(p)
	x.out.Add(int64(n))
	return n, err
}

// Resize changes the pseudo terminal's size.
func (x *Session) Resize(cols, rows int) error { return x.proc.Resize(cols, rows) }

// Close ends the shell and its process tree and audits the end. Only the
// first call's reason is kept.
func (x *Session) Close(reason string) error {
	x.once.Do(func() {
		perr := x.proc.Close()
		x.s.release(x)
		ev := x.event("end", "success")
		ev.Details["reason"] = reason
		ev.Details["duration_ms"] = x.s.cfg.Now().Sub(x.started).Milliseconds()
		ev.Details["bytes_out"], ev.Details["bytes_in"] = x.in.Load(), x.out.Load()
		x.closeErr = errors.Join(perr, x.s.append(context.Background(), ev))
	})
	return x.closeErr
}

func (x *Session) event(phase, result string) audit.Event {
	return audit.Event{UserID: x.actorID, WorkspaceID: x.workspaceID, Target: "local:" + x.ShellID,
		Action: ActionSession, Result: result,
		Details: map[string]any{"phase": phase, "session": x.ID, "shell": x.ShellID, "elevated": x.elevated}}
}
