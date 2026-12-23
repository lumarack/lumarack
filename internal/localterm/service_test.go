//go:build desktop

package localterm

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
)

type auditLog struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
}

func (a *auditLog) Append(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, e)
	return nil
}

func (a *auditLog) has(action, result string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.events {
		if e.Action == action && e.Result == result {
			return true
		}
	}
	return false
}

type fakeProc struct {
	closed chan struct{}
	once   sync.Once
}

func newFakeProc() *fakeProc { return &fakeProc{closed: make(chan struct{})} }

func (p *fakeProc) Read([]byte) (int, error)    { <-p.closed; return 0, io.EOF }
func (p *fakeProc) Write(b []byte) (int, error) { return len(b), nil }
func (p *fakeProc) Resize(int, int) error       { return nil }
func (p *fakeProc) Close() error                { p.once.Do(func() { close(p.closed) }); return nil }

type fakeBackend struct {
	started []*fakeProc
	onStart func()
}

func (b *fakeBackend) Shells() ([]Shell, error) {
	return []Shell{{ID: "cmd", Label: "Command Prompt", path: "/x"}}, nil
}
func (b *fakeBackend) Elevated() bool { return false }
func (b *fakeBackend) Start(Shell, int, int, Setup) (Process, error) {
	if b.onStart != nil {
		b.onStart()
	}
	p := newFakeProc()
	b.started = append(b.started, p)
	return p, nil
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newService(t *testing.T, b Backend, confirm func(context.Context) (bool, error)) (*Service, *auditLog, *clock) {
	t.Helper()
	a, c := &auditLog{}, &clock{t: time.Unix(1_000_000, 0)}
	s, err := New(Config{Backend: b, Audit: a, Dir: t.TempDir(), Confirm: confirm, Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	return s, a, c
}

func yes(context.Context) (bool, error) { return true, nil }

func TestOffUntilConfirmed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	answer := false
	asked := 0
	s, a, c := newService(t, &fakeBackend{}, func(context.Context) (bool, error) { asked++; return answer, nil })
	req := Request{ActorID: "u", WorkspaceID: "w", ShellID: "cmd", Cols: 80, Rows: 24}
	if _, err := s.Open(ctx, req); !errors.Is(err, ErrDisabled) {
		t.Fatalf("open while off: %v", err)
	}
	if err := s.SetEnabled(ctx, "u", true); !errors.Is(err, ErrDeclined) || s.Enabled() {
		t.Fatalf("declined: %v enabled=%v", err, s.Enabled())
	}
	answer = true
	if err := s.SetEnabled(ctx, "u", true); !errors.Is(err, ErrBusy) || asked != 1 {
		t.Fatalf("a second dialog right after a no: %v asked=%d", err, asked)
	}
	c.t = c.t.Add(declinePause)
	// An answer after the request gave up is void.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.SetEnabled(gone, "u", true); !errors.Is(err, ErrClosed) || s.Enabled() {
		t.Fatalf("late answer: %v", err)
	}
	if err := s.SetEnabled(ctx, "u", true); err != nil || !s.Enabled() {
		t.Fatalf("confirmed: %v", err)
	}
	if !a.has(ActionSetting, "denied") || !a.has(ActionSetting, "success") {
		t.Error("the answers were not audited")
	}
	x, err := s.Open(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	// Turning it off ends open shells.
	if err := s.SetEnabled(ctx, "u", false); err != nil || s.Enabled() {
		t.Fatalf("off: %v", err)
	}
	if _, err := x.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("shell still open: %v", err)
	}
}

func TestNoConfirmNoEnable(t *testing.T) {
	t.Parallel()
	s, _, _ := newService(t, &fakeBackend{}, nil)
	if err := s.SetEnabled(context.Background(), "u", true); !errors.Is(err, ErrUnsupported) || s.Enabled() {
		t.Fatalf("got %v", err)
	}
	// Anything but a regular file is off.
	if err := os.Mkdir(filepath.Join(s.cfg.Dir, SettingFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if s.Enabled() {
		t.Error("a directory turned it on")
	}
}

func TestLockDuringConfirmationVoidsIt(t *testing.T) {
	t.Parallel()
	var s *Service
	s, _, _ = newService(t, &fakeBackend{}, func(context.Context) (bool, error) {
		s.CloseAll("locked")
		return true, nil
	})
	if err := s.SetEnabled(context.Background(), "u", true); !errors.Is(err, ErrClosed) || s.Enabled() {
		t.Fatalf("got %v enabled=%v", err, s.Enabled())
	}
}

func TestOpen(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := &fakeBackend{}
	s, a, _ := newService(t, b, yes)
	if err := s.SetEnabled(ctx, "u", true); err != nil {
		t.Fatal(err)
	}
	req := Request{ActorID: "u", WorkspaceID: "w", ShellID: "cmd", Cols: 80, Rows: 24}
	for _, id := range []string{"", "..", "CMD", "powershell", strings.Repeat("a", 100)} {
		r := req
		r.ShellID = id
		if _, err := s.Open(ctx, r); !errors.Is(err, ErrUnknownShell) {
			t.Errorf("shell %q: %v", id, err)
		}
	}
	if len(b.started) != 0 {
		t.Fatal("a refused request started a process")
	}
	var open []*Session
	for range MaxSessions {
		x, err := s.Open(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, x)
	}
	if _, err := s.Open(ctx, req); !errors.Is(err, ErrLimit) {
		t.Errorf("over the limit: %v", err)
	}
	if err := open[0].Close("closed"); err != nil {
		t.Fatal(err)
	}
	// A Lock while a shell starts ends it.
	b.onStart = func() { s.CloseAll("locked") }
	if _, err := s.Open(ctx, req); !errors.Is(err, ErrClosed) {
		t.Errorf("opened across a lock: %v", err)
	}
	select {
	case <-b.started[len(b.started)-1].closed:
	default:
		t.Error("the shell started across a lock still runs")
	}
	b.onStart = nil
	s.Shutdown()
	if _, err := s.Open(ctx, req); !errors.Is(err, ErrClosed) {
		t.Errorf("after shutdown: %v", err)
	}
	// Without the log no shell starts.
	s2, a2, _ := newService(t, b, yes)
	if err := s2.SetEnabled(ctx, "u", true); err != nil {
		t.Fatal(err)
	}
	n := len(b.started)
	a2.err = errors.New("down")
	if _, err := s2.Open(ctx, req); err == nil || len(b.started) != n {
		t.Error("a shell started without its audit event")
	}
	if !a.has(ActionSession, "success") {
		t.Error("no session event")
	}
}

// After the third decline no dialog is shown again.
func TestDeclinesEndTheOffer(t *testing.T) {
	t.Parallel()
	asked := 0
	s, _, c := newService(t, &fakeBackend{}, func(context.Context) (bool, error) { asked++; return false, nil })
	for range 6 {
		_ = s.SetEnabled(context.Background(), "u", true)
		c.t = c.t.Add(time.Hour)
	}
	if asked != maxDeclines || s.Enabled() {
		t.Errorf("asked %d times", asked)
	}
}

func TestUnansweredConfirmation(t *testing.T) {
	t.Parallel()
	s, a, c := newService(t, &fakeBackend{}, func(context.Context) (bool, error) { return false, ErrTimedOut })
	for i := range maxDeclines {
		if err := s.SetEnabled(context.Background(), "u", true); !errors.Is(err, ErrTimedOut) || Code(err) != "timed_out" {
			t.Fatalf("attempt %d: %v", i, err)
		}
		c.t = c.t.Add(2 * longPause)
	}
	if err := s.SetEnabled(context.Background(), "u", true); !errors.Is(err, ErrBlocked) || s.Enabled() {
		t.Fatalf("after %d: %v", maxDeclines, err)
	}
	if !a.has(ActionSetting, "denied") {
		t.Fatal("nothing audited")
	}
}
