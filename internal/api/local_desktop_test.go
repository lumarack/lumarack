//go:build desktop

package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// fakeLocal echoes input back as output.
type fakeLocal struct {
	mu     sync.Mutex
	on     bool
	opened []*fakeLocalSession
	closed []string
	setErr error
}

type fakeLocalSession struct {
	r *io.PipeReader
	w *io.PipeWriter

	mu     sync.Mutex
	reason string
	size   [2]int
}

func (s *fakeLocalSession) SessionID() string           { return "s1" }
func (s *fakeLocalSession) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *fakeLocalSession) Write(p []byte) (int, error) { return s.w.Write(p) }
func (s *fakeLocalSession) Resize(c, r int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.size = [2]int{c, r}
	return nil
}
func (s *fakeLocalSession) Close(reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reason == "" {
		s.reason = reason
		_ = s.w.Close()
		_ = s.r.Close()
	}
	return nil
}
func (s *fakeLocalSession) ended() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reason
}

var errFakeDeclined = errors.New("declined")

func (f *fakeLocal) Shells() ([]LocalShell, error) {
	return []LocalShell{{ID: "cmd", Label: "Command Prompt"}}, nil
}
func (f *fakeLocal) Enabled() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.on
}
func (f *fakeLocal) Elevated() bool { return false }
func (f *fakeLocal) SetEnabled(_ context.Context, _ string, on bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if on && f.setErr != nil {
		return f.setErr
	}
	f.on = on
	return nil
}
func (f *fakeLocal) Open(_ context.Context, _, _, shell string, _, _ int, _ string) (LocalSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.on || shell != "cmd" {
		return nil, errors.New("disabled")
	}
	r, w := io.Pipe()
	s := &fakeLocalSession{r: r, w: w}
	f.opened = append(f.opened, s)
	return s, nil
}
func (f *fakeLocal) Code(err error) string {
	if errors.Is(err, errFakeDeclined) {
		return "declined"
	}
	return err.Error()
}
func (f *fakeLocal) CloseAll(reason string) {
	f.mu.Lock()
	f.closed = append(f.closed, reason)
	open := f.opened
	f.mu.Unlock()
	for _, s := range open {
		_ = s.Close(reason)
	}
}
func (f *fakeLocal) session(i int) *fakeLocalSession {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.opened[i]
}

type localRig struct {
	desktopTerminal
	f *fakeLocal
}

func newLocalRig(t *testing.T, asRoot bool, tweak ...func(*Config)) localRig {
	t.Helper()
	th := newTerminalHarness(t)
	token := th.ops
	if asRoot {
		token = th.root
	}
	f := &fakeLocal{on: true}
	dt := newDesktopTerminalAs(t, th, token, append([]func(*Config){func(c *Config) { c.LocalTerminal = f }}, tweak...)...)
	r := localRig{desktopTerminal: dt, f: f}
	r.seal(false)
	return r
}

// seal locks or unlocks the fake desktop's vault.
func (r localRig) seal(sealed bool) {
	d := r.s.cfg.Desktop.(*fakeDesktop)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.unsealed = !sealed
}

func (r localRig) path(shell string) string {
	return "/api/workspaces/" + r.a.ID + "/local/" + shell + "/terminal"
}

func (r localRig) open(t *testing.T, shell, query string) (*websocket.Conn, int) {
	t.Helper()
	return r.dial(t, DesktopHost, "http://"+DesktopHost, r.path(shell)+query,
		r.protocols(r.ticket(t, r.path(shell)))...)
}

func TestLocalTerminalRelay(t *testing.T) {
	t.Parallel()
	r := newLocalRig(t, false)
	c, _ := r.open(t, "cmd", "?cols=80&rows=24")
	if got := string(readText(t, c)); !strings.Contains(got, `"type":"connected"`) || !strings.Contains(got, `"shell":"Command Prompt"`) {
		t.Fatalf("first message %s", got)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// A mirror frame of a MultiExec group is dropped; typed input arrives.
	for _, frame := range [][]byte{append([]byte{frameMirror}, "no"...), append([]byte{frameTyped}, "dir"...)} {
		if err := c.Write(ctx, websocket.MessageBinary, frame); err != nil {
			t.Fatal(err)
		}
	}
	kind, b, err := c.Read(ctx)
	if err != nil || kind != websocket.MessageBinary || string(b) != "dir" {
		t.Fatalf("output %v %q %v", kind, b, err)
	}
	if err := c.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","cols":100,"rows":30}`)); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "resize", func() bool { s := r.f.session(0); s.mu.Lock(); defer s.mu.Unlock(); return s.size == [2]int{100, 30} })
	if err := c.Write(ctx, websocket.MessageText, []byte(`{"type":"exec","cmd":"x"}`)); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "closed on an unknown message", func() bool { return r.f.session(0).ended() != "" })
}

func TestLocalTerminalRefusals(t *testing.T) {
	t.Parallel()
	r := newLocalRig(t, false)
	// The page sends an ID and a size, nothing else.
	for _, q := range []string{"", "?cols=80", "?cols=80&rows=24&path=C:%5Cx.exe", "?cols=80&rows=24&args=-c", "?cols=9999&rows=24"} {
		if c, status := r.open(t, "cmd", q); c != nil || status != http.StatusBadRequest {
			t.Errorf("%q: %d", q, status)
		}
	}
	// No socket ticket, or another origin, never opens a shell.
	if c, status := r.dial(t, DesktopHost, "http://"+DesktopHost, r.path("cmd")+"?cols=80&rows=24", terminalProtocol); c != nil || status != http.StatusForbidden {
		t.Errorf("without a ticket: %d", status)
	}
	if c, _ := r.dial(t, DesktopHost, "http://evil.example", r.path("cmd")+"?cols=80&rows=24",
		r.protocols(r.ticket(t, r.path("cmd")))...); c != nil {
		t.Error("a foreign origin opened a shell")
	}
	if len(r.f.opened) != 0 {
		t.Fatal("a refused request opened a shell")
	}
}

func TestLocalTerminalOffAndUnknownShell(t *testing.T) {
	t.Parallel()
	r := newLocalRig(t, false)
	r.f.on = false
	c, _ := r.open(t, "cmd", "?cols=80&rows=24")
	if got := string(readText(t, c)); !strings.Contains(got, `"type":"error"`) {
		t.Errorf("off: %s", got)
	}
	rec := r.call(t, http.MethodGet, "/api/workspaces/"+r.a.ID+"/local/shells", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"shells":[]`) {
		t.Errorf("shells while off: %d %s", rec.Code, rec.Body)
	}
}

// TestLocalTerminalSealed: no shell while the vault is locked, and turning
// local terminals on needs it unsealed.
func TestLocalTerminalSealed(t *testing.T) {
	t.Parallel()
	r := newLocalRig(t, true, func(c *Config) { c.terminalCheckInterval = 20 * time.Millisecond })
	c, _ := r.open(t, "cmd", "?cols=80&rows=24")
	readText(t, c)
	if rec := r.call(t, http.MethodPost, "/api/desktop/lock", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("lock: %d %s", rec.Code, rec.Body)
	}
	waitUntil(t, "shell ended at lock", func() bool { return r.f.session(0).ended() == "locked" })

	// A sealed vault opens no shell, and turns nothing on.
	r.seal(true)
	c, _ = r.open(t, "cmd", "?cols=80&rows=24")
	if got := string(readText(t, c)); !strings.Contains(got, `"code":"sealed"`) {
		t.Errorf("sealed: %s", got)
	}
	if rec := r.call(t, http.MethodPut, "/api/desktop/local-terminal", `{"enabled":true}`); rec.Code != http.StatusLocked {
		t.Errorf("turning on while sealed: %d", rec.Code)
	}
}

func TestLocalTerminalSetting(t *testing.T) {
	t.Parallel()
	r := newLocalRig(t, true)
	r.f.on, r.f.setErr = false, errFakeDeclined
	if rec := r.call(t, http.MethodPut, "/api/desktop/local-terminal", `{"enabled":true}`); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), `"code":"declined"`) {
		t.Errorf("declined: %d %s", rec.Code, rec.Body)
	}
	for _, body := range []string{`{}`, `{"enabled":true,"confirmed":true}`, `[]`} {
		if rec := r.call(t, http.MethodPut, "/api/desktop/local-terminal", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", body, rec.Code)
		}
	}
	r.f.setErr = nil
	if rec := r.call(t, http.MethodPut, "/api/desktop/local-terminal", `{"enabled":true}`); rec.Code != http.StatusOK || !r.f.Enabled() {
		t.Errorf("on: %d %s", rec.Code, rec.Body)
	}
}

// TestLocalTerminalNeedsConnect: a viewer and a folder-scoped member get no
// shell and no list.
func TestLocalTerminalNeedsConnect(t *testing.T) {
	t.Parallel()
	r := newLocalRig(t, false, func(c *Config) { c.terminalCheckInterval = 20 * time.Millisecond })
	c, _ := r.open(t, "cmd", "?cols=80&rows=24")
	readText(t, c)
	if err := r.rbac.SetMembership(t.Context(), "u-root", "u-ops", r.a.ID, rbac.RoleViewer); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "shell ended", func() bool { return r.f.session(0).ended() == "access_revoked" })
	if rec := r.call(t, http.MethodGet, "/api/workspaces/"+r.a.ID+"/local/shells", ""); rec.Code != http.StatusForbidden {
		t.Errorf("viewer list: %d", rec.Code)
	}
	if c, status := r.open(t, "cmd", "?cols=80&rows=24"); c != nil || status != http.StatusForbidden {
		t.Errorf("viewer socket: %d", status)
	}
	if err := r.rbac.SetScopedMembership(t.Context(), "u-root", "u-ops", r.a.ID, rbac.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if rec := r.call(t, http.MethodGet, "/api/workspaces/"+r.a.ID+"/local/shells", ""); rec.Code != http.StatusForbidden {
		t.Errorf("scoped list: %d", rec.Code)
	}
}

// TestLocalRoutesNotOnServer: a web server has no local shell, also when
// handed one.
func TestLocalRoutesNotOnServer(t *testing.T) {
	t.Parallel()
	th := newTerminalHarnessWith(t, func(c *Config) { c.LocalTerminal = &fakeLocal{on: true} })
	for _, p := range []string{"/api/desktop/local-terminal", "/api/workspaces/" + th.a.ID + "/local/shells",
		"/api/workspaces/" + th.a.ID + "/local/cmd/terminal?cols=80&rows=24"} {
		if rec := th.do(t, req{method: "GET", path: p, cookie: th.root}); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s on the server: %d", p, rec.Code)
		}
	}
}
