package proxy

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// firstWrite records a response and closes first when the first body
// bytes arrive.
type firstWrite struct {
	*httptest.ResponseRecorder
	once  sync.Once
	first chan struct{}
	mu    sync.Mutex
}

func (f *firstWrite) Write(p []byte) (int, error) {
	f.mu.Lock()
	n, err := f.ResponseRecorder.Write(p)
	f.mu.Unlock()
	f.once.Do(func() { close(f.first) })
	return n, err
}

func (f *firstWrite) Flush() {}

// A direct panel (no driver, so no rewrite interface) is streamed as the
// BMC sends it: its first bytes reach the browser before the BMC has
// finished, and an HTML body is passed unchanged (T4.4a follow-up; only
// driver upstreams buffer and rewrite).
func TestDirectPanelNotBuffered(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	_, cookie := e.open(t)
	release := make(chan struct{})
	first, rest := "<html><body>first part ", "second part</body></html>"
	e.serve(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(first))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte(rest))
	})
	fw := &firstWrite{ResponseRecorder: httptest.NewRecorder(), first: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.svc.ServeHTTP(fw, e.req(t, cookie, http.MethodGet, "/index.html", nil))
	}()
	select {
	case <-fw.first:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("no bytes before the BMC finished: the direct panel was buffered")
	}
	close(release)
	<-done
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.Code != http.StatusOK || fw.Body.String() != first+rest || !strings.HasPrefix(fw.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("%d %q %v", fw.Code, fw.Body, fw.Header())
	}
}

// Releasing a free console is audited as not_held through the refusal gate:
// repeats within a minute are counted, not written; an event that cannot
// be written fails the call instead of answering "not held" (D1, G4).
func TestConsoleReleaseNotHeld(t *testing.T) {
	t.Parallel()
	e := newEnv()
	notHeld := func() []audit.Event {
		e.audit.mu.Lock()
		defer e.audit.mu.Unlock()
		var out []audit.Event
		for _, ev := range e.audit.events {
			if ev.Action == ActionConsoleRelease && ev.Details["outcome"] == "not_held" {
				out = append(out, ev)
			}
		}
		return out
	}
	e.audit.mu.Lock()
	e.audit.err = errors.New("disk full")
	e.audit.mu.Unlock()
	if err := e.svc.ReleaseConsole(t.Context(), "admin", "w", "h", "e1"); err == nil || errors.Is(err, ErrConsoleNotHeld) {
		t.Fatalf("unrecorded refusal: %v", err)
	}
	e.audit.mu.Lock()
	e.audit.err = nil
	e.audit.mu.Unlock()
	e.clock.add(time.Minute)
	for range 3 {
		if err := e.svc.ReleaseConsole(t.Context(), "admin", "w", "h", "e1"); !errors.Is(err, ErrConsoleNotHeld) {
			t.Fatalf("free console: %v", err)
		}
	}
	if evs := notHeld(); len(evs) != 1 || evs[0].Result != "failure" || evs[0].UserID != "admin" ||
		evs[0].WorkspaceID != "w" || evs[0].Target != "endpoint:e1" {
		t.Fatalf("events %+v", evs)
	}
	e.clock.add(time.Minute)
	if err := e.svc.ReleaseConsole(t.Context(), "admin", "w", "h", "e1"); !errors.Is(err, ErrConsoleNotHeld) {
		t.Fatal(err)
	}
	if evs := notHeld(); len(evs) != 2 || evs[1].Details["suppressed"] != 2 {
		t.Fatalf("events after the window %+v", evs)
	}
}
