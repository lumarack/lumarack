package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/desktop"
)

// shellWindows records the windows the shell was asked to open.
type shellWindows struct {
	mu     sync.Mutex
	urls   []string
	closed []string
}

type shellWindow struct {
	s      *shellWindows
	id     string
	closed func()
	place  *desktop.Placement
}

func (w shellWindow) Placement() (desktop.Placement, bool) {
	if w.place == nil {
		return desktop.Placement{}, false
	}
	return *w.place, true
}

func (w shellWindow) Close() {
	w.s.mu.Lock()
	w.s.closed = append(w.s.closed, w.id)
	w.s.mu.Unlock()
	w.closed()
}

func (s *shellWindows) snapshot() (urls, closed []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.urls...), append([]string(nil), s.closed...)
}

func newWindowsHarness(t *testing.T) (desktopHarness, *shellWindows) {
	t.Helper()
	sw := &shellWindows{}
	wins := desktop.NewWindows(func(id, url string, place *desktop.Placement, closed func()) (desktop.Window, error) {
		sw.mu.Lock()
		sw.urls = append(sw.urls, url)
		sw.mu.Unlock()
		return shellWindow{s: sw, id: id, closed: closed, place: place}, nil
	})
	h := newDesktopHarness(t, func(c *Config) { c.DesktopWindows = wins })
	h.d.setUp = true
	return h, sw
}

func windowBody(view, id string) string {
	return fmt.Sprintf(`{"view":%q,"window":%q}`, view, id)
}

const testTicket = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" // 43 base64url characters

func paneJSON(ticket string) string {
	return `{"workspace":"w1","hostId":"h1","hostName":"web-1","environment":"prod","endpointId":"e1","endpoint":"10.0.0.1:22","ticket":"` + ticket + `"}`
}

func panesBody(n int) string {
	ps := make([]string, n)
	for i := range ps {
		ps[i] = paneJSON(testTicket)
	}
	return `{"panes":[` + strings.Join(ps, ",") + `]}`
}

func TestDesktopWindowOpen(t *testing.T) {
	t.Parallel()
	h, sw := newWindowsHarness(t)
	csrf := h.csrf(t)
	for _, tc := range []struct {
		name, body string
		header     http.Header
		want       int
	}{
		{"no csrf", windowBody("popout", "abcdefghij012345"), nil, http.StatusForbidden},
		{"bad view", windowBody("https://example.com/", "abcdefghij012345"), csrf, http.StatusBadRequest},
		{"path as view", windowBody("/popout", "abcdefghij012345"), csrf, http.StatusBadRequest},
		{"bad id", windowBody("popout", "ABCDEFGHIJ012345"), csrf, http.StatusBadRequest},
		{"id with a query", windowBody("popout", "abcdefghij01&u=x"), csrf, http.StatusBadRequest},
		{"main is no window ID", windowBody("popout", "main"), csrf, http.StatusBadRequest},
		{"extra field", `{"view":"popout","window":"abcdefghij012345","url":"https://example.com/"}`, csrf, http.StatusBadRequest},
		{"ok", windowBody("popout", "abcdefghij012345"), csrf, http.StatusCreated},
		{"again", windowBody("popout", "abcdefghij012345"), csrf, http.StatusConflict},
	} {
		if rec := h.do(t, http.MethodPost, "/api/desktop/windows", tc.body, tc.header); rec.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, rec.Code, rec.Body, tc.want)
		}
	}
	// Another origin is refused before the handler.
	hdr := h.csrf(t)
	hdr.Set("Origin", "http://evil.example")
	if rec := h.do(t, http.MethodPost, "/api/desktop/windows", windowBody("popout", "zzzzzzzzzzzzzzzz"), hdr); rec.Code != http.StatusForbidden {
		t.Errorf("foreign origin: %d", rec.Code)
	}
	urls, _ := sw.snapshot()
	if len(urls) != 1 || urls[0] != "/popout?w=abcdefghij012345" {
		t.Fatalf("shell asked for %q", urls)
	}

	// The cap: the main window and 7 others.
	for i := 1; i < desktop.MaxWindows-1; i++ {
		if rec := h.do(t, http.MethodPost, "/api/desktop/windows", windowBody("popout", fmt.Sprintf("w%015d", i)), csrf); rec.Code != http.StatusCreated {
			t.Fatalf("window %d: %d", i, rec.Code)
		}
	}
	rec := h.do(t, http.MethodPost, "/api/desktop/windows", windowBody("popout", "w999999999999999"), csrf)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("past the cap: %d", rec.Code)
	}
}

// TestDesktopWindowPlacement: a saved layout's placement reaches the
// shell only within its bounds, and the list says where each window is,
// by ID and geometry only (T9.2d).
func TestDesktopWindowPlacement(t *testing.T) {
	t.Parallel()
	h, _ := newWindowsHarness(t)
	csrf := h.csrf(t)
	placed := `{"view":"popout","window":"abcdefghij012345","place":{"screen":1,"x":10,"y":20,"width":1000,"height":700}}`
	for _, tc := range []struct{ name, body string }{
		{"screen", `{"view":"popout","window":"zzzzzzzzzzzzzzzz","place":{"screen":16,"x":0,"y":0,"width":10,"height":10}}`},
		{"size", `{"view":"popout","window":"zzzzzzzzzzzzzzzz","place":{"screen":0,"x":0,"y":0,"width":0,"height":10}}`},
		{"far", `{"view":"popout","window":"zzzzzzzzzzzzzzzz","place":{"screen":0,"x":100001,"y":0,"width":10,"height":10}}`},
		{"extra", `{"view":"popout","window":"zzzzzzzzzzzzzzzz","place":{"screen":0,"x":0,"y":0,"width":10,"height":10,"url":"x"}}`},
	} {
		if rec := h.do(t, http.MethodPost, "/api/desktop/windows", tc.body, csrf); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", tc.name, rec.Code)
		}
	}
	if rec := h.do(t, http.MethodPost, "/api/desktop/windows", placed, csrf); rec.Code != http.StatusCreated {
		t.Fatalf("placed: %d %s", rec.Code, rec.Body)
	}
	if rec := h.do(t, http.MethodPost, "/api/desktop/windows", windowBody("popout", "bbbbbbbbbbbbbbbb"), csrf); rec.Code != http.StatusCreated {
		t.Fatalf("unplaced: %d %s", rec.Code, rec.Body)
	}
	rec := h.do(t, http.MethodGet, "/api/desktop/windows", "", nil)
	want := `{"windows":[{"window":"abcdefghij012345","place":{"screen":1,"x":10,"y":20,"width":1000,"height":700}}]}`
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != want {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
}

func TestDesktopWindowRouteNeedsShell(t *testing.T) {
	t.Parallel()
	h := newDesktopHarness(t)
	h.d.setUp = true
	if rec := h.do(t, http.MethodPost, "/api/desktop/windows", windowBody("popout", "abcdefghij012345"), h.csrf(t)); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no shell: %d", rec.Code)
	}
}

func TestDesktopWindowRoutesNotOnServer(t *testing.T) {
	t.Parallel()
	h := newHarness(&fakeAuth{})
	for _, r := range []struct{ method, path string }{
		{http.MethodPost, "/api/desktop/windows"},
		{http.MethodGet, "/api/desktop/windows"},
		{http.MethodDelete, "/api/desktop/windows/abcdefghij012345"},
		{http.MethodPost, "/api/desktop/windows/main/handoff"},
		{http.MethodDelete, "/api/desktop/windows/main/handoff"},
	} {
		if rec := h.do(t, req{method: r.method, path: r.path, body: "{}"}); rec.Code != http.StatusNotFound {
			t.Errorf("%s %s on the server: %d", r.method, r.path, rec.Code)
		}
	}
}

func TestDesktopWindowClose(t *testing.T) {
	t.Parallel()
	h, sw := newWindowsHarness(t)
	csrf := h.csrf(t)
	if rec := h.do(t, http.MethodPost, "/api/desktop/windows", windowBody("popout", "abcdefghij012345"), csrf); rec.Code != http.StatusCreated {
		t.Fatal(rec.Code)
	}
	if rec := h.do(t, http.MethodDelete, "/api/desktop/windows/abcdefghij012345", "", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("close without csrf: %d", rec.Code)
	}
	for _, id := range []string{"main", "zzzzzzzzzzzzzzzz"} {
		if rec := h.do(t, http.MethodDelete, "/api/desktop/windows/"+id, "", csrf); rec.Code != http.StatusNotFound {
			t.Fatalf("close %s: %d", id, rec.Code)
		}
	}
	if rec := h.do(t, http.MethodDelete, "/api/desktop/windows/abcdefghij012345", "", csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("close: %d", rec.Code)
	}
	if _, closed := sw.snapshot(); len(closed) != 1 || closed[0] != "abcdefghij012345" {
		t.Fatalf("closed %q", closed)
	}
	if rec := h.do(t, http.MethodDelete, "/api/desktop/windows/abcdefghij012345", "", csrf); rec.Code != http.StatusNotFound {
		t.Fatalf("close twice: %d", rec.Code)
	}
}

func TestDesktopHandoff(t *testing.T) {
	t.Parallel()
	h, _ := newWindowsHarness(t)
	csrf := h.csrf(t)
	const win = "abcdefghij012345"
	path := "/api/desktop/windows/" + win + "/handoff"
	if rec := h.do(t, http.MethodPost, path, panesBody(1), csrf); rec.Code != http.StatusNotFound {
		t.Fatalf("handoff to a window that is not open: %d", rec.Code)
	}
	if rec := h.do(t, http.MethodPost, "/api/desktop/windows", windowBody("popout", win), csrf); rec.Code != http.StatusCreated {
		t.Fatal(rec.Code)
	}
	bad := []struct{ name, body string }{
		{"no panes", `{"panes":[]}`},
		{"too many", panesBody(maxHandoffPanes + 1)},
		{"short ticket", `{"panes":[` + paneJSON("abc") + `]}`},
		{"ticket with a dot", `{"panes":[` + paneJSON(strings.Repeat("A", 42)+".") + `]}`},
		{"extra field", `{"panes":[{"workspace":"w1","hostId":"h1","hostName":"web-1","environment":null,"endpointId":"e1","endpoint":"x","ticket":"` + testTicket + `","url":"x"}]}`},
		{"bad environment", `{"panes":[{"workspace":"w1","hostId":"h1","hostName":"web-1","environment":"dev","endpointId":"e1","endpoint":"x","ticket":"` + testTicket + `"}]}`},
		{"bad id", `{"panes":[{"workspace":"w/1","hostId":"h1","hostName":"web-1","environment":null,"endpointId":"e1","endpoint":"x","ticket":"` + testTicket + `"}]}`},
		{"no host name", `{"panes":[{"workspace":"w1","hostId":"h1","hostName":"","environment":null,"endpointId":"e1","endpoint":"x","ticket":"` + testTicket + `"}]}`},
	}
	for _, b := range bad {
		if rec := h.do(t, http.MethodPost, path, b.body, csrf); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", b.name, rec.Code)
		}
	}
	if rec := h.do(t, http.MethodPost, path, panesBody(2), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("give without csrf: %d", rec.Code)
	}
	if rec := h.do(t, http.MethodPost, path, panesBody(2), csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("give: %d %s", rec.Code, rec.Body)
	}
	if rec := h.do(t, http.MethodDelete, path, "", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("take without csrf: %d", rec.Code)
	}
	if rec := h.do(t, http.MethodDelete, "/api/desktop/windows/main/handoff", "", csrf); rec.Code != http.StatusNotFound {
		t.Fatalf("another window took them: %d", rec.Code)
	}
	rec := h.do(t, http.MethodDelete, path, "", csrf)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("take: %d %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	var got handoffBody
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Panes) != 2 || got.Panes[0].Ticket != testTicket ||
		got.Panes[0].HostName != "web-1" || *got.Panes[0].Environment != "prod" {
		t.Fatalf("took %s (%v)", rec.Body, err)
	}
	if rec := h.do(t, http.MethodDelete, path, "", csrf); rec.Code != http.StatusNotFound {
		t.Fatalf("taken twice: %d", rec.Code)
	}

	// At most 16 panes wait for one window.
	if rec := h.do(t, http.MethodPost, path, panesBody(maxHandoffPanes), csrf); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	if rec := h.do(t, http.MethodPost, path, panesBody(1), csrf); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("past the bound: %d", rec.Code)
	}

	// The main window is always a target.
	if rec := h.do(t, http.MethodPost, "/api/desktop/windows/main/handoff", panesBody(1), csrf); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	if rec := h.do(t, http.MethodDelete, "/api/desktop/windows/main/handoff", "", csrf); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
}

func TestHandoffs(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	hs := newHandoffs(clock)
	p := handoffPane{Workspace: "w", HostID: "h", HostName: "n", EndpointID: "e", Endpoint: "x", Ticket: testTicket}
	if !hs.give("a", "s1", []handoffPane{p}) || !hs.give("a", "s2", []handoffPane{p, p}) {
		t.Fatal("give")
	}
	// Only the session that gave them takes them.
	if got := hs.take("a", "s1"); len(got) != 1 {
		t.Fatalf("s1 took %d", len(got))
	}
	if got := hs.take("a", "s1"); len(got) != 0 {
		t.Fatalf("s1 took %d again", len(got))
	}
	// 30 s later they are gone.
	mu.Lock()
	now = now.Add(handoffTTL)
	mu.Unlock()
	if got := hs.take("a", "s2"); len(got) != 0 {
		t.Fatalf("expired handoff taken: %d", len(got))
	}
	if !hs.give("b", "s1", []handoffPane{p}) {
		t.Fatal("give")
	}
	hs.clear()
	if got := hs.take("b", "s1"); len(got) != 0 {
		t.Fatal("clear left a handoff")
	}
}

// Lock closes every secondary window and drops the tickets moving
// between windows (T9.2c).
func TestDesktopLockClosesWindows(t *testing.T) {
	t.Parallel()
	h, sw := newWindowsHarness(t)
	csrf := h.csrf(t)
	for _, id := range []string{"aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"} {
		if rec := h.do(t, http.MethodPost, "/api/desktop/windows", windowBody("popout", id), csrf); rec.Code != http.StatusCreated {
			t.Fatal(rec.Code)
		}
	}
	if rec := h.do(t, http.MethodPost, "/api/desktop/windows/main/handoff", panesBody(1), csrf); rec.Code != http.StatusNoContent {
		t.Fatal(rec.Code)
	}
	if rec := h.do(t, http.MethodPost, "/api/desktop/lock", "{}", csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("lock: %d", rec.Code)
	}
	if _, closed := sw.snapshot(); len(closed) != 2 {
		t.Fatalf("closed %q", closed)
	}
	if rec := h.do(t, http.MethodDelete, "/api/desktop/windows/main/handoff", "", csrf); rec.Code != http.StatusNotFound {
		t.Fatalf("a handoff outlived Lock: %d", rec.Code)
	}
	// The app goes on: a new window opens after Lock.
	if rec := h.do(t, http.MethodPost, "/api/desktop/windows", windowBody("popout", "cccccccccccccccc"), csrf); rec.Code != http.StatusCreated {
		t.Fatalf("after lock: %d", rec.Code)
	}
}
