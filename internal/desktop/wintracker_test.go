package desktop

import (
	"errors"
	"fmt"
	"sync"
	"testing"
)

type fakeWindow struct {
	mu      sync.Mutex
	closed  int
	onClose func()
}

func (f *fakeWindow) Close() {
	f.mu.Lock()
	f.closed++
	f.mu.Unlock()
	if f.onClose != nil {
		f.onClose()
	}
}

func (f *fakeWindow) closes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

type fakeShell struct {
	mu   sync.Mutex
	urls []string
	wins map[string]*fakeWindow
	err  error
	// during, when set, runs while a window opens.
	during func()
	// closeEarly reports each window closed before it is returned.
	closeEarly bool
}

func (s *fakeShell) open() OpenWindowFunc {
	return func(id, url string, closed func()) (Window, error) {
		if s.during != nil {
			s.during()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.err != nil {
			return nil, s.err
		}
		s.urls = append(s.urls, url)
		f := &fakeWindow{}
		// A shell window reports its own close, as cmd/desktop's does.
		f.onClose = closed
		if s.wins == nil {
			s.wins = map[string]*fakeWindow{}
		}
		s.wins[id] = f
		if s.closeEarly {
			closed()
		}
		return f, nil
	}
}

func newFakeWindows() (*Windows, *fakeShell) {
	s := &fakeShell{}
	return NewWindows(s.open()), s
}

func winID(i int) string { return fmt.Sprintf("w%015d", i) }

func TestWindowURL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		view, id, want string
		err            error
	}{
		{"popout", "abcdefghij012345", "/popout?w=abcdefghij012345", nil},
		{"Popout", "abcdefghij012345", "", ErrBadView},
		{"", "abcdefghij012345", "", ErrBadView},
		{"https://example.com", "abcdefghij012345", "", ErrBadView},
		{"../admin", "abcdefghij012345", "", ErrBadView},
		{"popout", "", "", ErrBadWindowID},
		{"popout", "ABCDEFGHIJ012345", "", ErrBadWindowID},
		{"popout", "abcdefghij01234", "", ErrBadWindowID},
		{"popout", "abcdefghij0123456", "", ErrBadWindowID},
		{"popout", "abcdefghij01234&", "", ErrBadWindowID},
		{"popout", "abcdefghij01234\n", "", ErrBadWindowID},
		{"popout", MainWindowID, "", ErrBadWindowID},
	} {
		got, err := WindowURL(tc.view, tc.id)
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("WindowURL(%q, %q) = %q, %v; want %q, %v", tc.view, tc.id, got, err, tc.want, tc.err)
		}
	}
}

func TestWindowsCap(t *testing.T) {
	t.Parallel()
	w, s := newFakeWindows()
	for i := range MaxWindows - 1 {
		if err := w.Open(ViewPopout, winID(i)); err != nil {
			t.Fatalf("window %d: %v", i, err)
		}
	}
	if err := w.Open(ViewPopout, winID(99)); !errors.Is(err, ErrTooManyWindows) {
		t.Fatalf("past the cap: %v", err)
	}
	if err := w.Open(ViewPopout, winID(0)); !errors.Is(err, ErrWindowExists) {
		t.Fatalf("same ID: %v", err)
	}
	if err := w.Open("admin", winID(98)); !errors.Is(err, ErrBadView) {
		t.Fatalf("bad view: %v", err)
	}
	if s.urls[0] != "/popout?w="+winID(0) {
		t.Fatalf("url %q", s.urls[0])
	}
	// The user closes one: its slot is free again.
	s.wins[winID(3)].Close()
	if w.Has(winID(3)) || w.Count() != MaxWindows-2 {
		t.Fatalf("closed window still counted: %d", w.Count())
	}
	if err := w.Open(ViewPopout, winID(99)); err != nil {
		t.Fatalf("after a close: %v", err)
	}
}

func TestWindowsOpenError(t *testing.T) {
	t.Parallel()
	w, s := newFakeWindows()
	s.err = errors.New("no webview")
	if err := w.Open(ViewPopout, winID(1)); err == nil || w.Count() != 0 {
		t.Fatalf("failed open: %v, %d held", err, w.Count())
	}
}

func TestWindowsClose(t *testing.T) {
	t.Parallel()
	w, s := newFakeWindows()
	for i := range 3 {
		if err := w.Open(ViewPopout, winID(i)); err != nil {
			t.Fatal(err)
		}
	}
	if !w.Close(winID(1)) || w.Close(winID(1)) || w.Close(MainWindowID) || w.Close(winID(7)) {
		t.Fatal("Close")
	}
	if s.wins[winID(1)].closes() != 1 {
		t.Fatal("window not closed once")
	}
	w.CloseAll()
	if w.Count() != 0 || s.wins[winID(0)].closes() != 1 || s.wins[winID(2)].closes() != 1 {
		t.Fatal("CloseAll left windows")
	}
	// Lock closes windows but the app goes on: new ones open.
	if err := w.Open(ViewPopout, winID(4)); err != nil {
		t.Fatal(err)
	}
	w.Shutdown()
	if w.Count() != 0 || s.wins[winID(4)].closes() != 1 {
		t.Fatal("Shutdown left windows")
	}
	if err := w.Open(ViewPopout, winID(5)); !errors.Is(err, ErrWindowsClosed) {
		t.Fatalf("after Shutdown: %v", err)
	}
}

// A window still opening when Lock closes the others closes too.
func TestWindowsCloseAllWhileOpening(t *testing.T) {
	t.Parallel()
	w, s := newFakeWindows()
	s.during = func() { w.CloseAll() }
	if err := w.Open(ViewPopout, winID(1)); !errors.Is(err, ErrWindowsClosed) {
		t.Fatalf("open during CloseAll: %v", err)
	}
	if w.Count() != 0 || s.wins[winID(1)].closes() != 1 {
		t.Fatal("window opened during CloseAll stays")
	}
}

// Review L1: a slot CloseAll dropped and another Open of the same ID took
// never receives the first Open's window, which would escape Lock and the cap.
func TestWindowsReusedIDWhileOpening(t *testing.T) {
	t.Parallel()
	w, s := newFakeWindows()
	first := true
	s.during = func() {
		if !first {
			return
		}
		first = false
		w.CloseAll()
		if err := w.Open(ViewPopout, winID(1)); err != nil {
			t.Errorf("second open: %v", err)
		}
	}
	if err := w.Open(ViewPopout, winID(1)); !errors.Is(err, ErrWindowsClosed) {
		t.Fatalf("first open: %v", err)
	}
	if w.Count() != 1 || !w.Has(winID(1)) {
		t.Fatalf("held %d", w.Count())
	}
	w.CloseAll()
	if w.Count() != 0 {
		t.Fatal("a window escaped CloseAll")
	}
}

// Review L2: a window that closes before Open stores it frees its slot.
func TestWindowsClosedWhileOpening(t *testing.T) {
	t.Parallel()
	w, s := newFakeWindows()
	s.closeEarly = true
	if err := w.Open(ViewPopout, winID(1)); !errors.Is(err, ErrWindowsClosed) {
		t.Fatalf("open: %v", err)
	}
	if w.Count() != 0 || w.Has(winID(1)) {
		t.Fatal("a dead window keeps its slot")
	}
}

func TestWindowsConcurrent(t *testing.T) {
	t.Parallel()
	w, _ := newFakeWindows()
	var wg sync.WaitGroup
	var mu sync.Mutex
	opened := 0
	for i := range 40 {
		wg.Go(func() {
			if w.Open(ViewPopout, winID(i)) == nil {
				mu.Lock()
				opened++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if opened != MaxWindows-1 || w.Count() != MaxWindows-1 {
		t.Fatalf("opened %d, held %d", opened, w.Count())
	}
}

func TestNextScreen(t *testing.T) {
	t.Parallel()
	left := Rect{X: -1920, Y: 0, Width: 1920, Height: 1080}
	primary := Rect{X: 0, Y: 0, Width: 2560, Height: 1440}
	right := Rect{X: 2560, Y: 0, Width: 1920, Height: 1080}
	farRight := Rect{X: 4480, Y: 0, Width: 1920, Height: 1080}
	above := Rect{X: 0, Y: -1080, Width: 1920, Height: 1080}
	onPrimary := Rect{X: 100, Y: 100, Width: 1280, Height: 800}
	onRight := Rect{X: 2700, Y: 100, Width: 1280, Height: 800}
	for _, tc := range []struct {
		name    string
		main    Rect
		screens []Rect
		want    int
	}{
		{"none", onPrimary, nil, -1},
		{"one", onPrimary, []Rect{primary}, 0},
		{"right", onPrimary, []Rect{primary, right}, 1},
		{"nearest right", onPrimary, []Rect{farRight, primary, right}, 2},
		{"left when none right", onRight, []Rect{left, primary, right}, 1},
		{"left only", onPrimary, []Rect{left, primary}, 0},
		{"above", onPrimary, []Rect{above, primary}, 0},
		{"main off every screen", Rect{X: 9000, Y: 9000, Width: 10, Height: 10}, []Rect{primary, right}, 1},
	} {
		if got := NextScreen(tc.main, tc.screens); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}
