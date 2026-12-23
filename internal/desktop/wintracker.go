package desktop

import (
	"errors"
	"net/url"
	"regexp"
	"sync"
)

// The desktop's secondary windows (T9.2c). The page cannot call Wails, so
// it asks for a window through POST /api/desktop/windows; the API calls
// Windows.Open, which checks the request, builds the in-process URL
// itself and asks the shell (cmd/desktop) for a window from the same
// constructor as the main window. Nothing from the request but the view
// name, from a fixed list, and the window ID, from a fixed pattern,
// reaches the URL.

// MaxWindows bounds the app's windows, the main window included.
const MaxWindows = 8

// ViewPopout is the pop-out view: /popout?w=<id>, a window holding
// terminals moved out of another window (T9.2b, T9.2c).
const ViewPopout = "popout"

// ViewTeam is a team server's window: /?team=<server id>, the app's own
// pages working on that server (R0.12, T141).
const ViewTeam = "team"

// MainWindowID names the main window as a handoff target. It never
// matches WindowIDPattern, so no secondary window can take its name.
const MainWindowID = "main"

// WindowIDPattern is a secondary window's ID: chosen by the page that asks
// for it (crypto.getRandomValues), checked here.
var WindowIDPattern = regexp.MustCompile(`^[a-z0-9]{16}$`)

// Window errors.
var (
	// ErrBadView is returned for a view that is not on the list.
	ErrBadView = errors.New("not a window view")
	// ErrBadWindowID is returned for an ID that does not match
	// WindowIDPattern.
	ErrBadWindowID = errors.New("not a window ID")
	// ErrTooManyWindows is returned when MaxWindows are open.
	ErrTooManyWindows = errors.New("too many windows are open")
	// ErrWindowExists is returned for an ID already in use.
	ErrWindowExists = errors.New("a window with this ID is open")
	// ErrWindowsClosed is returned once the app is closing.
	ErrWindowsClosed = errors.New("the app is closing")
)

// viewPaths maps each view to its page.
var viewPaths = map[string]string{ViewPopout: "/popout", ViewTeam: "/"}

// WindowURL is the in-process URL of view for the window id: a path and a
// query the shell resolves against the app's own origin, never anything
// the request chose.
func WindowURL(view, id string) (string, error) {
	path, ok := viewPaths[view]
	if !ok {
		return "", ErrBadView
	}
	if !WindowIDPattern.MatchString(id) {
		return "", ErrBadWindowID
	}
	key := "w"
	if view == ViewTeam {
		key = "team"
	}
	return path + "?" + url.Values{key: {id}}.Encode(), nil
}

// Window is a secondary window the shell opened.
type Window interface {
	// Close closes the window. The shell then calls its closed function.
	Close()
	// Placement is where the window is now (saved layouts, T9.2d); false
	// when the shell cannot tell.
	Placement() (Placement, bool)
}

// OpenWindowFunc opens a secondary window named id at the in-process url,
// at place when it is set (clamped to the screens, see Place) and beside
// the main window otherwise. The shell calls closed once the window has
// closed, however that happened; it is bound to this window's slot, never
// to the ID alone.
type OpenWindowFunc func(id, url string, place *Placement, closed func()) (Window, error)

// Windows tracks the secondary windows: at most MaxWindows-1 beside the
// main window, each under its own ID. Its methods are safe for concurrent
// use. The shell's window calls (open, close) run without the lock held,
// since a closing window calls Closed from the UI thread.
type Windows struct {
	open OpenWindowFunc

	mu   sync.Mutex
	wins map[string]*slot
	// team holds every ID that ever named a team window: a window still
	// closing stays one.
	team map[string]bool
	done bool
}

// slot is one window's place under its ID. Open keeps the window only in
// the slot it reserved, so a slot dropped by CloseAll and taken again by
// another Open never holds a window that no map can reach.
type slot struct {
	win    Window // nil while opening
	closed bool   // the window closed while it opened
}

// NewWindows returns a tracker that opens windows with open.
func NewWindows(open OpenWindowFunc) *Windows {
	return &Windows{open: open, wins: map[string]*slot{}, team: map[string]bool{}}
}

// Open opens a window of view under id, at place when it is set (a
// restored layout, T9.2d).
func (w *Windows) Open(view, id string, place *Placement) error {
	u, err := WindowURL(view, id)
	if err != nil {
		return err
	}
	w.mu.Lock()
	switch _, taken := w.wins[id]; {
	case w.done:
		w.mu.Unlock()
		return ErrWindowsClosed
	case taken, view != ViewTeam && w.team[id]:
		w.mu.Unlock()
		return ErrWindowExists
	case len(w.wins) >= MaxWindows-1:
		w.mu.Unlock()
		return ErrTooManyWindows
	}
	if view == ViewTeam {
		w.team[id] = true
	}
	sl := &slot{} // held while the shell opens it
	w.wins[id] = sl
	w.mu.Unlock()

	win, err := w.open(id, u, place, func() { w.closed(id, sl) })
	w.mu.Lock()
	if err != nil || win == nil {
		if w.wins[id] == sl {
			delete(w.wins, id)
		}
		w.mu.Unlock()
		if err == nil {
			err = errors.New("no window")
		}
		return err
	}
	if w.wins[id] == sl && !w.done && !sl.closed {
		sl.win = win
		w.mu.Unlock()
		return nil
	}
	// CloseAll or Shutdown ran while it opened, or the window closed
	// already: it closes too, and its slot goes.
	if w.wins[id] == sl {
		delete(w.wins, id)
	}
	w.mu.Unlock()
	win.Close()
	return ErrWindowsClosed
}

// IsTeam reports whether the window named id is a team server's.
func (w *Windows) IsTeam(id string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.team[id]
}

// HasTeam reports whether a team server's window has been opened since the
// app started. From then on a request must name the window it comes from.
func (w *Windows) HasTeam() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.team) > 0
}

// Owns reports whether id names a secondary window of this app's own, one
// still opening included.
func (w *Windows) Owns(id string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, ok := w.wins[id]
	return ok && !w.team[id]
}

// Has reports whether a secondary window of this app's own, which may take
// terminals, is open under id.
func (w *Windows) Has(id string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	sl, ok := w.wins[id]
	return ok && sl.win != nil && !w.team[id]
}

// Placements reports where each open secondary window is, by ID. The
// shell is asked without the lock held.
func (w *Windows) Placements() map[string]Placement {
	w.mu.Lock()
	wins := make(map[string]Window, len(w.wins))
	for id, sl := range w.wins {
		if sl.win != nil && !w.team[id] {
			wins[id] = sl.win
		}
	}
	w.mu.Unlock()
	out := make(map[string]Placement, len(wins))
	for id, win := range wins {
		if p, ok := win.Placement(); ok {
			out[id] = p
		}
	}
	return out
}

// Count is the number of secondary windows, open or opening.
func (w *Windows) Count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.wins)
}

// closed forgets the slot sl of id once its window has closed. A window
// still opening marks its slot, and Open drops it.
func (w *Windows) closed(id string, sl *slot) {
	w.mu.Lock()
	defer w.mu.Unlock()
	sl.closed = true
	if w.wins[id] == sl && sl.win != nil {
		delete(w.wins, id)
	}
}

// Close closes the secondary window id and reports whether it was open.
func (w *Windows) Close(id string) bool {
	w.mu.Lock()
	sl, ok := w.wins[id]
	if !ok || sl.win == nil {
		w.mu.Unlock()
		return false
	}
	delete(w.wins, id)
	w.mu.Unlock()
	sl.win.Close()
	return true
}

// CloseAll closes every secondary window (desktop Lock). A window still
// opening is closed once it is open.
func (w *Windows) CloseAll() {
	w.mu.Lock()
	var wins []Window
	for id, sl := range w.wins {
		delete(w.wins, id)
		if sl.win != nil {
			wins = append(wins, sl.win)
		}
	}
	w.mu.Unlock()
	for _, win := range wins {
		win.Close()
	}
}

// Shutdown closes every secondary window and refuses new ones: the main
// window is closing, or the app exits.
func (w *Windows) Shutdown() {
	w.mu.Lock()
	w.done = true
	w.mu.Unlock()
	w.CloseAll()
}

// Rect is an area on the desktop, in the shell's screen coordinates.
type Rect struct{ X, Y, Width, Height int }

func (r Rect) contains(x, y int) bool {
	return x >= r.X && x < r.X+r.Width && y >= r.Y && y < r.Y+r.Height
}

// NextScreen is the index of the screen a new window opens on: the
// nearest screen to the right of the main window's screen, else the
// nearest to its left, else any other, else the main window's own. The
// main window's screen is the one holding its centre (the first screen
// when none does). It returns -1 without screens.
func NextScreen(main Rect, screens []Rect) int {
	if len(screens) == 0 {
		return -1
	}
	cx, cy := main.X+main.Width/2, main.Y+main.Height/2
	own := 0
	for i, s := range screens {
		if s.contains(cx, cy) {
			own = i
			break
		}
	}
	o := screens[own]
	right, left, other := -1, -1, -1
	for i, s := range screens {
		switch {
		case i == own:
		case s.X >= o.X+o.Width:
			if right < 0 || s.X < screens[right].X {
				right = i
			}
		case s.X+s.Width <= o.X:
			if left < 0 || s.X > screens[left].X {
				left = i
			}
		case other < 0:
			other = i
		}
	}
	for _, i := range []int{right, left, other} {
		if i >= 0 {
			return i
		}
	}
	return own
}

// Placement is a window's screen, by index in the shell's list, and its
// bounds relative to that screen's work area (T9.2d). A saved layout
// stores it; it is clamped to the screens there are when it is restored.
type Placement struct {
	Screen int `json:"screen"`
	X      int `json:"x"`
	Y      int `json:"y"`
	Width  int `json:"width"`
	Height int `json:"height"`
}

// Bounds on a placement the page sends; Place clamps it anyway.
const (
	maxPlacementScreen = 15
	maxPlacementCoord  = 100_000
)

// Valid reports whether p is within the bounds a saved layout allows.
func (p Placement) Valid() bool {
	in := func(v, lo, hi int) bool { return v >= lo && v <= hi }
	return in(p.Screen, 0, maxPlacementScreen) && in(p.X, -maxPlacementCoord, maxPlacementCoord) &&
		in(p.Y, -maxPlacementCoord, maxPlacementCoord) && in(p.Width, 1, maxPlacementCoord) &&
		in(p.Height, 1, maxPlacementCoord)
}

// PlacementOf is the placement of a window with bounds b among screens
// with work areas areas: the screen that holds its centre (the first
// when none does), and b relative to that work area. False without
// screens.
func PlacementOf(b Rect, areas []Rect) (Placement, bool) {
	if len(areas) == 0 {
		return Placement{}, false
	}
	i := 0
	for j, a := range areas {
		if a.contains(b.X+b.Width/2, b.Y+b.Height/2) {
			i = j
			break
		}
	}
	a := areas[i]
	return Placement{Screen: i, X: b.X - a.X, Y: b.Y - a.Y, Width: b.Width, Height: b.Height}, true
}

// Place is where a window saved at p opens among screens with work areas
// areas: the saved screen, or the first if it is gone, and bounds
// relative to its work area that fit inside it, no smaller than minW by
// minH unless the screen is. False without screens.
func Place(p Placement, areas []Rect, minW, minH int) (int, Rect, bool) {
	if len(areas) == 0 {
		return 0, Rect{}, false
	}
	i, a := 0, areas[0]
	if p.Screen > 0 && p.Screen < len(areas) {
		i, a = p.Screen, areas[p.Screen]
	}
	w := clamp(p.Width, min(minW, a.Width), a.Width)
	h := clamp(p.Height, min(minH, a.Height), a.Height)
	return i, Rect{X: clamp(p.X, 0, a.Width-w), Y: clamp(p.Y, 0, a.Height-h), Width: w, Height: h}, true
}

func clamp(v, lo, hi int) int { return max(lo, min(v, hi)) }
