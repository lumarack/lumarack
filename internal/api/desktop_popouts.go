package api

import (
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/desktop"
)

// The desktop's secondary windows (T9.2 Decision 4, T9.2c). The page
// cannot call Wails and never calls window.open on the desktop, so it asks
// Go for a window here. The windows are not opener and child, so a
// terminal's reattach ticket (T71) moves through an in-process handoff: the
// source window gives the tickets for one target window, and that window
// takes them once. Every route is in process only (the loopback listener
// answers nothing but ticketed upgrades), behind the session, the exact
// Origin and the CSRF token.

// DesktopWindows opens and closes the desktop's secondary windows
// (desktop.Windows).
type DesktopWindows interface {
	Open(view, id string, place *desktop.Placement) error
	Placements() map[string]desktop.Placement
	Close(id string) bool
	Has(id string) bool
	IsTeam(id string) bool
	HasTeam() bool
	Owns(id string) bool
	CloseAll()
}

const (
	// handoffTTL is how long a handoff waits to be taken; the tickets in
	// it last no longer.
	handoffTTL = 30 * time.Second
	// maxHandoffPanes bounds the panes waiting for one window: a window
	// holds at most 16 terminals, the per-user cap.
	maxHandoffPanes = 16
	// maxHandoffBody bounds a handoff request.
	maxHandoffBody = 16 << 10
)

var (
	handoffIDPattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	handoffTicketPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// handoffPane is one moving terminal: where it connects, for the target
// window's pane, and its reattach ticket. The server only relays it; the
// attach route checks the ticket against the path (T9.2a).
type handoffPane struct {
	Workspace   string  `json:"workspace"`
	HostID      string  `json:"hostId"`
	HostName    string  `json:"hostName"`
	Environment *string `json:"environment"`
	EndpointID  string  `json:"endpointId"`
	Endpoint    string  `json:"endpoint"`
	Ticket      string  `json:"ticket"`
}

func (p handoffPane) valid() bool {
	if !handoffIDPattern.MatchString(p.Workspace) || !handoffIDPattern.MatchString(p.HostID) ||
		!handoffIDPattern.MatchString(p.EndpointID) || !handoffTicketPattern.MatchString(p.Ticket) {
		return false
	}
	if p.HostName == "" || len(p.HostName) > 255 || p.Endpoint == "" || len(p.Endpoint) > 300 {
		return false
	}
	if p.Environment != nil {
		switch *p.Environment {
		case "prod", "staging", "lab":
		default:
			return false
		}
	}
	return true
}

type handoffBody struct {
	Panes []handoffPane `json:"panes"`
}

type handoffEntry struct {
	pane    handoffPane
	session string
	expires time.Time
}

// handoffs hold the panes given to each window until it takes them, at
// most 30 s and maxHandoffPanes per window.
type handoffs struct {
	mu      sync.Mutex
	now     func() time.Time
	pending map[string][]handoffEntry
}

func newHandoffs(now func() time.Time) *handoffs {
	return &handoffs{now: now, pending: map[string][]handoffEntry{}}
}

// prune drops expired entries; t.mu is held.
func (t *handoffs) prune(now time.Time) {
	for id, es := range t.pending {
		kept := es[:0]
		for _, e := range es {
			if now.Before(e.expires) {
				kept = append(kept, e)
			}
		}
		if len(kept) == 0 {
			delete(t.pending, id)
		} else {
			t.pending[id] = kept
		}
	}
}

// give adds panes for window id under session; false when that would pass
// maxHandoffPanes.
func (t *handoffs) give(id, session string, panes []handoffPane) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	t.prune(now)
	if len(t.pending[id])+len(panes) > maxHandoffPanes {
		return false
	}
	for _, p := range panes {
		t.pending[id] = append(t.pending[id], handoffEntry{pane: p, session: session, expires: now.Add(handoffTTL)})
	}
	return true
}

// take removes and returns the panes given to window id under session.
func (t *handoffs) take(id, session string) []handoffPane {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(t.now())
	var out []handoffPane
	var kept []handoffEntry
	for _, e := range t.pending[id] {
		if e.session == session {
			out = append(out, e.pane)
		} else {
			kept = append(kept, e)
		}
	}
	if len(kept) == 0 {
		delete(t.pending, id)
	} else {
		t.pending[id] = kept
	}
	return out
}

// clear drops every handoff (lock).
func (t *handoffs) clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	clear(t.pending)
}

type desktopWindowHandlers struct {
	windows  DesktopWindows
	handoffs *handoffs
	logger   *slog.Logger
}

func (h *desktopWindowHandlers) register(rt *router) {
	rt.handle("GET /api/desktop/windows", authenticated(), h.list)
	rt.handle("POST /api/desktop/windows", authenticated(), h.open)
	rt.handle("DELETE /api/desktop/windows/{window}", authenticated(), h.close)
	rt.handle("POST /api/desktop/windows/{window}/handoff", authenticated(), h.give)
	// Taking uses the handoff up, so it is a write: CSRF applies.
	rt.handle("DELETE /api/desktop/windows/{window}/handoff", authenticated(), h.take)
}

type desktopWindowBody struct {
	View   string `json:"view"`
	Window string `json:"window"`
	// Place is a saved layout's placement (T9.2d); the shell clamps it to
	// the screens. Absent, the window opens beside the main window.
	Place *desktop.Placement `json:"place"`
}

type windowPlacementJSON struct {
	Window string            `json:"window"`
	Place  desktop.Placement `json:"place"`
}

// list answers where each secondary window is, for saving a layout
// (T9.2d): window IDs and geometry only.
func (h *desktopWindowHandlers) list(w http.ResponseWriter, _ *http.Request) {
	out := []windowPlacementJSON{}
	if h.windows != nil {
		for id, p := range h.windows.Placements() {
			out = append(out, windowPlacementJSON{Window: id, Place: p})
		}
	}
	slices.SortFunc(out, func(a, b windowPlacementJSON) int { return strings.Compare(a.Window, b.Window) })
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"windows": out})
}

// open asks the shell for a window of a listed view under the page's
// window ID; the shell builds its URL (desktop.WindowURL).
func (h *desktopWindowHandlers) open(w http.ResponseWriter, r *http.Request) {
	var body desktopWindowBody
	if !decodeJSONMax(w, r, &body, 1<<10) {
		return
	}
	if body.Place != nil && !body.Place.Valid() {
		writeError(w, http.StatusBadRequest, "That is not a window placement.")
		return
	}
	if h.windows == nil {
		writeError(w, http.StatusServiceUnavailable, "New windows are not available.")
		return
	}
	// A team server's window opens through its own route only.
	if body.View != desktop.ViewPopout {
		writeError(w, http.StatusBadRequest, "That is not a window this app opens.")
		return
	}
	switch err := h.windows.Open(body.View, body.Window, body.Place); {
	case err == nil:
		w.WriteHeader(http.StatusCreated)
	case errors.Is(err, desktop.ErrBadView), errors.Is(err, desktop.ErrBadWindowID):
		writeError(w, http.StatusBadRequest, "That is not a window this app opens.")
	case errors.Is(err, desktop.ErrWindowExists):
		writeError(w, http.StatusConflict, "That window is already open.")
	case errors.Is(err, desktop.ErrTooManyWindows):
		writeError(w, http.StatusTooManyRequests,
			"Lumarack has "+strconv.Itoa(desktop.MaxWindows)+" windows open. Close one, then try again.")
	case errors.Is(err, desktop.ErrWindowsClosed):
		writeError(w, http.StatusConflict, "The window was closed.")
	default:
		h.logger.Error("opening a window", "err", err)
		writeError(w, http.StatusInternalServerError, "The window could not be opened.")
	}
}

// close closes a secondary window (its own "Close window"). The main
// window is not one: closing it is the user's, and ends the app.
func (h *desktopWindowHandlers) close(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("window")
	if h.windows == nil || !desktop.WindowIDPattern.MatchString(id) || !h.windows.Close(id) {
		writeError(w, http.StatusNotFound, "That window is not open.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// target reports whether id names a window that can be handed panes: an
// open secondary window, or the main window.
func (h *desktopWindowHandlers) target(id string) bool {
	if id == desktop.MainWindowID {
		return true
	}
	return h.windows != nil && desktop.WindowIDPattern.MatchString(id) && h.windows.Has(id)
}

// give holds moving terminals' tickets for one window.
func (h *desktopWindowHandlers) give(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("window")
	if !h.target(id) {
		writeError(w, http.StatusNotFound, "That window is not open.")
		return
	}
	var body handoffBody
	if !decodeJSONMax(w, r, &body, maxHandoffBody) {
		return
	}
	if len(body.Panes) == 0 || len(body.Panes) > maxHandoffPanes {
		writeError(w, http.StatusBadRequest, "Send 1 to 16 panes.")
		return
	}
	for _, p := range body.Panes {
		if !p.valid() {
			writeError(w, http.StatusBadRequest, "A pane is not valid.")
			return
		}
	}
	live, _ := liveFrom(r.Context())
	if !h.handoffs.give(id, live.key, body.Panes) {
		writeError(w, http.StatusTooManyRequests, "Too many terminals are moving to that window. Wait and try again.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// take hands a window the panes waiting for it, once. With none waiting
// it answers 404, and the window asks again shortly.
func (h *desktopWindowHandlers) take(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("window")
	if !h.target(id) {
		writeError(w, http.StatusNotFound, "That window is not open.")
		return
	}
	live, _ := liveFrom(r.Context())
	panes := h.handoffs.take(id, live.key)
	if len(panes) == 0 {
		writeError(w, http.StatusNotFound, "Nothing is moving to this window.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, handoffBody{Panes: panes})
}
