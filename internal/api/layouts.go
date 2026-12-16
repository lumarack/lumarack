package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/lumarack/lumarack/internal/core/prefs"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Layouts is what the HTTP layer needs from the preferences store for
// saved window layouts (T9.2d). Every method takes the user from the
// session: a user reaches only their own layouts in a workspace they are
// a member of (T12).
type Layouts interface {
	Layouts(ctx context.Context, userID, workspaceID string) ([]prefs.Layout, error)
	Layout(ctx context.Context, userID, workspaceID, id string) (prefs.Layout, error)
	CreateLayout(ctx context.Context, userID, workspaceID string, c prefs.LayoutChange) (prefs.Layout, error)
	UpdateLayout(ctx context.Context, userID, workspaceID, id string, c prefs.LayoutChange) (prefs.Layout, error)
	DeleteLayout(ctx context.Context, userID, workspaceID, id string) error
}

// maxLayoutBody bounds a layout request: the document, its name and the
// mark, with room for JSON escapes.
const maxLayoutBody = prefs.MaxLayoutBytes + 4<<10

// layoutHandlers serves the user's saved layouts. Every route needs only
// view: a viewer may save how their screens look, though their panes can
// never connect (T9.2 Decision 5). Changes are not audited (Decision 6),
// and no layout content is logged.
type layoutHandlers struct {
	layouts Layouts
	logger  *slog.Logger
}

func (h *layoutHandlers) register(rt *router) {
	// Saved layouts are the caller's own (T10.1b2c): scoped members keep
	// theirs; a layout grants no host access.
	rt.handle("GET /api/workspaces/{workspace}/layouts", workspace(rbac.PermView).scopedOwn(), h.list)
	rt.handle("POST /api/workspaces/{workspace}/layouts", workspace(rbac.PermView).scopedOwn(), h.create)
	rt.handle("GET /api/workspaces/{workspace}/layouts/{layout}", workspace(rbac.PermView).scopedOwn(), h.get)
	rt.handle("PATCH /api/workspaces/{workspace}/layouts/{layout}", workspace(rbac.PermView).scopedOwn(), h.update)
	rt.handle("DELETE /api/workspaces/{workspace}/layouts/{layout}", workspace(rbac.PermView).scopedOwn(), h.remove)
}

// layoutSummaryJSON is a layout in the list, without its document.
type layoutSummaryJSON struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	OpenAtStart bool   `json:"openAtStart"`
	UpdatedAt   string `json:"updatedAt"`
}

func summary(l prefs.Layout) layoutSummaryJSON {
	return layoutSummaryJSON{ID: l.ID, Name: l.Name, OpenAtStart: l.OpenAtStart, UpdatedAt: l.UpdatedAt}
}

// layoutBody is a new layout, or a layout's changed fields.
type layoutBody struct {
	Name        *string         `json:"name"`
	Layout      json.RawMessage `json:"layout"`
	OpenAtStart *bool           `json:"openAtStart"`
}

// change parses the body's document strictly; false after answering 400.
func (b layoutBody) change(w http.ResponseWriter) (prefs.LayoutChange, bool) {
	c := prefs.LayoutChange{Name: b.Name, OpenAtStart: b.OpenAtStart}
	if b.Layout != nil {
		d, err := prefs.ParseDocument(b.Layout)
		if err != nil {
			writeError(w, http.StatusBadRequest, "The layout is not valid.")
			return c, false
		}
		c.Doc = &d
	}
	return c, true
}

func (h *layoutHandlers) ready(w http.ResponseWriter) bool {
	if h.layouts == nil {
		writeError(w, http.StatusInternalServerError, "Saved layouts are not available.")
		return false
	}
	return true
}

// layoutID returns the path's layout ID, or answers 404 for anything that
// cannot be one.
func layoutID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("layout")
	if !prefs.ValidLayoutID(id) {
		writeError(w, http.StatusNotFound, "No such layout.")
		return "", false
	}
	return id, true
}

func (h *layoutHandlers) list(w http.ResponseWriter, r *http.Request) {
	if !h.ready(w) {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	all, err := h.layouts.Layouts(r.Context(), actor(r), ws)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := make([]layoutSummaryJSON, len(all))
	for i, l := range all {
		out[i] = summary(l)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"layouts": out})
}

func (h *layoutHandlers) get(w http.ResponseWriter, r *http.Request) {
	id, ok := layoutID(w, r)
	if !ok || !h.ready(w) {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	l, err := h.layouts.Layout(r.Context(), actor(r), ws, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, l)
}

func (h *layoutHandlers) create(w http.ResponseWriter, r *http.Request) {
	if !h.ready(w) {
		return
	}
	var body layoutBody
	if !decodeJSONMax(w, r, &body, maxLayoutBody) {
		return
	}
	if body.Name == nil || body.Layout == nil {
		writeError(w, http.StatusBadRequest, "Send a name and a layout.")
		return
	}
	c, ok := body.change(w)
	if !ok {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	l, err := h.layouts.CreateLayout(r.Context(), actor(r), ws, c)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, summary(l))
}

func (h *layoutHandlers) update(w http.ResponseWriter, r *http.Request) {
	id, ok := layoutID(w, r)
	if !ok || !h.ready(w) {
		return
	}
	var body layoutBody
	if !decodeJSONMax(w, r, &body, maxLayoutBody) {
		return
	}
	c, ok := body.change(w)
	if !ok {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	l, err := h.layouts.UpdateLayout(r.Context(), actor(r), ws, id, c)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, summary(l))
}

func (h *layoutHandlers) remove(w http.ResponseWriter, r *http.Request) {
	id, ok := layoutID(w, r)
	if !ok || !h.ready(w) {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	if err := h.layouts.DeleteLayout(r.Context(), actor(r), ws, id); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// fail maps a preferences error to a status and a constant message. The
// log line carries the error, which names a key or field, never a value.
func (h *layoutHandlers) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, prefs.ErrNotFound):
		writeError(w, http.StatusNotFound, "No such layout.")
	case errors.Is(err, prefs.ErrInvalid):
		writeError(w, http.StatusBadRequest, "Give the layout a name of 1 to "+strconv.Itoa(prefs.MaxNameRunes)+
			" characters, and a valid layout.")
	case errors.Is(err, prefs.ErrNameTaken):
		writeError(w, http.StatusConflict, "You have a layout of that name. Choose another name.")
	case errors.Is(err, prefs.ErrTooMany):
		writeError(w, http.StatusConflict, "You have "+strconv.Itoa(prefs.MaxLayouts)+
			" layouts in this workspace. Delete one, then save again.")
	default:
		h.logger.Error("serving layouts", "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
	}
}
