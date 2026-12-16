package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/lumarack/lumarack/internal/core/macro"
	"github.com/lumarack/lumarack/internal/core/prefs"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Macros is what the HTTP layer needs from the macro store (T9.5a). Every
// method takes the user from the session and the workspace from the
// checked path (T12). The router checks the permission of each route
// through rbac.Authorize: view to read, connect to write one's own
// personal macros, manage_workspace to write shared ones (Decision 2).
type Macros interface {
	List(ctx context.Context, userID, workspaceID string) ([]macro.Macro, error)
	Revisions(ctx context.Context, workspaceID, macroID string) ([]macro.Revision, error)
	Create(ctx context.Context, actorID, workspaceID string, scope macro.Scope, c macro.Change) (macro.Macro, error)
	Update(ctx context.Context, actorID, workspaceID string, scope macro.Scope, macroID string, revision int, c macro.Change) (macro.Macro, error)
	Delete(ctx context.Context, actorID, workspaceID string, scope macro.Scope, macroID string) error
	Check(ctx context.Context, userID, workspaceID, macroID string, revision int) error
}

// MacroPrefs keeps each user's macro state in a workspace (T9.5 Decisions
// 5 and 7): last-sent revisions, shortcuts for shared macros and the
// button bar, in the T9.2d preferences store.
type MacroPrefs interface {
	MacroPrefs(ctx context.Context, userID, workspaceID string) (prefs.MacroPrefs, error)
	SetMacroPrefs(ctx context.Context, userID, workspaceID string, p prefs.MacroPrefs) error
}

const (
	// maxMacroBody bounds a macro request: a 4 KiB body and 32 KiB of
	// parameters, escaped.
	maxMacroBody = 96 << 10
	// maxMacroPrefsBody bounds a preferences request.
	maxMacroPrefsBody = 80 << 10
)

// macroIDPattern is the shape of a macro ID; anything else cannot exist.
var macroIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// macroHandlers serves macros and the user's macro preferences. No body
// or parameter value is logged.
type macroHandlers struct {
	macros Macros
	prefs  MacroPrefs
	logger *slog.Logger
}

func (h *macroHandlers) register(rt *router) {
	const base = "/api/workspaces/{workspace}/macros"
	view := workspace(rbac.PermView)
	connect := workspace(rbac.PermConnect)
	admin := workspace(rbac.PermManageWorkspace)
	// The list and prefs are the caller's own (personal macros, layout of
	// their panes) and the shared macros, which name no host: scoped
	// members read them (T10.1b2c). Writes stay workspace-wide.
	rt.handle("GET "+base, view.scopedOwn(), h.with(h.list))
	rt.handle("POST "+base+"/personal", connect, h.with(h.create(macro.Personal)))
	rt.handle("PATCH "+base+"/personal/{macro}", connect, h.with(h.update(macro.Personal)))
	rt.handle("DELETE "+base+"/personal/{macro}", connect, h.with(h.remove(macro.Personal)))
	rt.handle("POST "+base+"/shared", admin, h.with(h.create(macro.Shared)))
	rt.handle("PATCH "+base+"/shared/{macro}", admin, h.with(h.update(macro.Shared)))
	rt.handle("DELETE "+base+"/shared/{macro}", admin, h.with(h.remove(macro.Shared)))
	rt.handle("GET "+base+"/shared/{macro}/revisions", view.scopedOwn(), h.with(h.revisions))
	rt.handle("GET "+base+"-prefs", view.scopedOwn(), h.withPrefs(h.getPrefs))
	rt.handle("PUT "+base+"-prefs", view.scopedOwn(), h.withPrefs(h.putPrefs))
}

func (h *macroHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.macros == nil {
			writeError(w, http.StatusInternalServerError, "Macros are not available.")
			return
		}
		fn(w, r)
	}
}

func (h *macroHandlers) withPrefs(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.prefs == nil {
			writeError(w, http.StatusInternalServerError, "Macros are not available.")
			return
		}
		fn(w, r)
	}
}

// macroParamJSON is a parameter.
type macroParamJSON struct {
	Name        string   `json:"name"`
	Default     string   `json:"default"`
	Choices     []string `json:"choices"`
	Description string   `json:"description"`
}

// macroJSON is a macro as the client reads it.
type macroJSON struct {
	ID            string           `json:"id"`
	Scope         string           `json:"scope"`
	Name          string           `json:"name"`
	Body          string           `json:"body"`
	Params        []macroParamJSON `json:"params"`
	Shortcut      string           `json:"shortcut"`
	Revision      int              `json:"revision"`
	UpdatedBy     string           `json:"updatedBy"`
	UpdatedByName string           `json:"updatedByName"`
	UpdatedAt     string           `json:"updatedAt"`
}

func paramsJSON(ps []macro.Param) []macroParamJSON {
	out := make([]macroParamJSON, 0, len(ps))
	for _, p := range ps {
		c := p.Choices
		if c == nil {
			c = []string{}
		}
		out = append(out, macroParamJSON{Name: p.Name, Default: p.Default, Choices: c, Description: p.Description})
	}
	return out
}

func toMacroJSON(m macro.Macro) macroJSON {
	return macroJSON{ID: m.ID, Scope: string(m.Scope()), Name: m.Name, Body: m.Body, Params: paramsJSON(m.Params),
		Shortcut: m.Shortcut, Revision: m.Revision, UpdatedBy: m.UpdatedBy, UpdatedByName: m.UpdatedByName,
		UpdatedAt: m.UpdatedAt.UTC().Format(time.RFC3339)}
}

// macroBody is a new macro, or a macro's changed fields. Revision is the
// revision a change applies to.
type macroBody struct {
	Name     *string           `json:"name"`
	Body     *string           `json:"body"`
	Params   *[]macroParamJSON `json:"params"`
	Shortcut *string           `json:"shortcut"`
	Revision *int              `json:"revision"`
}

func (b macroBody) change() macro.Change {
	c := macro.Change{Name: b.Name, Body: b.Body, Shortcut: b.Shortcut}
	if b.Params != nil {
		ps := make([]macro.Param, 0, len(*b.Params))
		for _, p := range *b.Params {
			ps = append(ps, macro.Param{Name: p.Name, Default: p.Default, Choices: p.Choices, Description: p.Description})
		}
		c.Params = &ps
	}
	return c
}

// macroID returns the path's macro ID, or answers 404 for anything that
// cannot be one.
func macroID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("macro")
	if !macroIDPattern.MatchString(id) {
		writeError(w, http.StatusNotFound, "No such macro.")
		return "", false
	}
	return id, true
}

func (h *macroHandlers) list(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	all, err := h.macros.List(r.Context(), actor(r), ws)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := make([]macroJSON, 0, len(all))
	for _, m := range all {
		out = append(out, toMacroJSON(m))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"macros": out})
}

func (h *macroHandlers) create(scope macro.Scope) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body macroBody
		if !decodeJSONMax(w, r, &body, maxMacroBody) {
			return
		}
		if body.Name == nil || body.Body == nil {
			writeError(w, http.StatusBadRequest, "Send a name and a body.")
			return
		}
		ws, _ := workspaceFrom(r.Context())
		m, err := h.macros.Create(r.Context(), actor(r), ws, scope, body.change())
		if err != nil {
			h.fail(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, toMacroJSON(m))
	}
}

func (h *macroHandlers) update(scope macro.Scope) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := macroID(w, r)
		if !ok {
			return
		}
		var body macroBody
		if !decodeJSONMax(w, r, &body, maxMacroBody) {
			return
		}
		if body.Revision == nil {
			writeError(w, http.StatusBadRequest, "Send the revision the change applies to.")
			return
		}
		ws, _ := workspaceFrom(r.Context())
		m, err := h.macros.Update(r.Context(), actor(r), ws, scope, id, *body.Revision, body.change())
		if err != nil {
			h.fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, toMacroJSON(m))
	}
}

func (h *macroHandlers) remove(scope macro.Scope) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := macroID(w, r)
		if !ok {
			return
		}
		ws, _ := workspaceFrom(r.Context())
		if err := h.macros.Delete(r.Context(), actor(r), ws, scope, id); err != nil {
			h.fail(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// revisionJSON is a previous revision of a shared macro.
type revisionJSON struct {
	Revision      int              `json:"revision"`
	Name          string           `json:"name"`
	Body          string           `json:"body"`
	Params        []macroParamJSON `json:"params"`
	UpdatedBy     string           `json:"updatedBy"`
	UpdatedByName string           `json:"updatedByName"`
	UpdatedAt     string           `json:"updatedAt"`
}

func (h *macroHandlers) revisions(w http.ResponseWriter, r *http.Request) {
	id, ok := macroID(w, r)
	if !ok {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	revs, err := h.macros.Revisions(r.Context(), ws, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := make([]revisionJSON, 0, len(revs))
	for _, v := range revs {
		out = append(out, revisionJSON{Revision: v.Revision, Name: v.Name, Body: v.Body, Params: paramsJSON(v.Params),
			UpdatedBy: v.UpdatedBy, UpdatedByName: v.UpdatedByName, UpdatedAt: v.UpdatedAt.UTC().Format(time.RFC3339)})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"revisions": out})
}

func (h *macroHandlers) getPrefs(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	p, err := h.prefs.MacroPrefs(r.Context(), actor(r), ws)
	if err != nil {
		h.failPrefs(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, p)
}

func (h *macroHandlers) putPrefs(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if !decodeJSONMax(w, r, &raw, maxMacroPrefsBody) {
		return
	}
	p, err := prefs.ParseMacroPrefs(raw)
	if err != nil {
		h.failPrefs(w, err)
		return
	}
	ws, _ := workspaceFrom(r.Context())
	if err := h.prefs.SetMacroPrefs(r.Context(), actor(r), ws, p); err != nil {
		h.failPrefs(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// fail maps a macro error to a status and a constant message, with a code
// for the ones the client branches on. The log line carries the error,
// which names a field, never a value.
func (h *macroHandlers) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, macro.ErrNotFound):
		writeError(w, http.StatusNotFound, "No such macro.")
	case errors.Is(err, macro.ErrInvalid):
		writeCode(w, http.StatusBadRequest, "invalid", "The macro is not valid. Give it a name of 1 to "+
			strconv.Itoa(macro.MaxNameRunes)+" characters and a body of at most "+strconv.Itoa(macro.MaxBodyBytes)+
			" bytes in "+strconv.Itoa(macro.MaxLines)+" lines without control characters, and declare each {{parameter}} it uses.")
	case errors.Is(err, macro.ErrNameTaken):
		writeCode(w, http.StatusConflict, "name_taken", "A macro of that name exists. Choose another name.")
	case errors.Is(err, macro.ErrShortcutTaken):
		writeCode(w, http.StatusConflict, "shortcut_taken", "Another of your macros has that shortcut.")
	case errors.Is(err, macro.ErrTooMany):
		writeCode(w, http.StatusConflict, "too_many", "There are too many macros here ("+strconv.Itoa(macro.MaxPersonal)+
			" personal per user, "+strconv.Itoa(macro.MaxShared)+" shared). Delete one first.")
	case errors.Is(err, macro.ErrChanged):
		writeCode(w, http.StatusConflict, "macro_changed", "The macro was changed by someone else. Reload it and try again.")
	default:
		h.logger.Error("serving macros", "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
	}
	if errors.Is(err, macro.ErrNotAudited) {
		h.logger.Error("macro failure event not written")
	}
}

func (h *macroHandlers) failPrefs(w http.ResponseWriter, err error) {
	if errors.Is(err, prefs.ErrInvalid) {
		writeError(w, http.StatusBadRequest, "The macro preferences are not valid.")
		return
	}
	h.logger.Error("serving macro preferences", "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}

// macroRefJSON names the macro a command or line was expanded from (T9.5
// Decision 4).
type macroRefJSON struct {
	ID       string `json:"id"`
	Revision int    `json:"revision"`
}

// checkMacroRef checks that the user can see the macro at that revision.
// It answers the request and returns a constant refusal code when not
// (invalid_macro, macro_changed or error); "" means a nil ref or a fine one.
func checkMacroRef(w http.ResponseWriter, r *http.Request, macros Macros, logger *slog.Logger, ref *macroRefJSON) string {
	if ref == nil {
		return ""
	}
	if macros == nil {
		writeError(w, http.StatusInternalServerError, "Macros are not available.")
		return "error"
	}
	if !macroIDPattern.MatchString(ref.ID) || ref.Revision < 1 {
		writeCode(w, http.StatusBadRequest, "invalid_macro", "The macro reference is not valid.")
		return "invalid_macro"
	}
	ws, _ := workspaceFrom(r.Context())
	err := macros.Check(r.Context(), actor(r), ws, ref.ID, ref.Revision)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, macro.ErrNotFound):
		writeCode(w, http.StatusBadRequest, "invalid_macro", "No such macro.")
		return "invalid_macro"
	case errors.Is(err, macro.ErrChanged):
		writeCode(w, http.StatusConflict, "macro_changed", "The macro was changed since you opened it. Open it again to see the change.")
		return "macro_changed"
	default:
		logger.Error("checking a macro", "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
		return "error"
	}
}
