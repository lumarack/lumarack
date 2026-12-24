package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/lumarack/lumarack/internal/core/prefs"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// UserPrefs keeps each user's own settings and what they had open (R0.10).
// Every method takes the user from the session.
type UserPrefs interface {
	Settings(ctx context.Context, userID string) (prefs.Settings, error)
	SetSettings(ctx context.Context, userID string, s prefs.Settings) error
	ResetSettings(ctx context.Context, userID string) error
	LastSession(ctx context.Context, userID string) (prefs.LastSession, bool, error)
	SetLastSession(ctx context.Context, userID string, d prefs.LastSession) error
	ForgetLastSession(ctx context.Context, userID string) error
	HostList(ctx context.Context, userID, workspaceID string, k prefs.Key) ([]string, error)
	SetFavorite(ctx context.Context, userID, workspaceID, hostID string, on bool) error
	AddRecent(ctx context.Context, userID, workspaceID, hostID string) error
	ClearRecent(ctx context.Context, userID, workspaceID string) error
}

// Request bounds: the stored values' own caps.
const (
	maxSettingsBody    = 8 << 10
	maxLastSessionBody = 32 << 10
)

// userPrefHandlers serves the user's settings and last session. Both are
// personal view state, so the routes need only a session; changes are not
// audited, like layouts, and nothing is logged but field names.
type userPrefHandlers struct {
	prefs  UserPrefs
	hosts  Inventory
	logger *slog.Logger
}

func (h *userPrefHandlers) register(rt *router) {
	const settings, session = "/api/prefs/settings", "/api/prefs/last-session"
	rt.handle("GET "+settings, authenticated(), h.with(h.get))
	rt.handle("PUT "+settings, authenticated(), h.with(h.put))
	rt.handle("DELETE "+settings, authenticated(), h.with(h.reset))
	rt.handle("GET "+session, authenticated(), h.with(h.getSession))
	rt.handle("PUT "+session, authenticated(), h.with(h.putSession))
	rt.handle("DELETE "+session, authenticated(), h.with(h.forgetSession))
	// Favourite and recent hosts are the caller's own, in one workspace;
	// what they list is read through the caller's visible set.
	const ws = "/api/workspaces/{workspace}"
	own := workspace(rbac.PermView).scopedOwn()
	rt.handle("GET "+ws+"/favorites", own, h.with(h.favorites))
	rt.handle("PUT "+ws+"/favorites/{host}", own, h.with(h.setFavorite(true)))
	rt.handle("DELETE "+ws+"/favorites/{host}", own, h.with(h.setFavorite(false)))
	rt.handle("POST "+ws+"/recent", own, h.with(h.addRecent))
	rt.handle("DELETE "+ws+"/recent", own, h.with(h.clearRecent))
}

func (h *userPrefHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.prefs == nil {
			writeError(w, http.StatusInternalServerError, "Settings are not available.")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		fn(w, r)
	}
}

func (h *userPrefHandlers) get(w http.ResponseWriter, r *http.Request) {
	s, err := h.prefs.Settings(r.Context(), actor(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": s})
}

func (h *userPrefHandlers) put(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if !decodeJSONMax(w, r, &raw, maxSettingsBody) {
		return
	}
	s, err := prefs.ParseSettings(raw)
	if err == nil {
		err = h.prefs.SetSettings(r.Context(), actor(r), s)
	}
	h.done(w, err)
}

func (h *userPrefHandlers) reset(w http.ResponseWriter, r *http.Request) {
	h.done(w, h.prefs.ResetSettings(r.Context(), actor(r)))
}

func (h *userPrefHandlers) getSession(w http.ResponseWriter, r *http.Request) {
	d, ok, err := h.prefs.LastSession(r.Context(), actor(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	var out any
	if ok {
		out = d
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": out})
}

func (h *userPrefHandlers) putSession(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if !decodeJSONMax(w, r, &raw, maxLastSessionBody) {
		return
	}
	d, err := prefs.ParseLastSession(raw)
	if err == nil {
		err = h.prefs.SetLastSession(r.Context(), actor(r), d)
	}
	h.done(w, err)
}

func (h *userPrefHandlers) forgetSession(w http.ResponseWriter, r *http.Request) {
	h.done(w, h.prefs.ForgetLastSession(r.Context(), actor(r)))
}

func (h *userPrefHandlers) done(w http.ResponseWriter, err error) {
	if err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// fail maps a preferences error to a status and a constant message.
func (h *userPrefHandlers) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, prefs.ErrInvalid) {
		writeError(w, http.StatusBadRequest, "The settings are not valid.")
		return
	}
	h.logger.Error("serving preferences", "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}

// favorites answers the caller's favourite and recent hosts, those they
// still see, in the order kept.
func (h *userPrefHandlers) favorites(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	vis := visibleFrom(r.Context())
	if h.hosts == nil {
		h.fail(w, errors.New("no inventory service configured"))
		return
	}
	out := map[string][]hostJSON{}
	for name, key := range map[string]prefs.Key{"favorites": prefs.KeyFavorites, "recent": prefs.KeyRecent} {
		ids, err := h.prefs.HostList(r.Context(), actor(r), ws, key)
		if err != nil {
			h.fail(w, err)
			return
		}
		views, err := h.hosts.HostsByIDs(r.Context(), vis, ids)
		if err != nil {
			h.fail(w, err)
			return
		}
		byID := make(map[string]hostJSON, len(views))
		for _, v := range views {
			// Name, place, environment, icon and endpoints only: an
			// inherited setting's source may be hidden from the caller.
			j := listHostJSON(v.Host)
			if v.Environment.Value != nil {
				j.Environment = &resolvedJSON{Value: *v.Environment.Value}
			}
			j.Endpoints = v.Endpoints
			byID[v.ID] = j
		}
		list := []hostJSON{}
		for _, id := range ids {
			if j, ok := byID[id]; ok {
				list = append(list, j)
			}
		}
		out[name] = list
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *userPrefHandlers) setFavorite(on bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ws, _ := workspaceFrom(r.Context())
		h.done(w, h.prefs.SetFavorite(r.Context(), actor(r), ws, r.PathValue("host"), on))
	}
}

func (h *userPrefHandlers) addRecent(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var body struct {
		HostID string `json:"hostId"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	h.done(w, h.prefs.AddRecent(r.Context(), actor(r), ws, body.HostID))
}

// clearRecent empties the caller's own list in the workspace.
func (h *userPrefHandlers) clearRecent(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	h.done(w, h.prefs.ClearRecent(r.Context(), actor(r), ws))
}

// linkHandlers opens a terminal's link in the default browser on the
// desktop, after the page showed the target and the user confirmed it
// (T100). The opener accepts http and https only.
type linkHandlers struct {
	open   func(url string) error
	logger *slog.Logger
}

func (h *linkHandlers) register(rt *router) {
	rt.handle("POST /api/desktop/open-link", authenticated(), h.openLink)
}

func (h *linkHandlers) openLink(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL string `json:"url"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if err := h.open(body.URL); err != nil {
		// The URL is not logged: it may carry a token.
		h.logger.Warn("opening a link failed")
		writeError(w, http.StatusBadRequest, "The link could not be opened. Copy it instead.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
