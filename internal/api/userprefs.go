package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/lumarack/lumarack/internal/core/prefs"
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
