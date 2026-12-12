package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/lumarack/lumarack/internal/core/prefs"
)

// HighlightRules keeps each user's keyword highlighting rules (T9.6
// Decision 4). Every method takes the user from the session: a user
// reaches only their own rules.
type HighlightRules interface {
	HighlightRules(ctx context.Context, userID string) (prefs.HighlightRules, bool, error)
	SetHighlightRules(ctx context.Context, userID string, h prefs.HighlightRules) error
	ResetHighlightRules(ctx context.Context, userID string) error
}

// maxHighlightBody bounds a rules request: the stored value's own cap.
const maxHighlightBody = 16 << 10

// highlightHandlers serves the user's highlighting rules. The rules are
// personal view state, global to the user's workspaces, so the routes need
// only a session; changes are not audited, like layouts, and no rule is
// logged.
type highlightHandlers struct {
	rules  HighlightRules
	logger *slog.Logger
}

func (h *highlightHandlers) register(rt *router) {
	const path = "/api/prefs/highlight-rules"
	rt.handle("GET "+path, authenticated(), h.with(h.get))
	rt.handle("PUT "+path, authenticated(), h.with(h.put))
	rt.handle("DELETE "+path, authenticated(), h.with(h.reset))
}

func (h *highlightHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.rules == nil {
			writeError(w, http.StatusInternalServerError, "Highlighting rules are not available.")
			return
		}
		fn(w, r)
	}
}

// highlightJSON is the user's rules, and whether they saved any: when not,
// the client applies its built-in rules.
type highlightJSON struct {
	Saved bool                  `json:"saved"`
	Rules []prefs.HighlightRule `json:"rules"`
}

func (h *highlightHandlers) get(w http.ResponseWriter, r *http.Request) {
	rules, saved, err := h.rules.HighlightRules(r.Context(), actor(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, highlightJSON{Saved: saved, Rules: rules.Rules})
}

func (h *highlightHandlers) put(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if !decodeJSONMax(w, r, &raw, maxHighlightBody) {
		return
	}
	rules, err := prefs.ParseHighlightRules(raw)
	if err != nil {
		h.fail(w, err)
		return
	}
	if err := h.rules.SetHighlightRules(r.Context(), actor(r), rules); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *highlightHandlers) reset(w http.ResponseWriter, r *http.Request) {
	if err := h.rules.ResetHighlightRules(r.Context(), actor(r)); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// fail maps a preferences error to a status and a constant message. The
// log line carries the error, which names a key or field, never a value.
func (h *highlightHandlers) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, prefs.ErrInvalid) {
		writeError(w, http.StatusBadRequest, "The rules are not valid. Keep at most "+strconv.Itoa(prefs.MaxHighlightRules)+
			" rules, each a different term of 1 to "+strconv.Itoa(prefs.MaxHighlightTermRunes)+
			" characters without control characters and one of the listed colours.")
		return
	}
	h.logger.Error("serving highlight rules", "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}
