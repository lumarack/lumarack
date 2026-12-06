package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/update"
)

// Updates is the desktop's update notice (internal/update, T8.D6). The
// server passes none, and its routes are then absent.
type Updates interface {
	Status(ctx context.Context) (update.Status, error)
	Set(ctx context.Context, actorID string, s update.Settings) error
	OpenRelease(ctx context.Context) error
}

type updateHandlers struct {
	u      Updates
	logger *slog.Logger
}

func (h *updateHandlers) register(rt *router) {
	rt.handle("GET /api/update", instance(rbac.PermManageSettings), h.status)
	rt.handle("PUT /api/update", instance(rbac.PermManageSettings), h.set)
	rt.handle("POST /api/update/open", instance(rbac.PermManageSettings), h.open)
}

// updateJSON is the update notice's state. latest is only ever a version
// that passed the strict SemVer check; nothing else from GitHub's answer
// reaches the page (T8.D6 Decision 5).
type updateJSON struct {
	Supported   bool    `json:"supported"`
	Asked       bool    `json:"asked"`
	Enabled     bool    `json:"enabled"`
	Prereleases bool    `json:"prereleases"`
	Current     string  `json:"current"`
	Latest      *string `json:"latest"`
	CheckedAt   *string `json:"checkedAt"`
}

func (h *updateHandlers) writeStatus(w http.ResponseWriter, r *http.Request) {
	st, err := h.u.Status(r.Context())
	if err != nil {
		h.internalError(w, "reading the update status", err)
		return
	}
	out := updateJSON{Supported: st.Supported, Asked: st.Asked, Enabled: st.Enabled, Prereleases: st.Prereleases,
		Current: st.Current}
	if st.Latest != nil {
		v := st.Latest.String()
		out.Latest = &v
	}
	if !st.CheckedAt.IsZero() {
		at := st.CheckedAt.UTC().Format(time.RFC3339)
		out.CheckedAt = &at
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *updateHandlers) status(w http.ResponseWriter, r *http.Request) { h.writeStatus(w, r) }

type updateSettingsBody struct {
	Enabled     *bool `json:"enabled"`
	Prereleases *bool `json:"prereleases"`
}

// set stores the user's answer (audited as instance.update_check) and
// answers the new state.
func (h *updateHandlers) set(w http.ResponseWriter, r *http.Request) {
	var body updateSettingsBody
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Enabled == nil || body.Prereleases == nil {
		writeError(w, http.StatusBadRequest, "Send enabled and prereleases.")
		return
	}
	sess, _ := sessionFrom(r.Context())
	if err := h.u.Set(r.Context(), sess.User.ID, update.Settings{Enabled: *body.Enabled, Prereleases: *body.Prereleases}); err != nil {
		h.internalError(w, "storing the update setting", err)
		return
	}
	h.writeStatus(w, r)
}

// open opens the newer release's page in the default browser. It takes no
// URL: Go rebuilds it from the version (T8.D6 Decision 4).
func (h *updateHandlers) open(w http.ResponseWriter, r *http.Request) {
	switch err := h.u.OpenRelease(r.Context()); {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, update.ErrNoUpdate):
		writeError(w, http.StatusConflict, "No newer release is known.")
	case errors.Is(err, update.ErrNoOpener):
		writeError(w, http.StatusServiceUnavailable, "There is no browser to open the release page in.")
	default:
		h.internalError(w, "opening the release page", err)
	}
}

func (h *updateHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong. Try again.")
}
