package api

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// adminHandlers serves instance administration endpoints.
type adminHandlers struct {
	auth   Auth
	logger *slog.Logger
}

func newAdminHandlers(a Auth, logger *slog.Logger) *adminHandlers {
	return &adminHandlers{auth: a, logger: logger}
}

func (h *adminHandlers) register(rt *router) {
	rt.handle("GET /api/admin/session-policy", instance(rbac.PermManageSettings), h.getSessionPolicy)
	rt.handle("PUT /api/admin/session-policy", instance(rbac.PermManageSettings), h.putSessionPolicy)
}

type policyBody struct {
	IdleSeconds int64 `json:"idleSeconds"`
	MaxSeconds  int64 `json:"maxSeconds"`
}

type sessionPolicyJSON struct {
	Policy  policyBody   `json:"policy"`
	Presets []policyBody `json:"presets"`
}

// maxPolicySeconds bounds the input before it becomes a time.Duration, so
// a huge value cannot overflow into the valid range. Validate applies the
// real bounds.
const maxPolicySeconds = 365 * 24 * 60 * 60

func toPolicyBody(p auth.SessionPolicy) policyBody {
	return policyBody{IdleSeconds: int64(p.Idle / time.Second), MaxSeconds: int64(p.Max / time.Second)}
}

func (h *adminHandlers) writePolicy(w http.ResponseWriter, p auth.SessionPolicy) {
	out := sessionPolicyJSON{Policy: toPolicyBody(p), Presets: []policyBody{}}
	for _, preset := range auth.SessionPolicyPresets {
		out.Presets = append(out.Presets, toPolicyBody(preset))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *adminHandlers) getSessionPolicy(w http.ResponseWriter, r *http.Request) {
	p, err := h.auth.SessionPolicy(r.Context())
	if err != nil {
		h.internalError(w, "reading session policy", err)
		return
	}
	h.writePolicy(w, p)
}

func (h *adminHandlers) putSessionPolicy(w http.ResponseWriter, r *http.Request) {
	var body policyBody
	if !decodeJSON(w, r, &body) {
		return
	}
	invalid := "The session policy is out of bounds: idle 15 minutes to 24 hours, " +
		"maximum 1 hour to 30 days, and idle no longer than maximum."
	if body.IdleSeconds <= 0 || body.IdleSeconds > maxPolicySeconds ||
		body.MaxSeconds <= 0 || body.MaxSeconds > maxPolicySeconds {
		writeError(w, http.StatusBadRequest, invalid)
		return
	}
	p := auth.SessionPolicy{
		Idle: time.Duration(body.IdleSeconds) * time.Second,
		Max:  time.Duration(body.MaxSeconds) * time.Second,
	}
	err := h.auth.SetSessionPolicy(r.Context(), p)
	switch {
	case errors.Is(err, auth.ErrInvalidPolicy):
		writeError(w, http.StatusBadRequest, invalid)
		return
	case err != nil:
		h.internalError(w, "storing session policy", err)
		return
	}
	sess, _ := sessionFrom(r.Context())
	// Audited from T1.4; until then the change is logged.
	h.logger.Info("session policy changed", "user_id", sess.User.ID,
		"idle_seconds", body.IdleSeconds, "max_seconds", body.MaxSeconds)
	h.writePolicy(w, p)
}

func (h *adminHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}
