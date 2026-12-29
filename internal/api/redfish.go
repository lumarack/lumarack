package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Redfish is what the HTTP layer needs from the Redfish service (T5.1c).
// Reads use the collector's cache only, never a BMC (T5.1 Decision 8).
// The service checks view, and power for Power, itself, and audits every
// power attempt.
type Redfish interface {
	Statuses(ctx context.Context, workspaceID string, vis rbac.VisibleSet) ([]rf.Row, error)
	Status(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (rf.Status, error)
	Power(ctx context.Context, actorID, workspaceID, hostID, endpointID, system, resetType string) error
	// Virtual media (T9.9b): the library for view, the rest for power,
	// checked and audited by the service.
	MediaImages(ctx context.Context, actorID, workspaceID string, vis rbac.VisibleSet) (rf.MediaLibrary, error)
	MediaSlots(ctx context.Context, actorID, workspaceID, hostID, endpointID, system string) ([]rf.MediaSlot, error)
	InsertMedia(ctx context.Context, actorID, workspaceID, hostID, endpointID string, req rf.InsertRequest) (rf.Inserted, error)
	EjectMedia(ctx context.Context, actorID, workspaceID, hostID, endpointID, system, slot string) error
	BootMedia(ctx context.Context, actorID, workspaceID, hostID, endpointID, system, confirm string) error
}

// maxPowerBody bounds a power request's body (T5.1 item 14).
const maxPowerBody = 1 << 10

// codeActionsOff answers a power action or virtual media that nobody turned on
// for the host (T219).
const (
	codeActionsOff = "actions_off"
	msgActionsOff  = "BMC power actions and virtual media are off for this host. A workspace admin can turn them on."
)

// msgNoRedfish answers a lookup of an endpoint the cache does not hold.
const msgNoRedfish = "No Redfish status for this endpoint."

// redfishHandlers serves the cached Redfish status for the UI (T5.1 item
// 13).
type redfishHandlers struct {
	rf     Redfish
	logger *slog.Logger
}

func newRedfishHandlers(r Redfish, logger *slog.Logger) *redfishHandlers {
	return &redfishHandlers{rf: r, logger: logger}
}

func (h *redfishHandlers) register(rt *router) {
	view := workspace(rbac.PermView)
	// The status table lists through the request's visible set (T10.1b2b).
	rt.handle("GET /api/workspaces/{workspace}/redfish/status", view.scopedList(), h.with(h.statuses))
	rt.handle("GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/redfish", view.scopedHost("host"), h.with(h.status))
	// The router admits members only; the service checks power itself, so
	// that every refused attempt is audited as redfish.power naming the
	// endpoint (T50). A hidden host is refused by the router, which audits it
	// as access.denied naming the host and endpoint IDs (T10.1b2b). A write: CSRF and Origin apply (T19).
	rt.handle("POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/redfish/power", view.scopedHost("host"), h.with(h.power))
	h.registerMedia(rt)
}

// with answers 500 when the server was built without a Redfish service
// (tests), and marks every answer no-store.
func (h *redfishHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if h.rf == nil {
			h.internalError(w, "serving Redfish status", errors.New("no Redfish service configured"))
			return
		}
		fn(w, r)
	}
}

// redfishRowJSON is one endpoint in the fleet status table. Power and
// health are the worst over the snapshot; empty means unknown.
type redfishRowJSON struct {
	HostID      string     `json:"host_id"`
	EndpointID  string     `json:"endpoint_id"`
	State       string     `json:"state"`
	Power       string     `json:"power"`
	Health      string     `json:"health"`
	Alerts      int        `json:"alerts"`
	CollectedAt *time.Time `json:"collected_at"`
	Stale       bool       `json:"stale"`
}

// redfishStatusJSON is one endpoint's full cached status. Snapshot is nil
// before a first good poll; its Systems carry allowed_reset_types only for
// a caller with power.
type redfishStatusJSON struct {
	HostID      string       `json:"host_id"`
	EndpointID  string       `json:"endpoint_id"`
	State       string       `json:"state"`
	CollectedAt *time.Time   `json:"collected_at"`
	Stale       bool         `json:"stale"`
	Snapshot    *rf.Snapshot `json:"snapshot"`
	// ActionsOff: the caller has power, but power actions and virtual media
	// are off for the host.
	ActionsOff bool `json:"actions_off,omitempty"`
}

// timeOrNil is t in UTC, or nil when zero.
func timeOrNil(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

func (h *redfishHandlers) statuses(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	list, err := h.rf.Statuses(r.Context(), ws, visibleFrom(r.Context()))
	if err != nil {
		h.redfishError(w, "listing Redfish status", err)
		return
	}
	out := make([]redfishRowJSON, 0, len(list))
	for _, x := range list {
		out = append(out, redfishRowJSON{HostID: x.HostID, EndpointID: x.EndpointID, State: string(x.State),
			Power: x.Power, Health: x.Health, Alerts: x.Alerts, CollectedAt: timeOrNil(x.CollectedAt), Stale: x.Stale})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *redfishHandlers) status(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	host, ok := pathID(w, r, "host")
	if !ok {
		return
	}
	ep, ok := pathID(w, r, "endpoint")
	if !ok {
		return
	}
	st, err := h.rf.Status(r.Context(), actor(r), ws, host, ep)
	if err != nil {
		h.redfishError(w, "reading Redfish status", err)
		return
	}
	at := st.CollectedAt
	if st.Snapshot == nil {
		at = time.Time{}
	}
	writeJSON(w, http.StatusOK, redfishStatusJSON{HostID: st.HostID, EndpointID: st.EndpointID,
		State: string(st.State), CollectedAt: timeOrNil(at), Stale: st.Stale, Snapshot: st.Snapshot, ActionsOff: st.ActionsOff})
}

// powerRequest is a power action's body.
type powerRequest struct {
	System    string `json:"system"`
	ResetType string `json:"reset_type"`
}

func (h *redfishHandlers) power(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	host, ok := pathID(w, r, "host")
	if !ok {
		return
	}
	ep, ok := pathID(w, r, "endpoint")
	if !ok {
		return
	}
	var body powerRequest
	if !decodeJSONMax(w, r, &body, maxPowerBody) {
		return
	}
	if err := h.rf.Power(r.Context(), actor(r), ws, host, ep, body.System, body.ResetType); err != nil {
		h.powerError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
}

// powerError answers a failed power action with a constant code and
// message; nothing from the BMC is quoted.
func (h *redfishHandlers) powerError(w http.ResponseWriter, err error) {
	if errors.Is(err, rf.ErrNotAudited) {
		h.internalError(w, "writing power audit event", err)
		return
	}
	code, status, msg := "", 0, ""
	switch {
	case errors.Is(err, rf.ErrNotFound), errors.Is(err, rbac.ErrNotMember):
		writeError(w, http.StatusNotFound, "No such BMC endpoint.")
		return
	case errors.Is(err, rbac.ErrForbidden):
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
		return
	case errors.Is(err, rf.ErrInvalidPower):
		writeError(w, http.StatusBadRequest,
			"The system must be a System ID and reset_type one of On, GracefulShutdown, ForceOff or GracefulRestart.")
		return
	case errors.Is(err, rf.ErrActionsOff):
		code, status, msg = codeActionsOff, http.StatusForbidden, msgActionsOff
	case errors.Is(err, rf.ErrBusy):
		code, status, msg = "busy", http.StatusConflict, "A power action is already running on this endpoint."
	case errors.Is(err, rf.ErrRateLimited):
		code, status, msg = "rate_limited", http.StatusTooManyRequests, "Too many power actions. Try again shortly."
	case errors.Is(err, vault.ErrSealed):
		code, status, msg = "sealed", http.StatusServiceUnavailable, "The vault is sealed."
	case errors.Is(err, rf.ErrClosing):
		code, status, msg = "closing", http.StatusServiceUnavailable, "The server is shutting down."
	case errors.Is(err, rf.ErrPin):
		code, status, msg = "pin_unconfirmed", http.StatusConflict, "The endpoint's certificate is not confirmed."
	case errors.Is(err, rf.ErrNotAllowed):
		code, status, msg = "not_allowed", http.StatusConflict, "The BMC does not offer this reset type for this system."
	case errors.Is(err, rf.ErrNewAddress):
		code, status, msg = "new_address", http.StatusConflict, msgNewAddress
	case errors.Is(err, rf.ErrNoProfile), errors.Is(err, rf.ErrCredential):
		code, status, msg = "no_profile", http.StatusConflict, "The host has no usable BMC credential profile."
	case errors.Is(err, rf.ErrAuth):
		code, status, msg = "auth_failed", http.StatusBadGateway, "The BMC refused the credential."
	case errors.Is(err, rf.ErrResetRefused), errors.Is(err, rf.ErrBMC):
		code, status, msg = "refused", http.StatusBadGateway, "The BMC refused the reset."
	case errors.Is(err, rf.ErrUnreachable), errors.Is(err, rf.ErrTimeout), errors.Is(err, rf.ErrInvalid):
		code, status, msg = "unreachable", http.StatusBadGateway, "The BMC could not be reached or answered badly."
	default:
		h.internalError(w, "running power action", err)
		return
	}
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}

// redfishError answers a refusal with its status and a constant message,
// and anything else with 500.
func (h *redfishHandlers) redfishError(w http.ResponseWriter, doing string, err error) {
	switch {
	case errors.Is(err, rf.ErrNotFound), errors.Is(err, rbac.ErrNotMember):
		writeError(w, http.StatusNotFound, msgNoRedfish)
	case errors.Is(err, rbac.ErrForbidden):
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
	default:
		h.internalError(w, doing, err)
	}
}

func (h *redfishHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}
