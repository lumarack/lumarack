package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
)

// Redfish is what the HTTP layer needs from the Redfish service (T5.1c).
// It reads the collector's cache only, never a BMC (T5.1 Decision 8), and
// checks view itself.
type Redfish interface {
	Statuses(ctx context.Context, actorID, workspaceID string) ([]rf.Row, error)
	Status(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (rf.Status, error)
}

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
	rt.handle("GET /api/workspaces/{workspace}/redfish/status", view, h.with(h.statuses))
	rt.handle("GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/redfish", view, h.with(h.status))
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
	list, err := h.rf.Statuses(r.Context(), actor(r), ws)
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
		State: string(st.State), CollectedAt: timeOrNil(at), Stale: st.Stale, Snapshot: st.Snapshot})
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
