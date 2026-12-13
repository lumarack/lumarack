package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	dc "github.com/lumarack/lumarack/internal/core/discovery"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Discovery is what the HTTP layer needs from the discovery service
// (T5.3b). The service checks every permission through rbac.Authorize and
// audits every write, refusals included.
type Discovery interface {
	Ranges(ctx context.Context, actorID, workspaceID string) ([]dc.Range, error)
	AddRange(ctx context.Context, actorID, workspaceID, cidr string) (dc.Range, error)
	RemoveRange(ctx context.Context, actorID, workspaceID, cidr string) error
	Start(ctx context.Context, actorID, workspaceID, cidr string) (dc.Run, error)
	Runs(ctx context.Context, actorID, workspaceID string) ([]dc.Run, error)
	Run(ctx context.Context, actorID, workspaceID, runID string) (dc.Run, error)
	Cancel(ctx context.Context, actorID, workspaceID, runID string) error
	Add(ctx context.Context, actorID, workspaceID, runID, folderID string, items []dc.AddItem) ([]dc.AddResult, error)
	MarkSeen(ctx context.Context, actorID, workspaceID, runID string) error
	Unseen(ctx context.Context, actorID, workspaceID string) (int, error)
	Schedules(ctx context.Context, actorID, workspaceID string) ([]dc.Schedule, error)
	CreateSchedule(ctx context.Context, actorID, workspaceID string, in dc.ScheduleInput) (dc.Schedule, error)
	UpdateSchedule(ctx context.Context, actorID, workspaceID, scheduleID string, in dc.ScheduleInput) (dc.Schedule, error)
	PauseSchedule(ctx context.Context, actorID, workspaceID, scheduleID string) error
	ResumeSchedule(ctx context.Context, actorID, workspaceID, scheduleID string) (dc.Schedule, error)
	DeleteSchedule(ctx context.Context, actorID, workspaceID, scheduleID string) error
}

// Body bounds of the discovery routes (T5.3 item 13).
const (
	maxDiscoveryBody = 4 << 10
	maxAddBody       = 32 << 10
)

type discoveryHandlers struct {
	d      Discovery
	logger *slog.Logger
}

func (h *discoveryHandlers) register(rt *router) {
	// Every route needs edit; adding and removing ranges also need
	// manage_workspace, which the service checks so that a refusal is
	// audited as discovery.range.* (like redfish.power).
	edit := workspace(rbac.PermEdit)
	const base = "/api/workspaces/{workspace}/discovery"
	rt.handle("GET "+base+"/ranges", edit, h.with(h.ranges))
	rt.handle("POST "+base+"/ranges", edit, h.with(h.addRange))
	rt.handle("DELETE "+base+"/ranges/{cidr}", edit, h.with(h.removeRange))
	rt.handle("POST "+base+"/runs", edit, h.with(h.start))
	rt.handle("GET "+base+"/runs", edit, h.with(h.runs))
	rt.handle("GET "+base+"/runs/{run}", edit, h.with(h.run))
	rt.handle("POST "+base+"/runs/{run}/cancel", edit, h.with(h.cancel))
	rt.handle("POST "+base+"/runs/{run}/add", edit, h.with(h.add))
	rt.handle("POST "+base+"/runs/{run}/seen", edit, h.with(h.seen))
	rt.handle("GET "+base+"/unseen", edit, h.with(h.unseen))
	// Schedules (T9.8): edit members read them; every write also needs
	// manage_workspace, which the service checks so that a refusal is
	// audited as discovery.schedule.*.
	rt.handle("GET "+base+"/schedules", edit, h.with(h.schedules))
	rt.handle("POST "+base+"/schedules", edit, h.with(h.createSchedule))
	rt.handle("PUT "+base+"/schedules/{schedule}", edit, h.with(h.updateSchedule))
	rt.handle("DELETE "+base+"/schedules/{schedule}", edit, h.with(h.deleteSchedule))
	rt.handle("POST "+base+"/schedules/{schedule}/pause", edit, h.with(h.pauseSchedule))
	rt.handle("POST "+base+"/schedules/{schedule}/resume", edit, h.with(h.resumeSchedule))
}

func (h *discoveryHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if h.d == nil {
			h.fail(w, "serving discovery", errors.New("no discovery service configured"))
			return
		}
		fn(w, r)
	}
}

type rangeJSON struct {
	CIDR      string    `json:"cidr"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

type runJSON struct {
	ID         string         `json:"id"`
	CIDR       string         `json:"cidr"`
	Status     string         `json:"status"`
	CreatedBy  string         `json:"created_by"`
	StartedAt  *time.Time     `json:"started_at"`
	FinishedAt *time.Time     `json:"finished_at"`
	Total      int            `json:"total"`
	Scanned    int            `json:"scanned"`
	Skipped    int            `json:"skipped"`
	Found      int            `json:"found"`
	Trigger    string         `json:"trigger"`
	ScheduleID string         `json:"schedule_id,omitempty"`
	Creator    string         `json:"schedule_creator,omitempty"`
	Baseline   bool           `json:"baseline"`
	New        int            `json:"new"`
	Changed    int            `json:"changed"`
	Seen       bool           `json:"seen"`
	Rows       []dc.ResultRow `json:"rows,omitempty"`
}

func toRunJSON(r dc.Run) runJSON {
	trigger := r.Trigger
	if trigger == "" {
		trigger = dc.TriggerUser
	}
	return runJSON{ID: r.ID, CIDR: r.CIDR, Status: r.Status, CreatedBy: r.CreatedBy, StartedAt: timeOrNil(r.StartedAt),
		FinishedAt: timeOrNil(r.FinishedAt), Total: r.Total, Scanned: r.Scanned, Skipped: r.Skipped, Found: r.Found,
		Trigger: trigger, ScheduleID: r.ScheduleID, Creator: r.ScheduleCreator, Baseline: r.Baseline, New: r.New,
		Changed: r.Changed, Seen: r.Seen, Rows: r.Rows}
}

type scheduleJSON struct {
	ID          string     `json:"id"`
	CIDR        string     `json:"cidr"`
	Frequency   string     `json:"frequency"`
	Weekday     int        `json:"weekday"`
	Time        string     `json:"time"`
	Paused      bool       `json:"paused"`
	PauseReason string     `json:"pause_reason"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	NextRunAt   *time.Time `json:"next_run_at"`
	LastRunAt   *time.Time `json:"last_run_at"`
	LastRunID   string     `json:"last_run_id"`
	LastSkip    string     `json:"last_skip"`
	LastSkipAt  *time.Time `json:"last_skip_at"`
	Blocked     bool       `json:"blocked"`
}

func toScheduleJSON(x dc.Schedule) scheduleJSON {
	return scheduleJSON{ID: x.ID, CIDR: x.CIDR, Frequency: x.Frequency, Weekday: x.Weekday, Time: x.Time(),
		Paused: x.Paused, PauseReason: x.PauseReason, CreatedBy: x.CreatedBy, CreatedAt: x.CreatedAt,
		UpdatedAt: x.UpdatedAt, NextRunAt: timeOrNil(x.NextRunAt), LastRunAt: timeOrNil(x.LastRunAt),
		LastRunID: x.LastRunID, LastSkip: x.LastSkip, LastSkipAt: timeOrNil(x.LastSkipAt), Blocked: x.Blocked}
}

// scheduleRequest is what an admin sets; anything else is an unknown
// field and refused.
type scheduleRequest struct {
	CIDR      string `json:"cidr"`
	Frequency string `json:"frequency"`
	Weekday   int    `json:"weekday"`
	Time      string `json:"time"`
}

func (b scheduleRequest) input() dc.ScheduleInput {
	return dc.ScheduleInput{CIDR: b.CIDR, Frequency: b.Frequency, Weekday: b.Weekday, Time: b.Time}
}

type cidrRequest struct {
	CIDR string `json:"cidr"`
}

func (h *discoveryHandlers) ranges(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	list, err := h.d.Ranges(r.Context(), actor(r), ws)
	if err != nil {
		h.fail(w, "listing discovery ranges", err)
		return
	}
	out := make([]rangeJSON, 0, len(list))
	for _, x := range list {
		out = append(out, rangeJSON{CIDR: x.CIDR.String(), CreatedAt: x.CreatedAt, CreatedBy: x.CreatedBy})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *discoveryHandlers) addRange(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var body cidrRequest
	if !decodeJSONMax(w, r, &body, maxDiscoveryBody) {
		return
	}
	x, err := h.d.AddRange(r.Context(), actor(r), ws, body.CIDR)
	if err != nil {
		h.fail(w, "adding discovery range", err)
		return
	}
	writeJSON(w, http.StatusCreated, rangeJSON{CIDR: x.CIDR.String(), CreatedAt: x.CreatedAt, CreatedBy: x.CreatedBy})
}

// removeRange takes the CIDR path-escaped: 10.0.0.0%2F24.
func (h *discoveryHandlers) removeRange(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	if err := h.d.RemoveRange(r.Context(), actor(r), ws, r.PathValue("cidr")); err != nil {
		h.fail(w, "removing discovery range", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *discoveryHandlers) start(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var body cidrRequest
	if !decodeJSONMax(w, r, &body, maxDiscoveryBody) {
		return
	}
	run, err := h.d.Start(r.Context(), actor(r), ws, body.CIDR)
	if err != nil {
		h.fail(w, "starting discovery", err)
		return
	}
	writeJSON(w, http.StatusAccepted, toRunJSON(run))
}

func (h *discoveryHandlers) runs(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	list, err := h.d.Runs(r.Context(), actor(r), ws)
	if err != nil {
		h.fail(w, "listing discovery runs", err)
		return
	}
	out := make([]runJSON, 0, len(list))
	for _, x := range list {
		out = append(out, toRunJSON(x))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *discoveryHandlers) run(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	id, ok := h.runID(w, r)
	if !ok {
		return
	}
	run, err := h.d.Run(r.Context(), actor(r), ws, id)
	if err != nil {
		h.fail(w, "reading discovery run", err)
		return
	}
	out := toRunJSON(run)
	if out.Rows == nil {
		out.Rows = []dc.ResultRow{}
	}
	writeJSON(w, http.StatusOK, struct {
		runJSON
		Rows []dc.ResultRow `json:"rows"`
	}{out, out.Rows})
}

func (h *discoveryHandlers) cancel(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	id, ok := h.runID(w, r)
	if !ok {
		return
	}
	if err := h.d.Cancel(r.Context(), actor(r), ws, id); err != nil {
		h.fail(w, "cancelling discovery run", err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "cancelling"})
}

// addRequest names addresses of the run, a folder and optional names
// only; a port, driver or profile is an unknown field and refused.
type addRequest struct {
	FolderID string `json:"folder_id"`
	Items    []struct {
		Address string `json:"address"`
		Name    string `json:"name"`
	} `json:"items"`
}

type addResultJSON struct {
	Address string `json:"address"`
	Outcome string `json:"outcome"`
	HostID  string `json:"host_id,omitempty"`
}

func (h *discoveryHandlers) add(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	id, ok := h.runID(w, r)
	if !ok {
		return
	}
	var body addRequest
	if !decodeJSONMax(w, r, &body, maxAddBody) {
		return
	}
	items := make([]dc.AddItem, 0, len(body.Items))
	for _, it := range body.Items {
		items = append(items, dc.AddItem{Address: it.Address, Name: it.Name})
	}
	res, err := h.d.Add(r.Context(), actor(r), ws, id, body.FolderID, items)
	if err != nil {
		h.fail(w, "adding discovered hosts", err)
		return
	}
	out := make([]addResultJSON, 0, len(res))
	for _, x := range res {
		out = append(out, addResultJSON{Address: x.Address, Outcome: x.Outcome, HostID: x.HostID})
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": out})
}

func (h *discoveryHandlers) seen(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	id, ok := h.runID(w, r)
	if !ok {
		return
	}
	if err := h.d.MarkSeen(r.Context(), actor(r), ws, id); err != nil {
		h.fail(w, "marking discovery run seen", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *discoveryHandlers) unseen(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	n, err := h.d.Unseen(r.Context(), actor(r), ws)
	if err != nil {
		h.fail(w, "counting unseen discovery marks", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"count": n})
}

func (h *discoveryHandlers) schedules(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	list, err := h.d.Schedules(r.Context(), actor(r), ws)
	if err != nil {
		h.fail(w, "listing discovery schedules", err)
		return
	}
	out := make([]scheduleJSON, 0, len(list))
	for _, x := range list {
		out = append(out, toScheduleJSON(x))
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *discoveryHandlers) createSchedule(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var body scheduleRequest
	if !decodeJSONMax(w, r, &body, maxDiscoveryBody) {
		return
	}
	x, err := h.d.CreateSchedule(r.Context(), actor(r), ws, body.input())
	if err != nil {
		h.fail(w, "creating discovery schedule", err)
		return
	}
	writeJSON(w, http.StatusCreated, toScheduleJSON(x))
}

func (h *discoveryHandlers) updateSchedule(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	id, ok := h.scheduleID(w, r)
	if !ok {
		return
	}
	var body scheduleRequest
	if !decodeJSONMax(w, r, &body, maxDiscoveryBody) {
		return
	}
	x, err := h.d.UpdateSchedule(r.Context(), actor(r), ws, id, body.input())
	if err != nil {
		h.fail(w, "updating discovery schedule", err)
		return
	}
	writeJSON(w, http.StatusOK, toScheduleJSON(x))
}

func (h *discoveryHandlers) deleteSchedule(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	id, ok := h.scheduleID(w, r)
	if !ok {
		return
	}
	if err := h.d.DeleteSchedule(r.Context(), actor(r), ws, id); err != nil {
		h.fail(w, "deleting discovery schedule", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *discoveryHandlers) pauseSchedule(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	id, ok := h.scheduleID(w, r)
	if !ok {
		return
	}
	if err := h.d.PauseSchedule(r.Context(), actor(r), ws, id); err != nil {
		h.fail(w, "pausing discovery schedule", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *discoveryHandlers) resumeSchedule(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	id, ok := h.scheduleID(w, r)
	if !ok {
		return
	}
	x, err := h.d.ResumeSchedule(r.Context(), actor(r), ws, id)
	if err != nil {
		h.fail(w, "resuming discovery schedule", err)
		return
	}
	writeJSON(w, http.StatusOK, toScheduleJSON(x))
}

func (h *discoveryHandlers) scheduleID(w http.ResponseWriter, r *http.Request) (string, bool) {
	v := r.PathValue("schedule")
	if v == "" || len(v) > maxPathID {
		writeError(w, http.StatusNotFound, "No such discovery schedule.")
		return "", false
	}
	return v, true
}

func (h *discoveryHandlers) runID(w http.ResponseWriter, r *http.Request) (string, bool) {
	v := r.PathValue("run")
	if v == "" || len(v) > maxPathID {
		writeError(w, http.StatusNotFound, "No such discovery run.")
		return "", false
	}
	return v, true
}

// fail answers err with a constant code and message; nothing a device
// sent is quoted.
func (h *discoveryHandlers) fail(w http.ResponseWriter, doing string, err error) {
	var status int
	var code, msg string
	switch {
	case errors.Is(err, dc.ErrNotAudited):
		status = 0
	case errors.Is(err, dc.ErrNotFound), errors.Is(err, rbac.ErrNotMember):
		status, code, msg = http.StatusNotFound, "not_found", "No such discovery run, range, schedule or folder."
	case errors.Is(err, rbac.ErrForbidden):
		status, code, msg = http.StatusForbidden, "forbidden", "You do not have permission to do this."
	case errors.Is(err, dc.ErrNoRanges):
		status, code, msg = http.StatusConflict, "no_ranges", "An admin must allow a range for discovery first."
	case errors.Is(err, dc.ErrOutOfRange):
		status, code, msg = http.StatusBadRequest, "out_of_range", "The range is not inside a range allowed for discovery."
	case errors.Is(err, dc.ErrTooLarge):
		status, code, msg = http.StatusBadRequest, "too_large", "The range is larger than 1,024 addresses."
	case errors.Is(err, dc.ErrNoAddresses):
		status, code, msg = http.StatusBadRequest, "no_addresses", "The range holds no address that may be scanned."
	case errors.Is(err, dc.ErrInvalidCIDR):
		status, code, msg = http.StatusBadRequest, "invalid", "The range must be one CIDR such as 10.0.0.0/24."
	case errors.Is(err, dc.ErrInvalidRange):
		status, code, msg = http.StatusBadRequest, "invalid",
			"The range must be a canonical CIDR of IPv4 /8 to /32 or IPv6 /32 to /128 that may be scanned."
	case errors.Is(err, dc.ErrInvalidAdd):
		status, code, msg = http.StatusBadRequest, "invalid", "An add holds 1 to 256 items and a valid folder."
	case errors.Is(err, dc.ErrRangeExists):
		status, code, msg = http.StatusConflict, "exists", "The range is already allowed."
	case errors.Is(err, dc.ErrTooManyRanges):
		status, code, msg = http.StatusConflict, "too_many", "The workspace already allows 32 ranges."
	case errors.Is(err, dc.ErrInvalidSchedule):
		status, code, msg = http.StatusBadRequest, "invalid",
			"A schedule runs daily, or weekly on a weekday, at a UTC time such as 02:30."
	case errors.Is(err, dc.ErrTooManySchedules):
		status, code, msg = http.StatusConflict, "too_many", "The workspace already has 4 schedules."
	case errors.Is(err, dc.ErrScheduleState):
		status, code, msg = http.StatusConflict, "state", "The schedule is already in that state."
	case errors.Is(err, dc.ErrBusy):
		status, code, msg = http.StatusConflict, "busy", "A scan is already running in this workspace."
	case errors.Is(err, dc.ErrNotRunning):
		status, code, msg = http.StatusConflict, "not_running", "The run is not running."
	case errors.Is(err, dc.ErrRunning):
		status, code, msg = http.StatusConflict, "running", "The run has not finished."
	case errors.Is(err, dc.ErrRateLimited):
		status, code, msg = http.StatusTooManyRequests, "rate_limited", "Too many scans. Try again later."
	case errors.Is(err, dc.ErrClosing):
		status, code, msg = http.StatusServiceUnavailable, "closing", "The server is shutting down."
	}
	if status == 0 {
		h.logger.Error(doing, "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
		return
	}
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}
