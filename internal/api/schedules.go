package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/lumarack/lumarack/internal/core/fleet"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/schedule"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Schedules runs commands and runbooks at a set time (R0.17, T207, T208). The
// service checks the rights again and audits.
type Schedules interface {
	List(ctx context.Context, actorID, workspaceID string) ([]schedule.Schedule, error)
	Get(ctx context.Context, actorID, workspaceID, scheduleID string) (schedule.Schedule, []schedule.Entry, error)
	Save(ctx context.Context, c fleet.Caller, workspaceID, scheduleID, previewID string, t schedule.Timing, cf fleet.Confirm) (schedule.Schedule, error)
	Pause(ctx context.Context, actorID, workspaceID, scheduleID string) error
	Resume(ctx context.Context, c fleet.Caller, workspaceID, scheduleID string, cf fleet.Confirm) error
	RunNow(ctx context.Context, c fleet.Caller, workspaceID, scheduleID string, cf fleet.Confirm) (string, error)
	Delete(ctx context.Context, actorID, workspaceID, scheduleID string) error
	AllowedHosts(ctx context.Context, actorID, workspaceID string) ([]schedule.AllowedHost, error)
	AllowHosts(ctx context.Context, actorID, workspaceID string, hosts []string, allow bool) error
}

type scheduleHandlers struct {
	s      Schedules
	logger *slog.Logger
	now    func() time.Time
}

func (h *scheduleHandlers) register(rt *router) {
	const base = "/api/workspaces/{workspace}/schedules"
	// As the runs: the service needs run_fleet, and shows a schedule to its
	// owner and to workspace admins only.
	own := workspace(rbac.PermView).scopedOwn()
	rt.handle("GET "+base, own, h.with(h.list))
	rt.handle("POST "+base, own, h.with(h.save))
	rt.handle("POST "+base+"/explain", own, h.with(h.explain))
	rt.handle("GET "+base+"/{schedule}", own, h.with(h.get))
	rt.handle("PUT "+base+"/{schedule}", own, h.with(h.save))
	rt.handle("DELETE "+base+"/{schedule}", own, h.with(h.remove))
	rt.handle("POST "+base+"/{schedule}/pause", own, h.with(h.pause))
	rt.handle("POST "+base+"/{schedule}/resume", own, h.with(h.resume))
	rt.handle("POST "+base+"/{schedule}/run", own, h.with(h.run))
	rt.handle("GET /api/workspaces/{workspace}/schedule-hosts", workspace(rbac.PermRunFleet), h.with(h.hosts))
	rt.handle("POST /api/workspaces/{workspace}/schedule-hosts", workspace(rbac.PermManageWorkspace), h.with(h.allow))
}

func (h *scheduleHandlers) with(fn func(http.ResponseWriter, *http.Request, string, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("schedule")
		if h.s == nil {
			h.fail(w, errors.New("no schedules configured"))
			return
		}
		if len(id) > maxPathID {
			h.fail(w, schedule.ErrNotFound)
			return
		}
		ws, _ := workspaceFrom(r.Context())
		fn(w, r, ws, id)
	}
}

func (h *scheduleHandlers) fail(w http.ResponseWriter, err error) {
	if named, ok := errors.AsType[*schedule.NotAllowedError](err); ok {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "A workspace admin must allow schedules on every host first.", "code": "host_not_allowed", "hosts": named.Hosts})
		return
	}
	for _, c := range []struct {
		err       error
		status    int
		code, msg string
	}{
		{rbac.ErrForbidden, http.StatusForbidden, "forbidden", "You do not have permission to do this."},
		{rbac.ErrNotMember, http.StatusForbidden, "forbidden", "You do not have permission to do this."},
		{schedule.ErrNotFound, http.StatusNotFound, "not_found", "No such schedule or host."},
		{schedule.ErrNotAllowed, http.StatusConflict, "host_not_allowed", "A workspace admin must allow schedules on every host first."},
		{schedule.ErrInvalid, http.StatusBadRequest, "invalid", "Give the schedule a name, and preview what it runs."},
		{schedule.ErrTime, http.StatusBadRequest, "invalid_time", "This time is not valid, or never comes."},
		{schedule.ErrPast, http.StatusBadRequest, "past", "This time is over. Give a later one."},
		{schedule.ErrTooOften, http.StatusBadRequest, "too_often", "A schedule runs at most every 15 minutes."},
		{schedule.ErrTooMany, http.StatusConflict, "too_many", "There are too many schedules already. Delete one that is not needed any more."},
		{schedule.ErrProd, http.StatusConflict, "confirm_environment", "A host is in prod. Type prod to confirm."},
		{schedule.ErrState, http.StatusConflict, "state", "The schedule is in that state already."},
		{schedule.ErrConfirmAgain, http.StatusConflict, "changed", "What the schedule runs changed since it was confirmed. Edit it, preview it and confirm it again."},
		{schedule.ErrRunning, http.StatusConflict, "still_running", "Its last run is not over yet."},
		{fleet.ErrPreviewNotFound, http.StatusConflict, "preview_unknown", "The preview is used up or too old. Preview again."},
		{fleet.ErrConfirmProd, http.StatusConflict, "confirm_environment", "A host is in prod. Type prod to confirm."},
		{fleet.ErrConfirmDestruct, http.StatusConflict, "confirm_destructive", "The command looks destructive. Confirm it."},
		{fleet.ErrRunning, http.StatusTooManyRequests, "no_room", "Too many runs are under way. Try again when one is over."},
		{fleet.ErrNoSpace, http.StatusInsufficientStorage, "no_space", "The server has no room for more output."},
		{vault.ErrSealed, http.StatusServiceUnavailable, "sealed", "The vault is sealed."},
	} {
		if errors.Is(err, c.err) {
			writeErrorCode(w, c.status, c.code, c.msg)
			return
		}
	}
	h.logger.Error("serving schedules", "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}

type scheduleHostJSON struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	EndpointID string `json:"endpointId"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
}

type scheduleEntryJSON struct {
	At     string `json:"at"`
	Result string `json:"result"`
	RunID  string `json:"runId"`
	Hosts  int    `json:"hosts"`
	Bad    int    `json:"bad"`
}

type runScheduleJSON struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Owner       string             `json:"owner"`
	Mine        bool               `json:"mine"`
	Kind        string             `json:"kind"`
	Command     string             `json:"command"`
	Params      map[string]string  `json:"params"`
	RunbookID   string             `json:"runbookId"`
	RunbookName string             `json:"runbookName"`
	Revision    int                `json:"revision"`
	Prod        bool               `json:"prod"`
	Destructive bool               `json:"destructive"`
	Cron        string             `json:"cron"`
	Once        string             `json:"once"`
	Words       string             `json:"words"`
	Zone        string             `json:"zone"`
	Notify      bool               `json:"notify"`
	State       string             `json:"state"`
	Reason      string             `json:"reason"`
	Next        string             `json:"next"`
	Hosts       []scheduleHostJSON `json:"hosts"`
	Last        *scheduleEntryJSON `json:"last"`
}

func toEntry(e schedule.Entry) scheduleEntryJSON {
	return scheduleEntryJSON{stamp(e.At), e.Result, e.RunID, e.Hosts, e.Bad}
}

func toRunSchedule(x schedule.Schedule) runScheduleJSON {
	j := runScheduleJSON{ID: x.ID, Name: x.Name, Owner: x.OwnerName, Mine: x.Mine, Kind: x.Kind, Command: x.Command, Params: x.Params, RunbookID: x.RunbookID,
		RunbookName: x.RunbookName, Revision: x.Revision, Prod: x.Prod, Destructive: x.Destructive, Cron: x.Cron, Once: x.Once, Words: x.Words, Zone: x.Zone,
		Notify: x.Notify, State: string(x.State), Reason: x.Reason, Next: stamp(x.Next), Hosts: make([]scheduleHostJSON, 0, len(x.Hosts))}
	if j.Params == nil {
		j.Params = map[string]string{}
	}
	for _, h := range x.Hosts {
		j.Hosts = append(j.Hosts, scheduleHostJSON{h.ID, h.Name, h.EndpointID, h.Address, h.Port})
	}
	if x.Last != nil {
		e := toEntry(*x.Last)
		j.Last = &e
	}
	return j
}

func (h *scheduleHandlers) list(w http.ResponseWriter, r *http.Request, ws, _ string) {
	list, err := h.s.List(r.Context(), actor(r), ws)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := make([]runScheduleJSON, 0, len(list))
	for _, x := range list {
		out = append(out, toRunSchedule(x))
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedules": out})
}

func (h *scheduleHandlers) get(w http.ResponseWriter, r *http.Request, ws, id string) {
	x, log, err := h.s.Get(r.Context(), actor(r), ws, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	entries := make([]scheduleEntryJSON, 0, len(log))
	for _, e := range log {
		entries = append(entries, toEntry(e))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"schedule": toRunSchedule(x), "history": entries})
}

type scheduleConfirmJSON struct {
	Environment string `json:"environment"`
	Destructive bool   `json:"destructive"`
}

func (h *scheduleHandlers) save(w http.ResponseWriter, r *http.Request, ws, id string) {
	var in struct {
		// PreviewID is a preview of Run command or of a runbook; empty keeps
		// what the schedule runs.
		PreviewID string `json:"previewId"`
		Name      string `json:"name"`
		Cron      string `json:"cron"`
		// Once is a date and time in the zone, instead of a cron line.
		Once    string              `json:"once"`
		Zone    string              `json:"zone"`
		Notify  bool                `json:"notify"`
		Confirm scheduleConfirmJSON `json:"confirm"`
	}
	if !decodeJSONMax(w, r, &in, 16<<10) {
		return
	}
	x, err := h.s.Save(r.Context(), caller(r), ws, id, in.PreviewID, schedule.Timing{Name: in.Name, Cron: in.Cron, Once: in.Once, Zone: in.Zone, Notify: in.Notify}, fleet.Confirm(in.Confirm))
	if err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, toRunSchedule(x))
}

func (h *scheduleHandlers) explain(w http.ResponseWriter, r *http.Request, _, _ string) {
	var in struct {
		Cron string `json:"cron"`
		Once string `json:"once"`
		Zone string `json:"zone"`
	}
	if !decodeJSONMax(w, r, &in, 4<<10) {
		return
	}
	words, next, err := schedule.Explain(schedule.Timing{Cron: in.Cron, Once: in.Once, Zone: in.Zone}, h.now())
	if err != nil {
		h.fail(w, err)
		return
	}
	times := make([]string, 0, len(next))
	for _, t := range next {
		times = append(times, t.Format(time.RFC3339))
	}
	writeJSON(w, http.StatusOK, map[string]any{"words": words, "next": times})
}

func (h *scheduleHandlers) done(w http.ResponseWriter, err error) {
	if err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *scheduleHandlers) remove(w http.ResponseWriter, r *http.Request, ws, id string) {
	h.done(w, h.s.Delete(r.Context(), actor(r), ws, id))
}

func (h *scheduleHandlers) pause(w http.ResponseWriter, r *http.Request, ws, id string) {
	h.done(w, h.s.Pause(r.Context(), actor(r), ws, id))
}

func confirmed(w http.ResponseWriter, r *http.Request) (fleet.Confirm, bool) {
	var in struct {
		Confirm scheduleConfirmJSON `json:"confirm"`
	}
	ok := decodeJSONMax(w, r, &in, 1<<10)
	return fleet.Confirm(in.Confirm), ok
}

func (h *scheduleHandlers) resume(w http.ResponseWriter, r *http.Request, ws, id string) {
	if cf, ok := confirmed(w, r); ok {
		h.done(w, h.s.Resume(r.Context(), caller(r), ws, id, cf))
	}
}

func (h *scheduleHandlers) run(w http.ResponseWriter, r *http.Request, ws, id string) {
	cf, ok := confirmed(w, r)
	if !ok {
		return
	}
	run, err := h.s.RunNow(r.Context(), caller(r), ws, id, cf)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"runId": run})
}

func (h *scheduleHandlers) hosts(w http.ResponseWriter, r *http.Request, ws, _ string) {
	list, err := h.s.AllowedHosts(r.Context(), actor(r), ws)
	if err != nil {
		h.fail(w, err)
		return
	}
	type host struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	out := make([]host, 0, len(list))
	for _, x := range list {
		out = append(out, host(x))
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": out})
}

func (h *scheduleHandlers) allow(w http.ResponseWriter, r *http.Request, ws, _ string) {
	var in struct {
		Hosts []string `json:"hosts"`
		Allow bool     `json:"allow"`
	}
	if !decodeJSONMax(w, r, &in, 64<<10) {
		return
	}
	h.done(w, h.s.AllowHosts(r.Context(), actor(r), ws, in.Hosts, in.Allow))
}
