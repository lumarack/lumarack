package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/lumarack/lumarack/internal/core/fleet"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Runs is what the HTTP layer needs from the fleet service (T9.3b). The
// service authorizes (run_fleet, the run's readers) and audits again.
type Runs interface {
	Preview(ctx context.Context, c fleet.Caller, workspaceID, command string, t fleet.Targets, o fleet.Options) (fleet.PreviewResult, error)
	Start(ctx context.Context, c fleet.Caller, workspaceID, previewID string, cf fleet.Confirm) (string, error)
	List(ctx context.Context, actorID, workspaceID string) ([]fleet.RunInfo, error)
	Get(ctx context.Context, actorID, workspaceID, runID string) (fleet.Run, error)
	Output(ctx context.Context, actorID, workspaceID, runID, hostID string) (fleet.HostInfo, []byte, error)
	HostSteps(ctx context.Context, actorID, workspaceID, runID, hostID string) (fleet.HostInfo, error)
	StepOutput(ctx context.Context, actorID, workspaceID, runID, hostID string, step int) (fleet.StepInfo, []byte, error)
	Cancel(ctx context.Context, actorID, workspaceID, runID string) error
	Policy(ctx context.Context, workspaceID string) (fleet.Policy, error)
	SetPolicy(ctx context.Context, actorID, workspaceID string, p fleet.Policy) (fleet.Policy, error)
}

// maxPreviewBody bounds a preview request: 8 KiB of command, escaped, 500
// host IDs and a filter.
const maxPreviewBody = 96 << 10

// runHandlers serves Run Command.
type runHandlers struct {
	runs   Runs
	macros Macros // nil refuses a preview that names a macro
	logger *slog.Logger
}

func (h *runHandlers) register(rt *router) {
	const base = "/api/workspaces/{workspace}/runs"
	view := workspace(rbac.PermView)
	// view on the routes; the service needs run_fleet to preview and run,
	// and lets only a run's user and view_recordings holders read it.
	// Scoped as own objects (T10.1b2c): the service checks run_fleet on
	// every target host, and a member reads only their own runs.
	rt.handle("POST "+base+"/preview", view.scopedOwn(), h.with(h.preview))
	rt.handle("POST "+base, view.scopedOwn(), h.with(h.start))
	rt.handle("GET "+base, view.scopedOwn(), h.with(h.list))
	rt.handle("GET "+base+"/{run}", view.scopedOwn(), h.with(h.get))
	rt.handle("POST "+base+"/{run}/cancel", view.scopedOwn(), h.with(h.cancel))
	rt.stream("GET "+base+"/{run}/hosts/{host}/output", view.scopedOwn(), h.with(h.output))
	// A runbook run's steps on one host, with heads, and one step's whole
	// output (T10.2c); same readers as the run.
	rt.handle("GET "+base+"/{run}/hosts/{host}/steps", view.scopedOwn(), h.with(h.hostSteps))
	rt.stream("GET "+base+"/{run}/hosts/{host}/steps/{step}/output", view.scopedOwn(), h.with(h.stepOutput))
	rt.handle("GET /api/workspaces/{workspace}/fleet-policy", view, h.with(h.policy))
	rt.handle("PUT /api/workspaces/{workspace}/fleet-policy", workspace(rbac.PermManageWorkspace), h.with(h.setPolicy))
}

func (h *runHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.runs == nil {
			h.fail(w, errors.New("no fleet service configured"))
			return
		}
		fn(w, r)
	}
}

// caller is the request's user and app session. The session is checked
// again, without marking it used, before each host of a run.
func caller(r *http.Request) fleet.Caller {
	sess, _ := sessionFrom(r.Context())
	live, _ := liveFrom(r.Context())
	c := fleet.Caller{UserID: sess.User.ID, Username: sess.User.Username, SessionKey: live.key}
	if live.check != nil {
		check := live.check
		c.Session = func(ctx context.Context) error {
			s, err := check(ctx, false)
			if err == nil && s.User.ID != sess.User.ID {
				return errors.New("the session belongs to another user")
			}
			return err
		}
	}
	return c
}

type previewRequest struct {
	Command string `json:"command"`
	Targets struct {
		HostIDs       []string        `json:"hostIds"`
		SmartFolderID string          `json:"smartFolderId"`
		Filter        json.RawMessage `json:"filter"`
	} `json:"targets"`
	Options struct {
		Concurrency    int    `json:"concurrency"`
		TimeoutSeconds int    `json:"timeoutSeconds"`
		RerunOf        string `json:"rerunOf"`
		// Macro is the macro the command was expanded from (T9.5),
		// recorded in the run's start event.
		Macro *macroRefJSON `json:"macro"`
	} `json:"options"`
}

type targetJSON struct {
	HostID      string `json:"hostId"`
	HostName    string `json:"hostName"`
	Environment string `json:"environment"`
	EndpointID  string `json:"endpointId,omitempty"`
	Address     string `json:"address,omitempty"`
	Port        int    `json:"port,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

func toTargets(ts []fleet.Target) []targetJSON {
	out := make([]targetJSON, 0, len(ts))
	for _, t := range ts {
		out = append(out, targetJSON{HostID: t.HostID, HostName: t.HostName, Environment: t.Environment,
			EndpointID: t.EndpointID, Address: t.Address, Port: t.Port, Reason: t.Reason})
	}
	return out
}

func (h *runHandlers) preview(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var in previewRequest
	if !decodeJSONMax(w, r, &in, maxPreviewBody) {
		return
	}
	t := fleet.Targets{HostIDs: in.Targets.HostIDs, SmartFolderID: in.Targets.SmartFolderID}
	if len(in.Targets.Filter) > 0 && string(in.Targets.Filter) != "null" {
		f, ok := parseFilter(w, in.Targets.Filter)
		if !ok {
			return
		}
		t.Filter = &f
	}
	if in.Options.TimeoutSeconds < 0 || in.Options.TimeoutSeconds > 1800 {
		h.fail(w, fleet.ErrInvalidOptions)
		return
	}
	o := fleet.Options{Concurrency: in.Options.Concurrency, Timeout: time.Duration(in.Options.TimeoutSeconds) * time.Second,
		RerunOf: in.Options.RerunOf}
	if m := in.Options.Macro; m != nil {
		if checkMacroRef(w, r, h.macros, h.logger, m) != "" {
			return
		}
		o.Macro = &fleet.MacroRef{ID: m.ID, Revision: m.Revision}
	}
	res, err := h.runs.Preview(r.Context(), caller(r), ws, in.Command, t, o)
	if err != nil {
		h.fail(w, err)
		return
	}
	warnings := []string{}
	if res.Prod {
		warnings = append(warnings, "prod")
	}
	if res.Destructive {
		warnings = append(warnings, "destructive")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"previewId": res.ID, "expiresAt": res.ExpiresAt.UTC().Format(time.RFC3339),
		"hosts": toTargets(res.Hosts), "skipped": toTargets(res.Skipped), "warnings": warnings,
		"prod": res.Prod, "destructive": res.Destructive,
		"options": map[string]any{"concurrency": res.Options.Concurrency,
			"timeoutSeconds": int(res.Options.Timeout / time.Second), "rerunOf": res.Options.RerunOf},
	})
}

func (h *runHandlers) start(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var in struct {
		PreviewID          string `json:"previewId"`
		ConfirmEnvironment string `json:"confirmEnvironment"`
		ConfirmDestructive bool   `json:"confirmDestructive"`
	}
	if !decodeJSONMax(w, r, &in, 1<<10) {
		return
	}
	id, err := h.runs.Start(r.Context(), caller(r), ws, in.PreviewID,
		fleet.Confirm{Environment: in.ConfirmEnvironment, Destructive: in.ConfirmDestructive})
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"id": id})
}

type fleetRunJSON struct {
	ID                   string  `json:"id"`
	UserID               string  `json:"userId"`
	Username             string  `json:"username"`
	HostCount            int     `json:"hostCount"`
	Concurrency          int     `json:"concurrency"`
	TimeoutSeconds       float64 `json:"timeoutSeconds"`
	ConfirmedEnvironment bool    `json:"confirmedEnvironment"`
	ConfirmedDestructive bool    `json:"confirmedDestructive"`
	RerunOf              *string `json:"rerunOf"`
	// Scheduled: a schedule of this user started it, not a person.
	Scheduled     bool    `json:"scheduled"`
	StartedAt     string  `json:"startedAt"`
	EndedAt       *string `json:"endedAt"`
	Status        string  `json:"status"`
	OutputBytes   int64   `json:"outputBytes"`
	CommandSHA256 string  `json:"commandSha256"`
	TargetsSHA256 string  `json:"targetsSha256"`
}

func toFleetRunJSON(i fleet.RunInfo) fleetRunJSON {
	j := fleetRunJSON{ID: i.ID, UserID: i.UserID, Username: i.Username, HostCount: i.HostCount, Concurrency: i.Concurrency,
		TimeoutSeconds: i.Timeout.Seconds(), ConfirmedEnvironment: i.ConfirmedEnvironment,
		ConfirmedDestructive: i.ConfirmedDestructive, StartedAt: i.StartedAt.UTC().Format(time.RFC3339),
		Scheduled: i.ScheduleID != "", Status: i.Status, OutputBytes: i.OutputBytes, CommandSHA256: i.CommandSHA256, TargetsSHA256: i.TargetsSHA256}
	if i.RerunOf != "" {
		v := i.RerunOf
		j.RerunOf = &v
	}
	j.EndedAt = timeJSON(i.EndedAt)
	return j
}

func timeJSON(t *time.Time) *string {
	if t == nil {
		return nil
	}
	v := t.UTC().Format(time.RFC3339)
	return &v
}

func (h *runHandlers) list(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	runs, err := h.runs.List(r.Context(), actor(r), ws)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := make([]fleetRunJSON, 0, len(runs))
	for _, i := range runs {
		out = append(out, toFleetRunJSON(i))
	}
	writeJSON(w, http.StatusOK, out)
}

type runHostJSON struct {
	Seq             int     `json:"seq"`
	HostID          string  `json:"hostId"`
	HostName        string  `json:"hostName"`
	Environment     string  `json:"environment"`
	EndpointID      string  `json:"endpointId"`
	ConnectionID    string  `json:"connectionId"`
	Status          string  `json:"status"`
	Reason          string  `json:"reason"`
	ExitCode        *int    `json:"exitCode"`
	StartedAt       *string `json:"startedAt"`
	EndedAt         *string `json:"endedAt"`
	OutputBytes     int64   `json:"outputBytes"`
	OutputTruncated bool    `json:"outputTruncated"`
	OutputSHA256    string  `json:"outputSha256"`
	// Head is the start of the output as text; invalid UTF-8 becomes
	// U+FFFD. The client shows it as literal text only.
	Head string `json:"head"`
	// Steps are a runbook run's steps that started on the host, without
	// heads; absent for a Run Command run.
	Steps []runStepJSON `json:"steps,omitempty"`
}

// runStepJSON is one step of one host of a runbook run. Head is set by the
// host steps route only.
type runStepJSON struct {
	Index           int     `json:"index"`
	Status          string  `json:"status"`
	Reason          string  `json:"reason"`
	ExitCode        *int    `json:"exitCode"`
	StartedAt       *string `json:"startedAt"`
	EndedAt         *string `json:"endedAt"`
	DurationMS      int64   `json:"durationMs"`
	OutputBytes     int64   `json:"outputBytes"`
	OutputTruncated bool    `json:"outputTruncated"`
	OutputSHA256    string  `json:"outputSha256"`
	FileSHA256      string  `json:"fileSha256"`
	Head            *string `json:"head,omitempty"`
}

type runbookInfoJSON struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Revision       int               `json:"revision"`
	BatchSize      int               `json:"batchSize"`
	MaxFailPercent int               `json:"maxFailPercent"`
	Steps          []runStepNameJSON `json:"steps"`
}

type runStepNameJSON struct {
	Index int    `json:"index"`
	Name  string `json:"name"`
	Kind  string `json:"kind"`
}

func toRunStepsJSON(steps []fleet.StepInfo, heads bool) []runStepJSON {
	if steps == nil {
		return nil
	}
	out := make([]runStepJSON, 0, len(steps))
	for _, st := range steps {
		j := runStepJSON{Index: st.Index, Status: st.Status, Reason: st.Reason, ExitCode: st.ExitCode,
			StartedAt: timeJSON(st.StartedAt), EndedAt: timeJSON(st.EndedAt), DurationMS: st.Duration.Milliseconds(),
			OutputBytes: st.OutputBytes, OutputTruncated: st.OutputTruncated, OutputSHA256: st.OutputSHA256,
			FileSHA256: st.FileSHA256}
		if heads {
			v := string(st.Head)
			j.Head = &v
		}
		clear(st.Head)
		out = append(out, j)
	}
	return out
}

func toRunHostJSON(x fleet.HostInfo) runHostJSON {
	j := runHostJSON{Seq: x.Seq, HostID: x.HostID, HostName: x.HostName,
		Environment: x.Environment, EndpointID: x.EndpointID, ConnectionID: x.ConnectionID, Status: x.Status,
		Reason: x.Reason, ExitCode: x.ExitCode, StartedAt: timeJSON(x.StartedAt), EndedAt: timeJSON(x.EndedAt),
		OutputBytes: x.OutputBytes, OutputTruncated: x.OutputTruncated, OutputSHA256: x.OutputSHA256,
		Head: string(x.Head)}
	clear(x.Head)
	return j
}

func (h *runHandlers) get(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	run, err := h.runs.Get(r.Context(), actor(r), ws, r.PathValue("run"))
	if err != nil {
		h.fail(w, err)
		return
	}
	hosts := make([]runHostJSON, 0, len(run.Hosts))
	for _, x := range run.Hosts {
		j := toRunHostJSON(x)
		j.Steps = toRunStepsJSON(x.Steps, false)
		hosts = append(hosts, j)
	}
	out := map[string]any{"run": toFleetRunJSON(run.RunInfo), "command": run.Command, "hosts": hosts}
	if rb := run.Runbook; rb != nil {
		steps := make([]runStepNameJSON, 0, len(rb.Steps))
		for _, st := range rb.Steps {
			steps = append(steps, runStepNameJSON{Index: st.Index, Name: st.Name, Kind: st.Kind})
		}
		out["runbook"] = runbookInfoJSON{ID: rb.RunbookID, Name: rb.Name, Revision: rb.Revision, BatchSize: rb.BatchSize,
			MaxFailPercent: rb.MaxFailPercent, Steps: steps}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// hostSteps answers one host of a runbook run with its steps and the start
// of each step's output.
func (h *runHandlers) hostSteps(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	x, err := h.runs.HostSteps(r.Context(), actor(r), ws, r.PathValue("run"), r.PathValue("host"))
	if err != nil {
		h.fail(w, err)
		return
	}
	j := toRunHostJSON(x)
	steps := toRunStepsJSON(x.Steps, true)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"host": j, "steps": steps})
}

// stepPathValue is the {step} of a path: 0 to 49 in plain decimal, else -1,
// which the service refuses as not found (and audits).
func stepPathValue(r *http.Request) int {
	v := r.PathValue("step")
	if v == "" || len(v) > 2 || (len(v) == 2 && v[0] == '0') {
		return -1
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 || n > 49 {
		return -1
	}
	return n
}

// stepOutput answers one step's whole output, served as output is: never
// rendered, a text/plain attachment with nosniff, no-store and a sandboxing
// CSP (T66).
func (h *runHandlers) stepOutput(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	runID, step := r.PathValue("run"), stepPathValue(r)
	_, data, err := h.runs.StepOutput(r.Context(), actor(r), ws, runID, r.PathValue("host"), step)
	if err != nil {
		h.fail(w, err)
		return
	}
	hd := w.Header()
	hd.Set("Content-Type", "text/plain; charset=utf-8")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	hd.Set("Content-Length", strconv.Itoa(len(data)))
	hd.Set("Content-Disposition", attachment("run-"+runID+"-"+r.PathValue("host")+"-step-"+strconv.Itoa(step)+".txt"))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
	clear(data)
}

func (h *runHandlers) cancel(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	if err := h.runs.Cancel(r.Context(), actor(r), ws, r.PathValue("run")); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// output answers one host's whole output, checked before the first byte
// (T9.3 Decision 6). It is never rendered: a text/plain attachment with
// nosniff, no-store and a sandboxing CSP (T66).
func (h *runHandlers) output(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	runID := r.PathValue("run")
	_, data, err := h.runs.Output(r.Context(), actor(r), ws, runID, r.PathValue("host"))
	if err != nil {
		h.fail(w, err)
		return
	}
	hd := w.Header()
	hd.Set("Content-Type", "text/plain; charset=utf-8")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	hd.Set("Content-Length", strconv.Itoa(len(data)))
	hd.Set("Content-Disposition", attachment("run-"+runID+"-"+r.PathValue("host")+".txt"))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
	clear(data)
}

type fleetPolicyJSON struct {
	RetentionDays int `json:"retentionDays"`
}

func (h *runHandlers) policy(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	p, err := h.runs.Policy(r.Context(), ws)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, fleetPolicyJSON(p))
}

func (h *runHandlers) setPolicy(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var in fleetPolicyJSON
	if !decodeJSONMax(w, r, &in, 1<<10) {
		return
	}
	p, err := h.runs.SetPolicy(r.Context(), actor(r), ws, fleet.Policy(in))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, fleetPolicyJSON(p))
}

// writeCode answers an error with a machine-readable code next to the
// message, for the errors the UI branches on.
func writeCode(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": message, "code": code})
}

// fail maps a fleet error to a status and a constant message.
func (h *runHandlers) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, fleet.ErrInvalidCommand), errors.Is(err, fleet.ErrInvalidTargets),
		errors.Is(err, fleet.ErrTooManyTargets), errors.Is(err, fleet.ErrInvalidOptions),
		errors.Is(err, fleet.ErrInvalidRerunOf), errors.Is(err, fleet.ErrInvalidPolicy):
		writeError(w, http.StatusBadRequest, sentence(err))
	case errors.Is(err, inventory.ErrInvalidFilter):
		writeError(w, http.StatusBadRequest, "The filter is not valid.")
	case errors.Is(err, inventory.ErrNotFound):
		writeError(w, http.StatusBadRequest, "No such smart folder.")
	case errors.Is(err, fleet.ErrNoRunnableHosts):
		writeCode(w, http.StatusUnprocessableEntity, "no_runnable_hosts", sentence(err))
	case errors.Is(err, fleet.ErrPreviewNotFound):
		writeCode(w, http.StatusGone, "preview_gone", sentence(err))
	case errors.Is(err, fleet.ErrTargetsChanged):
		writeCode(w, http.StatusConflict, "targets_changed", sentence(err))
	case errors.Is(err, fleet.ErrConfirmProd):
		writeCode(w, http.StatusPreconditionRequired, "confirm_environment", sentence(err))
	case errors.Is(err, fleet.ErrConfirmDestruct):
		writeCode(w, http.StatusPreconditionRequired, "confirm_destructive", sentence(err))
	case errors.Is(err, fleet.ErrRunning), errors.Is(err, fleet.ErrRateLimited):
		writeError(w, http.StatusTooManyRequests, sentence(err))
	case errors.Is(err, fleet.ErrNotFound):
		writeError(w, http.StatusNotFound, "No such run.")
	case errors.Is(err, fleet.ErrNotRunning), errors.Is(err, fleet.ErrInProgress):
		writeError(w, http.StatusConflict, sentence(err))
	case errors.Is(err, fleet.ErrTampered):
		writeError(w, http.StatusUnprocessableEntity, "The stored run failed its integrity check. It may have been changed on disk.")
	case errors.Is(err, fleet.ErrNoSpace):
		writeError(w, http.StatusInsufficientStorage, "The server has no room to store more run output. An admin must free disk space or shorten the retention.")
	case errors.Is(err, fleet.ErrBusy):
		writeError(w, http.StatusServiceUnavailable, "Too many outputs are being read. Try again shortly.")
	case errors.Is(err, fleet.ErrClosing):
		writeError(w, http.StatusServiceUnavailable, "The server is shutting down.")
	case errors.Is(err, vault.ErrSealed):
		writeError(w, http.StatusServiceUnavailable, "The vault is sealed. An admin must unseal it first.")
	case errors.Is(err, rbac.ErrForbidden):
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
	case errors.Is(err, rbac.ErrNotMember):
		writeError(w, http.StatusNotFound, "No such workspace.")
	default:
		h.logger.Error("serving runs", "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
	}
	if errors.Is(err, fleet.ErrNotAudited) {
		h.logger.Error("fleet failure event not written")
	}
}

// sentence is err's constant text as a sentence.
func sentence(err error) string {
	for _, e := range []error{fleet.ErrInvalidCommand, fleet.ErrInvalidTargets, fleet.ErrTooManyTargets,
		fleet.ErrInvalidOptions, fleet.ErrInvalidRerunOf, fleet.ErrInvalidPolicy, fleet.ErrNoRunnableHosts,
		fleet.ErrPreviewNotFound, fleet.ErrTargetsChanged, fleet.ErrConfirmProd, fleet.ErrConfirmDestruct,
		fleet.ErrRunning, fleet.ErrRateLimited, fleet.ErrNotRunning, fleet.ErrInProgress} {
		if errors.Is(err, e) {
			msg := e.Error()
			return string(msg[0]-'a'+'A') + msg[1:] + "."
		}
	}
	return "The request was refused."
}
