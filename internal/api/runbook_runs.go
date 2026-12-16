package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/lumarack/lumarack/internal/core/fleet"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/runbook"
)

// RunbookRuns is what the HTTP layer needs to run a runbook (T10.2b): the
// dry run and the start, both bound to the caller's user, session and
// workspace. The service authorizes (run_fleet, per host for a scoped
// member) and audits again. The start is the only way a runbook runs: no
// schedule, trigger or token reaches StartRunbook (TestRunbookStartCallers).
type RunbookRuns interface {
	PreviewRunbook(ctx context.Context, c fleet.Caller, workspaceID string, q fleet.RunbookPreviewRequest) (fleet.RunbookPreviewResult, error)
	StartRunbook(ctx context.Context, c fleet.Caller, workspaceID, previewID string, cf fleet.Confirm) (string, error)
}

// runbookRunHandlers serves the preview and the start of a runbook run.
type runbookRunHandlers struct {
	runs   RunbookRuns
	logger *slog.Logger
}

func (h *runbookRunHandlers) register(rt *router) {
	view := workspace(rbac.PermView)
	// view on the routes, as for Run Command: the service needs run_fleet
	// and checks it on every host, so a folder-scoped member reaches only
	// the hosts they may run on (T10.1b2c). The start is a body on a route
	// of its own so that a preview of a command and one of a runbook can
	// never be started through each other's route.
	rt.handle("POST /api/workspaces/{workspace}/runbooks/{runbook}/preview", view.scopedOwn(), h.with(h.preview))
	rt.handle("POST /api/workspaces/{workspace}/runbook-runs", view.scopedOwn(), h.with(h.start))
}

func (h *runbookRunHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.runs == nil {
			writeError(w, http.StatusInternalServerError, "Runbook runs are not available.")
			return
		}
		fn(w, r)
	}
}

type runbookPreviewRequest struct {
	Revision int               `json:"revision"`
	Params   map[string]string `json:"params"`
	Targets  *struct {
		HostIDs       []string        `json:"hostIds"`
		SmartFolderID string          `json:"smartFolderId"`
		Filter        json.RawMessage `json:"filter"`
	} `json:"targets"`
	Concurrency int `json:"concurrency"`
}

type runbookStepViewJSON struct {
	Index          int    `json:"index"`
	Name           string `json:"name"`
	Kind           string `json:"kind"`
	Sudo           bool   `json:"sudo"`
	TimeoutSeconds int    `json:"timeoutSeconds"`
	Command        string `json:"command,omitempty"`
	File           string `json:"file,omitempty"`
	FileSHA256     string `json:"fileSha256,omitempty"`
	FileSize       int    `json:"fileSize,omitempty"`
	Dest           string `json:"dest,omitempty"`
	Mode           string `json:"mode,omitempty"`
	Destructive    bool   `json:"destructive"`
}

func (h *runbookRunHandlers) preview(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var in runbookPreviewRequest
	if !decodeJSONMax(w, r, &in, maxPreviewBody) {
		return
	}
	q := fleet.RunbookPreviewRequest{RunbookID: r.PathValue("runbook"), Revision: in.Revision, Params: in.Params,
		Concurrency: in.Concurrency}
	if in.Targets != nil {
		t := fleet.Targets{HostIDs: in.Targets.HostIDs, SmartFolderID: in.Targets.SmartFolderID}
		if len(in.Targets.Filter) > 0 && string(in.Targets.Filter) != "null" {
			f, ok := parseFilter(w, in.Targets.Filter)
			if !ok {
				return
			}
			t.Filter = &f
		}
		q.Targets = &t
	}
	res, err := h.runs.PreviewRunbook(r.Context(), caller(r), ws, q)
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
	steps := make([]runbookStepViewJSON, 0, len(res.Steps))
	for _, s := range res.Steps {
		steps = append(steps, runbookStepViewJSON{Index: s.Index, Name: s.Name, Kind: s.Kind, Sudo: s.Sudo,
			TimeoutSeconds: int(s.Timeout / time.Second), Command: s.Command, File: s.File, FileSHA256: s.FileSHA256,
			FileSize: s.FileSize, Dest: s.Dest, Mode: s.Mode, Destructive: s.Destructive})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"previewId": res.ID, "expiresAt": res.ExpiresAt.UTC().Format(time.RFC3339),
		"runbook": map[string]any{"id": res.RunbookID, "name": res.Name, "revision": res.Revision,
			"manifestSha256": res.ManifestSHA256},
		"hosts": toTargets(res.Hosts), "skipped": toTargets(res.Skipped), "batches": res.Batches, "steps": steps,
		"strategy": map[string]int{"batchSize": res.Strategy.BatchSize, "maxFailPercent": res.Strategy.MaxFailPercent,
			"timeoutSeconds": int(res.Strategy.Timeout / time.Second)},
		"concurrency": res.Concurrency, "warnings": warnings, "prod": res.Prod, "destructive": res.Destructive,
	})
}

func (h *runbookRunHandlers) start(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var in struct {
		PreviewID          string `json:"previewId"`
		ConfirmEnvironment string `json:"confirmEnvironment"`
		ConfirmDestructive bool   `json:"confirmDestructive"`
	}
	if !decodeJSONMax(w, r, &in, 1<<10) {
		return
	}
	id, err := h.runs.StartRunbook(r.Context(), caller(r), ws, in.PreviewID,
		fleet.Confirm{Environment: in.ConfirmEnvironment, Destructive: in.ConfirmDestructive})
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"id": id})
}

// fail maps a runbook run error to a status and a constant message; the
// errors it does not know are Run Command's.
func (h *runbookRunHandlers) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, runbook.ErrNotFound):
		writeError(w, http.StatusNotFound, "No such runbook.")
	case errors.Is(err, fleet.ErrRunbookChanged):
		writeCode(w, http.StatusConflict, "runbook_changed", "The runbook changed since the preview. Preview again.")
	case errors.Is(err, fleet.ErrRunbookFiles):
		writeCode(w, http.StatusConflict, "files_missing", "The runbook copies files that are not attached. Attach them first.")
	case errors.Is(err, runbook.ErrParam):
		writeCode(w, http.StatusBadRequest, "invalid_params", "A parameter value is missing, unknown or not valid.")
	case errors.Is(err, runbook.ErrTooLong), errors.Is(err, fleet.ErrSpecTooLarge):
		writeCode(w, http.StatusBadRequest, "too_large", "The expanded steps are too long.")
	case errors.Is(err, fleet.ErrRunbooksOff):
		writeError(w, http.StatusServiceUnavailable, "Runbook runs are not available.")
	default:
		(&runHandlers{logger: h.logger}).fail(w, err)
	}
}
