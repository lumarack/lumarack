package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/recording"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Recordings is what the HTTP layer needs from the recording service
// (T8.D3). The service authorizes and audits again.
type Recordings interface {
	Policy(ctx context.Context, workspaceID string) (recording.Policy, error)
	SetPolicy(ctx context.Context, actorID, workspaceID string, p recording.Policy) (recording.Policy, error)
	Plan(ctx context.Context, actorID, username, workspaceID, hostID string) (recording.Plan, error)
	PlanSerial(ctx context.Context, actorID, username, workspaceID, hostID, portLabel string) (recording.Plan, error)
	PlanLocal(ctx context.Context, actorID, username, workspaceID, shellLabel string) (recording.Plan, error)
	Start(ctx context.Context, p recording.Plan, endpointID, connectionID string, size recording.Size) (*recording.Recorder, error)
	List(ctx context.Context, actorID, workspaceID string) ([]recording.Info, error)
	Read(ctx context.Context, actorID, workspaceID, recID string, use recording.Use) (recording.Info, []byte, error)
}

// recordingHandlers serves the recording policy and the recordings.
type recordingHandlers struct {
	rec    Recordings
	logger *slog.Logger
	// dir is where the files are, for instance admins; open shows it in the
	// file manager (desktop only).
	dir  string
	open func(dir string) error
}

func (h *recordingHandlers) register(rt *router) {
	rt.handle("GET /api/recordings/folder", instance(rbac.PermManageSettings), h.folder)
	if h.open != nil {
		rt.handle("POST /api/desktop/recordings/open", instance(rbac.PermManageSettings), h.openFolder)
	}
	rt.handle("GET /api/workspaces/{workspace}/recording-policy", workspace(rbac.PermView), h.policy)
	rt.handle("PUT /api/workspaces/{workspace}/recording-policy", workspace(rbac.PermManageWorkspace), h.setPolicy)
	// Scoped members see their own recordings only (T10.1b2c, Decision 6).
	rt.handle("GET /api/workspaces/{workspace}/recordings", workspace(rbac.PermView).scopedOwn(), h.list)
	rt.stream("GET /api/workspaces/{workspace}/recordings/{recording}/cast", workspace(rbac.PermView).scopedOwn(), h.cast)
}

// folder tells an instance admin where the recordings are stored. Everyone
// else learns only that they are encrypted on the server.
func (h *recordingHandlers) folder(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"path": h.dir, "canOpen": h.open != nil && h.dir != ""})
}

// openFolder opens that folder and no other: the request names none.
func (h *recordingHandlers) openFolder(w http.ResponseWriter, _ *http.Request) {
	if err := h.open(h.dir); err != nil {
		h.logger.Warn("opening the recordings folder", "err", err)
		writeError(w, http.StatusBadGateway, "The folder could not be opened. Open it in your file manager.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type policyJSON struct {
	Mode          string `json:"mode"`
	RetentionDays int    `json:"retentionDays"`
}

func (h *recordingHandlers) policy(w http.ResponseWriter, r *http.Request) {
	if h.rec == nil {
		h.fail(w, errors.New("no recording service configured"))
		return
	}
	ws, _ := workspaceFrom(r.Context())
	p, err := h.rec.Policy(r.Context(), ws)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, policyJSON{Mode: string(p.Mode), RetentionDays: p.RetentionDays})
}

func (h *recordingHandlers) setPolicy(w http.ResponseWriter, r *http.Request) {
	if h.rec == nil {
		h.fail(w, errors.New("no recording service configured"))
		return
	}
	ws, _ := workspaceFrom(r.Context())
	var in policyJSON
	if !decodeJSONMax(w, r, &in, 1<<10) {
		return
	}
	p, err := h.rec.SetPolicy(r.Context(), actor(r), ws, recording.Policy{Mode: recording.Mode(in.Mode), RetentionDays: in.RetentionDays})
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, policyJSON{Mode: string(p.Mode), RetentionDays: p.RetentionDays})
}

// recordingJSON is one recording in a list: metadata only.
type recordingJSON struct {
	ID          string  `json:"id"`
	UserID      string  `json:"userId"`
	Username    string  `json:"username"`
	HostID      string  `json:"hostId"`
	HostName    string  `json:"hostName"`
	Environment string  `json:"environment"`
	EndpointID  string  `json:"endpointId"`
	Connection  string  `json:"connection"`
	StartedAt   string  `json:"startedAt"`
	EndedAt     *string `json:"endedAt"`
	Status      string  `json:"status"`
	EndReason   string  `json:"endReason"`
	SizeBytes   int64   `json:"sizeBytes"`
}

func (h *recordingHandlers) list(w http.ResponseWriter, r *http.Request) {
	if h.rec == nil {
		h.fail(w, errors.New("no recording service configured"))
		return
	}
	ws, _ := workspaceFrom(r.Context())
	infos, err := h.rec.List(r.Context(), actor(r), ws)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := make([]recordingJSON, 0, len(infos))
	for _, i := range infos {
		j := recordingJSON{ID: i.ID, UserID: i.UserID, Username: i.Username, HostID: i.HostID, HostName: i.HostName,
			Environment: i.Environment, EndpointID: i.EndpointID, Connection: i.Connection,
			StartedAt: i.StartedAt.UTC().Format(time.RFC3339), Status: i.Status, EndReason: i.EndReason,
			SizeBytes: i.SizeBytes}
		if i.EndedAt != nil {
			v := i.EndedAt.UTC().Format(time.RFC3339)
			j.EndedAt = &v
		}
		out = append(out, j)
	}
	writeJSON(w, http.StatusOK, out)
}

// cast answers a recording's .cast data, checked whole before the first
// byte (T8.D3 Decision 7). It is never rendered: a fixed content type,
// nosniff, a sandboxing CSP and no-store; download=1 adds an attachment
// disposition.
func (h *recordingHandlers) cast(w http.ResponseWriter, r *http.Request) {
	if h.rec == nil {
		h.fail(w, errors.New("no recording service configured"))
		return
	}
	ws, _ := workspaceFrom(r.Context())
	recID := r.PathValue("recording")
	use, contentType, ext := recording.UsePlay, "application/x-asciicast", ".cast"
	if v := r.URL.Query()["download"]; len(v) > 0 {
		switch {
		case len(v) == 1 && v[0] == "1":
			use = recording.UseDownload
		case len(v) == 1 && v[0] == "text":
			use, contentType, ext = recording.UseDownloadText, "text/plain; charset=utf-8", ".txt"
		default:
			writeError(w, http.StatusBadRequest, "download must be 1 or text.")
			return
		}
	}
	info, data, err := h.rec.Read(r.Context(), actor(r), ws, recID, use)
	if err != nil {
		h.fail(w, err)
		return
	}
	if use == recording.UseDownloadText {
		plain, err := recording.Text(data)
		clear(data)
		if err != nil {
			h.fail(w, err)
			return
		}
		data = plain
	}
	hd := w.Header()
	hd.Set("Content-Type", contentType)
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	hd.Set("Content-Length", strconv.Itoa(len(data)))
	hd.Set("X-Recording-Status", info.Status)
	if use != recording.UsePlay {
		hd.Set("Content-Disposition", attachment("recording-"+info.ID+ext))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
	clear(data)
}

// fail maps a recording error to a status and a constant message.
func (h *recordingHandlers) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, recording.ErrNotFound):
		writeError(w, http.StatusNotFound, "No such recording.")
	case errors.Is(err, recording.ErrInvalidPolicy):
		writeError(w, http.StatusBadRequest, "Choose off, prod or all, and a retention of 1 to 3650 days.")
	case errors.Is(err, recording.ErrInProgress):
		writeError(w, http.StatusConflict, "The recording is still running.")
	case errors.Is(err, recording.ErrTampered):
		writeError(w, http.StatusUnprocessableEntity, "The recording failed its integrity check. It may have been changed on disk.")
	case errors.Is(err, recording.ErrMissing):
		writeError(w, http.StatusGone, "The recording's file is missing on the server.")
	case errors.Is(err, recording.ErrBusy):
		writeError(w, http.StatusServiceUnavailable, "Too many recordings are being read. Try again shortly.")
	case errors.Is(err, vault.ErrSealed):
		writeError(w, http.StatusServiceUnavailable, "The vault is sealed. An admin must unseal it first.")
	case errors.Is(err, rbac.ErrForbidden):
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
	case errors.Is(err, rbac.ErrNotMember):
		writeError(w, http.StatusNotFound, "No such workspace.")
	default:
		h.logger.Error("serving recordings", "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
	}
	if errors.Is(err, recording.ErrNotAudited) {
		h.logger.Error("recording failure event not written")
	}
}
