package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/runbook"
)

// Runbooks is what the HTTP layer needs from the runbook store (T10.2a).
// Every method takes the user from the session and the workspace from the
// checked path (T12). The router checks the permission of each route
// through rbac.Authorize: view to read, manage_workspace to write
// (Decision 5). Nothing here runs a runbook.
type Runbooks interface {
	List(ctx context.Context, workspaceID string) ([]runbook.Summary, error)
	Get(ctx context.Context, workspaceID, runbookID string) (runbook.Runbook, error)
	Revisions(ctx context.Context, workspaceID, runbookID string) ([]runbook.Revision, error)
	Create(ctx context.Context, actorID, workspaceID, body string) (runbook.Runbook, error)
	Update(ctx context.Context, actorID, workspaceID, runbookID string, revision int, body string) (runbook.Runbook, error)
	Delete(ctx context.Context, actorID, workspaceID, runbookID string) error
	PutFile(ctx context.Context, actorID, workspaceID, runbookID string, revision int, name string, content []byte) (runbook.Runbook, error)
	DeleteFile(ctx context.Context, actorID, workspaceID, runbookID string, revision int, name string) (runbook.Runbook, error)
}

const (
	// maxRunbookRequest bounds a create or update request: the 64 KiB body,
	// escaped as JSON (at most six bytes a byte) and its envelope.
	maxRunbookRequest = 6*runbook.MaxBodyBytes + 1024
)

// runbookHandlers serves runbooks. No body, file or value is logged.
type runbookHandlers struct {
	runbooks Runbooks
	logger   *slog.Logger
}

func (h *runbookHandlers) register(rt *router) {
	const base = "/api/workspaces/{workspace}/runbooks"
	view := workspace(rbac.PermView)
	admin := workspace(rbac.PermManageWorkspace)
	// The list, one runbook and its file names serve scoped members (T10.1),
	// without the targets block and the raw text, which can name folders,
	// tags and environments they cannot see (T10.2 review M1). The raw text,
	// the revisions and the writes stay workspace-wide: scoped members are
	// refused. Nothing here names a host.
	rt.handle("GET "+base, view.scopedOwn(), h.with(h.list))
	rt.handle("POST "+base, admin, h.with(h.create))
	rt.handle("GET "+base+"/{runbook}", view.scopedOwn(), h.with(h.read))
	rt.handle("PUT "+base+"/{runbook}", admin, h.with(h.update))
	rt.handle("DELETE "+base+"/{runbook}", admin, h.with(h.remove))
	rt.handle("GET "+base+"/{runbook}/yaml", view, h.with(h.yaml))
	rt.handle("GET "+base+"/{runbook}/revisions", view, h.with(h.revisions))
	rt.handle("GET "+base+"/{runbook}/files", view.scopedOwn(), h.with(h.files))
	rt.handle("PUT "+base+"/{runbook}/files/{file}", admin, h.with(h.putFile))
	rt.handle("DELETE "+base+"/{runbook}/files/{file}", admin, h.with(h.deleteFile))
}

func (h *runbookHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.runbooks == nil {
			writeError(w, http.StatusInternalServerError, "Runbooks are not available.")
			return
		}
		fn(w, r)
	}
}

type runbookParamJSON struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
}

type runbookTargetsJSON struct {
	Tags        []string `json:"tags"`
	Environment []string `json:"environment"`
	Folder      string   `json:"folder"`
}

type runbookStrategyJSON struct {
	BatchSize      int `json:"batchSize"`
	MaxFailPercent int `json:"maxFailPercent"`
	TimeoutSeconds int `json:"timeoutSeconds"`
}

type runbookCopyJSON struct {
	File string `json:"file"`
	Dest string `json:"dest"`
	Mode string `json:"mode"`
}

type runbookStepJSON struct {
	Name           string           `json:"name"`
	Run            string           `json:"run,omitempty"`
	Copy           *runbookCopyJSON `json:"copy,omitempty"`
	Sudo           bool             `json:"sudo"`
	TimeoutSeconds int              `json:"timeoutSeconds"`
}

// runbookSpecJSON is a parsed runbook. Targets is nil for scoped members.
type runbookSpecJSON struct {
	Name        string              `json:"name"`
	Description string              `json:"description"`
	Params      []runbookParamJSON  `json:"params"`
	Targets     *runbookTargetsJSON `json:"targets"`
	Strategy    runbookStrategyJSON `json:"strategy"`
	Steps       []runbookStepJSON   `json:"steps"`
}

type runbookFileJSON struct {
	Name   string `json:"name"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
}

// runbookJSON is a runbook as the client reads it. Body is "" and
// Spec.Targets nil for a scoped member.
type runbookJSON struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Revision       int               `json:"revision"`
	Body           string            `json:"body"`
	BodySHA256     string            `json:"bodySha256"`
	ManifestSHA256 string            `json:"manifestSha256"`
	Spec           runbookSpecJSON   `json:"spec"`
	Files          []runbookFileJSON `json:"files"`
	Missing        []string          `json:"missing"`
	UpdatedBy      string            `json:"updatedBy"`
	UpdatedByName  string            `json:"updatedByName"`
	UpdatedAt      string            `json:"updatedAt"`
}

func filesJSON(fs []runbook.File) []runbookFileJSON {
	out := make([]runbookFileJSON, 0, len(fs))
	for _, f := range fs {
		out = append(out, runbookFileJSON{Name: f.Name, Size: f.Size, SHA256: f.SHA256})
	}
	return out
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func toRunbookJSON(rb runbook.Runbook, scoped bool) runbookJSON {
	sp := rb.Spec
	spec := runbookSpecJSON{Name: sp.Name, Description: sp.Description, Params: []runbookParamJSON{},
		Strategy: runbookStrategyJSON{BatchSize: sp.Strategy.BatchSize, MaxFailPercent: sp.Strategy.MaxFailPercent,
			TimeoutSeconds: int(sp.Strategy.Timeout / time.Second)},
		Steps: []runbookStepJSON{}}
	for _, p := range sp.Params {
		spec.Params = append(spec.Params, runbookParamJSON{Name: p.Name, Pattern: p.Pattern})
	}
	if sp.Targets != nil && !scoped {
		spec.Targets = &runbookTargetsJSON{Tags: orEmpty(sp.Targets.Tags), Environment: orEmpty(sp.Targets.Environment),
			Folder: sp.Targets.Folder}
	}
	for _, st := range sp.Steps {
		j := runbookStepJSON{Name: st.Name, Run: st.Run, Sudo: st.Sudo, TimeoutSeconds: int(st.Timeout / time.Second)}
		if st.Copy != nil {
			j.Copy = &runbookCopyJSON{File: st.Copy.File, Dest: st.Copy.Dest, Mode: st.Copy.Mode}
		}
		spec.Steps = append(spec.Steps, j)
	}
	out := runbookJSON{ID: rb.ID, Name: rb.Name, Revision: rb.Revision, BodySHA256: rb.BodySHA256,
		ManifestSHA256: rb.ManifestSHA256, Spec: spec, Files: filesJSON(rb.Files), Missing: orEmpty(rb.Missing),
		UpdatedBy: rb.UpdatedBy, UpdatedByName: rb.UpdatedByName, UpdatedAt: rb.UpdatedAt.UTC().Format(time.RFC3339)}
	if !scoped {
		out.Body = rb.Body
	}
	return out
}

type runbookSummaryJSON struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	Revision       int    `json:"revision"`
	Steps          int    `json:"steps"`
	Params         int    `json:"params"`
	Files          int    `json:"files"`
	Missing        int    `json:"missing"`
	ManifestSHA256 string `json:"manifestSha256"`
	UpdatedBy      string `json:"updatedBy"`
	UpdatedByName  string `json:"updatedByName"`
	UpdatedAt      string `json:"updatedAt"`
}

// runbookID returns the path's runbook ID, or answers 404 for anything that
// cannot be one.
func runbookID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("runbook")
	if !macroIDPattern.MatchString(id) {
		writeError(w, http.StatusNotFound, "No such runbook.")
		return "", false
	}
	return id, true
}

func (h *runbookHandlers) list(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	all, err := h.runbooks.List(r.Context(), ws)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := make([]runbookSummaryJSON, 0, len(all))
	for _, s := range all {
		out = append(out, runbookSummaryJSON{ID: s.ID, Name: s.Name, Description: s.Description, Revision: s.Revision,
			Steps: s.Steps, Params: s.Params, Files: s.Files, Missing: s.Missing, ManifestSHA256: s.ManifestSHA256,
			UpdatedBy: s.UpdatedBy, UpdatedByName: s.UpdatedByName, UpdatedAt: s.UpdatedAt.UTC().Format(time.RFC3339)})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"runbooks": out})
}

// runbookBody is a create or update request. Revision is the revision an
// update applies to.
type runbookBody struct {
	Body     *string `json:"body"`
	Revision *int    `json:"revision"`
}

func (h *runbookHandlers) create(w http.ResponseWriter, r *http.Request) {
	var body runbookBody
	if !decodeJSONMax(w, r, &body, maxRunbookRequest) {
		return
	}
	if body.Body == nil || body.Revision != nil {
		writeError(w, http.StatusBadRequest, "Send the runbook's YAML as body.")
		return
	}
	ws, _ := workspaceFrom(r.Context())
	rb, err := h.runbooks.Create(r.Context(), actor(r), ws, *body.Body)
	if err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, toRunbookJSON(rb, false))
}

func (h *runbookHandlers) read(w http.ResponseWriter, r *http.Request) {
	id, ok := runbookID(w, r)
	if !ok {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	rb, err := h.runbooks.Get(r.Context(), ws, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, toRunbookJSON(rb, visibleFrom(r.Context()).Scoped()))
}

func (h *runbookHandlers) update(w http.ResponseWriter, r *http.Request) {
	id, ok := runbookID(w, r)
	if !ok {
		return
	}
	var body runbookBody
	if !decodeJSONMax(w, r, &body, maxRunbookRequest) {
		return
	}
	if body.Body == nil || body.Revision == nil {
		writeError(w, http.StatusBadRequest, "Send the revision the change applies to and the runbook's YAML as body.")
		return
	}
	ws, _ := workspaceFrom(r.Context())
	rb, err := h.runbooks.Update(r.Context(), actor(r), ws, id, *body.Revision, *body.Body)
	if err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, toRunbookJSON(rb, false))
}

func (h *runbookHandlers) remove(w http.ResponseWriter, r *http.Request) {
	id, ok := runbookID(w, r)
	if !ok {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	if err := h.runbooks.Delete(r.Context(), actor(r), ws, id); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// yaml serves the runbook's stored text as a download that no browser
// renders or sniffs.
func (h *runbookHandlers) yaml(w http.ResponseWriter, r *http.Request) {
	id, ok := runbookID(w, r)
	if !ok {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	rb, err := h.runbooks.Get(r.Context(), ws, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	hd := w.Header()
	hd.Set("Content-Type", "text/plain; charset=utf-8")
	hd.Set("Content-Disposition", `attachment; filename="runbook-`+id+`.yaml"`)
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	hd.Set("Content-Length", strconv.Itoa(len(rb.Body)))
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, rb.Body)
}

type runbookRevisionJSON struct {
	Revision       int               `json:"revision"`
	Name           string            `json:"name"`
	Body           string            `json:"body"`
	BodySHA256     string            `json:"bodySha256"`
	ManifestSHA256 string            `json:"manifestSha256"`
	Files          []runbookFileJSON `json:"files"`
	UpdatedBy      string            `json:"updatedBy"`
	UpdatedByName  string            `json:"updatedByName"`
	UpdatedAt      string            `json:"updatedAt"`
}

func (h *runbookHandlers) revisions(w http.ResponseWriter, r *http.Request) {
	id, ok := runbookID(w, r)
	if !ok {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	revs, err := h.runbooks.Revisions(r.Context(), ws, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := make([]runbookRevisionJSON, 0, len(revs))
	for _, v := range revs {
		out = append(out, runbookRevisionJSON{Revision: v.Revision, Name: v.Name, Body: v.Body, BodySHA256: v.BodySHA256,
			ManifestSHA256: v.ManifestSHA256, Files: filesJSON(v.Files), UpdatedBy: v.UpdatedBy,
			UpdatedByName: v.UpdatedByName, UpdatedAt: v.UpdatedAt.UTC().Format(time.RFC3339)})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"revisions": out})
}

func (h *runbookHandlers) files(w http.ResponseWriter, r *http.Request) {
	id, ok := runbookID(w, r)
	if !ok {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	rb, err := h.runbooks.Get(r.Context(), ws, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"revision": rb.Revision, "files": filesJSON(rb.Files), "missing": orEmpty(rb.Missing)})
}

// fileRevision reads the one query value a file write takes, the revision
// the change applies to, and nothing else.
func fileRevision(w http.ResponseWriter, r *http.Request) (int, bool) {
	q := r.URL.Query()
	rev, err := strconv.Atoi(q.Get("revision"))
	if len(q) != 1 || len(q["revision"]) != 1 || err != nil || rev < 1 {
		writeError(w, http.StatusBadRequest, "Send the revision the change applies to as ?revision=.")
		return 0, false
	}
	return rev, true
}

func (h *runbookHandlers) putFile(w http.ResponseWriter, r *http.Request) {
	id, ok := runbookID(w, r)
	if !ok {
		return
	}
	rev, ok := fileRevision(w, r)
	if !ok {
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/octet-stream" {
		writeError(w, http.StatusUnsupportedMediaType, "Send the file as application/octet-stream.")
		return
	}
	// A file over the limit ends the read with an error; nothing is kept.
	content, err := io.ReadAll(http.MaxBytesReader(w, r.Body, runbook.MaxFileBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "The file is larger than 1 MiB.")
			return
		}
		writeError(w, http.StatusBadRequest, "The file could not be read.")
		return
	}
	ws, _ := workspaceFrom(r.Context())
	rb, err := h.runbooks.PutFile(r.Context(), actor(r), ws, id, rev, r.PathValue("file"), content)
	if err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, toRunbookJSON(rb, false))
}

func (h *runbookHandlers) deleteFile(w http.ResponseWriter, r *http.Request) {
	id, ok := runbookID(w, r)
	if !ok {
		return
	}
	rev, ok := fileRevision(w, r)
	if !ok {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	rb, err := h.runbooks.DeleteFile(r.Context(), actor(r), ws, id, rev, r.PathValue("file"))
	if err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, toRunbookJSON(rb, false))
}

// fail maps a runbook error to a status and a constant message, with a
// code for the ones the client branches on. A refused text answers the
// line, the column and a constant reason, never the text itself. The log
// line carries the error, which names a place, never a value.
func (h *runbookHandlers) fail(w http.ResponseWriter, err error) {
	var pe *runbook.ParseError
	switch {
	case errors.Is(err, runbook.ErrNotFound):
		writeError(w, http.StatusNotFound, "No such runbook.")
	case errors.Is(err, runbook.ErrSecret) && errors.As(err, &pe):
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "secret", "line": pe.Line, "column": pe.Column,
			"error": "The text looks like it holds a secret. Runbooks and their files are stored in plaintext and read by every member; keep passwords and keys out of them."})
	case errors.Is(err, runbook.ErrInvalid) && errors.As(err, &pe):
		writeJSON(w, http.StatusBadRequest, map[string]any{"code": "invalid", "line": pe.Line, "column": pe.Column,
			"reason": pe.Reason, "error": "The runbook is not valid: " + pe.Reason + "."})
	case errors.Is(err, runbook.ErrFileInvalid):
		writeCode(w, http.StatusBadRequest, "file_invalid", "A file name has 1 to 64 letters, digits, dots, dashes or underscores, and a file is at most 1 MiB.")
	case errors.Is(err, runbook.ErrFileLimit):
		writeCode(w, http.StatusConflict, "file_limit", "A runbook has at most "+strconv.Itoa(runbook.MaxFiles)+
			" files of 4 MiB in all.")
	case errors.Is(err, runbook.ErrNameTaken):
		writeCode(w, http.StatusConflict, "name_taken", "A runbook of that name exists. Choose another name.")
	case errors.Is(err, runbook.ErrTooMany):
		writeCode(w, http.StatusConflict, "too_many", "There are too many runbooks here ("+strconv.Itoa(runbook.MaxPerWorkspace)+
			"). Delete one first.")
	case errors.Is(err, runbook.ErrChanged):
		writeCode(w, http.StatusConflict, "runbook_changed", "The runbook was changed by someone else. Reload it and try again.")
	default:
		h.logger.Error("serving runbooks", "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
	}
	if errors.Is(err, runbook.ErrNotAudited) {
		h.logger.Error("runbook failure event not written")
	}
}
