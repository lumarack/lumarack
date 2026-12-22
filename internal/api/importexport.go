package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// ImportExport is what the HTTP layer needs from the importexport service
// (T6.1b). The service checks every permission through rbac.Authorize and
// audits exports and imports, refusals included.
type ImportExport interface {
	Export(ctx context.Context, actorID, workspaceID, format string, out func(name, contentType string, size int64) io.Writer) error
	Preview(ctx context.Context, actorID, workspaceID string, o ie.Options, body io.Reader) (ie.Preview, error)
	Import(ctx context.Context, actorID, workspaceID string, o ie.Options, planHash string, body io.Reader) (ie.Preview, error)
}

// maxImportBody is the import body bound (T38). The body reader allows one
// byte more, so that the service's own bound refuses, and audits, a file
// that is too large.
var maxImportBody = ie.DefaultLimits.MaxBytes

type importExportHandlers struct {
	s      ImportExport
	logger *slog.Logger
	// dialog opens the desktop's native Save panel (desktop mode only).
	dialog SaveDialog
	// dialogOpen is set while a Save panel is open.
	dialogOpen atomic.Bool
}

// SaveDialog opens the desktop's native Save panel with a suggested file
// name and returns the path the user chose, or "" when they cancelled. The
// path comes from the operating system's panel, never from the page.
type SaveDialog func(ctx context.Context, name string) (string, error)

func (h *importExportHandlers) register(rt *router) {
	const base = "/api/workspaces/{workspace}"
	// Viewers may export: the file holds nothing the host list does not
	// show (T6.1 Decision 9).
	rt.stream("GET "+base+"/export", workspace(rbac.PermView), h.with(h.export))
	if rt.desktop {
		// The Save panel for WebViews without showSaveFilePicker (macOS
		// and Linux, T10.4): a stream route because the answer waits for
		// the user, longer than the API's request timeout.
		rt.stream("POST "+base+"/export/dialog", workspace(rbac.PermView), h.with(h.exportDialog))
	}
	rt.handle("POST "+base+"/import/preview", workspace(rbac.PermEdit), h.with(h.preview))
	rt.handle("POST "+base+"/import", workspace(rbac.PermEdit), h.with(h.importFile))
}

func (h *importExportHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if h.s == nil {
			h.fail(w, "serving import and export", errors.New("no import and export service configured"))
			return
		}
		fn(w, r)
	}
}

func (h *importExportHandlers) export(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	format, ok := oneQuery(r, "format")
	if !ok || (format != ie.FormatCSV && format != ie.FormatJSON) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Choose the json or csv format.", "code": "invalid"})
		return
	}
	started := false
	err := h.s.Export(r.Context(), actor(r), ws, format, func(name, contentType string, size int64) io.Writer {
		started = true
		w.Header().Set("Content-Type", contentType)
		// The exact size: a download that ends short is a transport error
		// for the browser or WebView, never a complete-looking file (T8.D4).
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.Header().Set("Content-Disposition", attachment(name))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		return &deadlineWriter{w: w, rc: http.NewResponseController(w), end: time.Now().Add(maxExportTime)}
	})
	if err != nil {
		if started {
			// The status is sent; the download ends short.
			h.logger.Warn("writing inventory export", "workspace_id", ws, "err", err)
			return
		}
		h.fail(w, "exporting inventory", err)
	}
}

// maxExportTime bounds writing one export, so a slow reader cannot hold
// an export slot (T38).
const maxExportTime = 2 * time.Minute

// errExportTime ends an export that took longer than maxExportTime.
var errExportTime = errors.New("export took too long")

// deadlineWriter extends the write deadline of a streaming route while
// data moves, never past end.
type deadlineWriter struct {
	w   io.Writer
	rc  *http.ResponseController
	end time.Time
}

func (d *deadlineWriter) Write(p []byte) (int, error) {
	now := time.Now()
	if !now.Before(d.end) {
		return 0, errExportTime
	}
	next := now.Add(streamIdle)
	if next.After(d.end) {
		next = d.end
	}
	_ = d.rc.SetWriteDeadline(next)
	return d.w.Write(p)
}

// importOptions reads the options from the query: each at most once, and
// nothing else.
func importOptions(r *http.Request, withPlan bool) (ie.Options, string, bool) {
	q := r.URL.Query()
	allowed := map[string]bool{"format": true, "folder": true, "on_conflict": true, "plan": withPlan}
	for k, v := range q {
		if !allowed[k] || len(v) != 1 {
			return ie.Options{}, "", false
		}
	}
	o := ie.Options{Format: q.Get("format"), FolderID: q.Get("folder"), OnConflict: q.Get("on_conflict")}
	if o.OnConflict == "" {
		o.OnConflict = ie.OnConflictSkip
	}
	plan := q.Get("plan")
	return o, plan, !withPlan || plan != ""
}

// importBody checks the content type and returns the bounded body.
func importBody(w http.ResponseWriter, r *http.Request) (io.Reader, bool) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/octet-stream" {
		writeError(w, http.StatusUnsupportedMediaType, "Send the file as application/octet-stream.")
		return nil, false
	}
	return http.MaxBytesReader(w, r.Body, maxImportBody+1), true
}

type issueJSON struct {
	Line  int    `json:"line"`
	Field string `json:"field"`
	Code  string `json:"code"`
	Ref   string `json:"ref,omitempty"`
}

type previewJSON struct {
	FoldersCreated int         `json:"folders_created"`
	HostsCreated   int         `json:"hosts_created"`
	HostsSkipped   int         `json:"hosts_skipped"`
	HostsCopied    int         `json:"hosts_copied"`
	Endpoints      int         `json:"endpoints"`
	ErrorCount     int         `json:"error_count"`
	WarningCount   int         `json:"warning_count"`
	Errors         []issueJSON `json:"errors"`
	Warnings       []issueJSON `json:"warnings"`
	PlanHash       string      `json:"plan_hash,omitempty"`
	// Error and Code are set when an import is refused.
	Error string `json:"error,omitempty"`
	Code  string `json:"code,omitempty"`
}

func issues(in []ie.Issue) []issueJSON {
	out := make([]issueJSON, 0, len(in))
	for _, i := range in {
		out = append(out, issueJSON{Line: i.Line, Field: i.Field, Code: i.Code, Ref: i.Ref})
	}
	return out
}

func toPreviewJSON(p ie.Preview) previewJSON {
	return previewJSON{FoldersCreated: p.FoldersCreated, HostsCreated: p.HostsCreated, HostsSkipped: p.HostsSkipped, HostsCopied: p.HostsCopied,
		Endpoints: p.Endpoints, ErrorCount: p.ErrorCount, WarningCount: p.WarningCount, Errors: issues(p.Errors),
		Warnings: issues(p.Warnings), PlanHash: p.PlanHash}
}

func (h *importExportHandlers) preview(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	o, _, ok := importOptions(r, false)
	if !ok {
		h.fail(w, "", ie.ErrInvalidOptions)
		return
	}
	body, ok := importBody(w, r)
	if !ok {
		return
	}
	p, err := h.s.Preview(r.Context(), actor(r), ws, o, body)
	if err != nil {
		h.fail(w, "previewing import", err)
		return
	}
	writeJSON(w, http.StatusOK, toPreviewJSON(p))
}

func (h *importExportHandlers) importFile(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	o, plan, ok := importOptions(r, true)
	if !ok {
		h.fail(w, "", ie.ErrInvalidOptions)
		return
	}
	body, ok := importBody(w, r)
	if !ok {
		return
	}
	p, err := h.s.Import(r.Context(), actor(r), ws, o, plan, body)
	switch {
	case err == nil:
		out := toPreviewJSON(p)
		out.PlanHash = ""
		writeJSON(w, http.StatusOK, out)
	case errors.Is(err, ie.ErrInvalid):
		out := toPreviewJSON(p)
		out.PlanHash, out.Error, out.Code = "", "The file has errors; nothing was imported.", "invalid"
		writeJSON(w, http.StatusUnprocessableEntity, out)
	default:
		h.fail(w, "importing", err)
	}
}

func (h *importExportHandlers) fail(w http.ResponseWriter, doing string, err error) {
	var status int
	var code, msg string
	var fe *ie.FileError
	var tooLarge *http.MaxBytesError
	switch {
	case errors.Is(err, ie.ErrNotAudited):
		status = 0
	case errors.Is(err, ie.ErrTooLarge), errors.As(err, &tooLarge):
		status, code, msg = http.StatusRequestEntityTooLarge, "too_large", "The file exceeds a size, row or line bound."
	case errors.As(err, &fe):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "The file is not valid in this format.",
			"code": "invalid", "line": fe.Line})
		return
	case errors.Is(err, ie.ErrNotFound), errors.Is(err, rbac.ErrNotMember):
		status, code, msg = http.StatusNotFound, "not_found", "No such folder in this workspace."
	case errors.Is(err, rbac.ErrForbidden):
		status, code, msg = http.StatusForbidden, "forbidden", "You do not have permission to do this."
	case errors.Is(err, ie.ErrInvalidOptions):
		status, code, msg = http.StatusBadRequest, "invalid", "The format, folder, conflict mode or plan is not valid."
	case errors.Is(err, ie.ErrChanged):
		status, code, msg = http.StatusConflict, "changed", "The workspace or file changed since the preview. Preview again."
	case errors.Is(err, ie.ErrBusy):
		status, code, msg = http.StatusConflict, "busy", "Another import or export of this workspace is running."
	}
	if status == 0 {
		h.logger.Error(doing, "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
		return
	}
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}
