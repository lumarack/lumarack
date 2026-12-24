package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/csvsafe"
)

// AuditReader is what the audit page needs from the audit log (R0.14). It
// checks no permission: the router does, for the view a route builds.
type AuditReader interface {
	Head(ctx context.Context) (audit.Head, error)
	Search(ctx context.Context, v audit.View, f audit.Filter, before int64, limit int) ([]audit.Found, error)
	CountUpTo(ctx context.Context, v audit.View, f audit.Filter, limit int) (int, error)
	Each(ctx context.Context, v audit.View, f audit.Filter, last int64, fn func(audit.Found) error) error
	Verify(ctx context.Context, anchors ...audit.Head) (audit.Report, error)
	Connections(ctx context.Context, workspaceID string, from, to time.Time, limit int) ([]audit.Connection, error)
	QuietHosts(ctx context.Context, workspaceID string, since time.Time, limit int) ([]audit.QuietHost, error)
}

// ActionAuditExport is the audit action of exporting the audit log.
const ActionAuditExport = "audit.export"

// Bounds on what the audit page and the reports ask of the database at once
// (T178), for the whole server.
const (
	maxLogReads   = 4
	maxLogExports = 2
	// maxLogExportTime bounds one export in all.
	maxLogExportTime = 10 * time.Minute
	// verifyTimeout ends a check of the whole chain before the API's own
	// request timeout does.
	verifyTimeout = 25 * time.Second
)

// auditHandlers reads the audit log. Nothing here changes an event.
type auditHandlers struct {
	log    AuditReader
	audit  AuditLog
	logger *slog.Logger
	// reads and exports are the bounds above, shared with the reports.
	reads, exports chan struct{}
	verifying      chan struct{}
}

func newAuditHandlers(log AuditLog, logger *slog.Logger) *auditHandlers {
	reader, _ := log.(AuditReader)
	return &auditHandlers{log: reader, audit: log, logger: logger, reads: make(chan struct{}, maxLogReads),
		exports: make(chan struct{}, maxLogExports), verifying: make(chan struct{}, 1)}
}

func (h *auditHandlers) register(rt *router) {
	// Every event, those without a workspace included (T177).
	all := instance(rbac.PermViewInstanceAudit)
	rt.handle("GET /api/admin/audit", all, h.with(h.reads, h.list(instanceAudit)))
	rt.stream("GET /api/admin/audit/export", all, h.with(h.exports, h.export(instanceAudit)))
	rt.handle("POST /api/admin/audit/verify", all, h.with(h.verifying, h.verify))
	// The events of one workspace: its admins only.
	ws := workspace(rbac.PermViewAudit)
	rt.handle("GET /api/workspaces/{workspace}/audit", ws, h.with(h.reads, h.list(workspaceAudit)))
	rt.stream("GET /api/workspaces/{workspace}/audit/export", ws, h.with(h.exports, h.export(workspaceAudit)))
}

// auditView builds the view a route's permission allows.
type auditView func(r *http.Request) audit.View

func instanceAudit(*http.Request) audit.View { return audit.InstanceView() }

func workspaceAudit(r *http.Request) audit.View {
	ws, _ := workspaceFrom(r.Context())
	return audit.WorkspaceView(ws)
}

// with runs fn while it holds one of slots.
func (h *auditHandlers) with(slots chan struct{}, fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if h.log == nil {
			h.fail(w, "reading the audit log", errors.New("no audit log configured"))
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.Header().Set("Retry-After", "2")
			writeErrorCode(w, http.StatusTooManyRequests, "busy", "The audit log is being read by others. Try again in a moment.")
			return
		}
		fn(w, r)
	}
}

const msgAuditFilter = "The filter is not valid."

// auditQuery reads the filter from the query: each parameter at most once,
// and no other, so that a mistyped one never widens what is shown.
func auditQuery(q url.Values, more ...string) (audit.Filter, bool) {
	var f audit.Filter
	known := map[string]func(string) bool{
		"from":      func(v string) bool { return queryTime(v, &f.From) },
		"to":        func(v string) bool { return queryTime(v, &f.To) },
		"user":      func(v string) bool { f.User = v; return true },
		"host":      func(v string) bool { f.Host = v; return true },
		"action":    func(v string) bool { f.Action = v; return true },
		"result":    func(v string) bool { f.Result = v; return true },
		"workspace": func(v string) bool { f.Workspace = v; return true },
	}
	for _, m := range more {
		known[m] = func(string) bool { return true }
	}
	for k, v := range q {
		set, ok := known[k]
		if !ok || len(v) != 1 || v[0] != "" && !set(v[0]) {
			return audit.Filter{}, false
		}
	}
	return f, f.Validate() == nil
}

func queryTime(v string, to *time.Time) bool {
	t, err := time.Parse(time.RFC3339, v)
	// Years outside the log's own format would not compare as text.
	if err != nil || t.UTC().Year() < 1 || t.UTC().Year() > 9999 {
		return false
	}
	*to = t
	return true
}

type auditRefJSON struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

type auditEventJSON struct {
	Seq       int64           `json:"seq"`
	Time      string          `json:"time"`
	User      *auditRefJSON   `json:"user"`
	Workspace *auditRefJSON   `json:"workspace"`
	Host      *auditRefJSON   `json:"host"`
	Target    string          `json:"target"`
	Action    string          `json:"action"`
	Result    string          `json:"result"`
	Details   json.RawMessage `json:"details"`
	// Intact is false for an event that does not match its own hash.
	Intact bool `json:"intact"`
}

func toAuditEventJSON(e audit.Found) auditEventJSON {
	ref := func(id, name string) *auditRefJSON {
		if id == "" {
			return nil
		}
		return &auditRefJSON{ID: id, Name: name}
	}
	details := json.RawMessage(e.Details)
	if !json.Valid(details) {
		details = json.RawMessage(`{}`)
	}
	return auditEventJSON{Seq: e.Seq, Time: e.TS, User: ref(e.UserID, e.Username), Workspace: ref(e.WorkspaceID, e.Workspace),
		Host: ref(e.HostID, e.Host), Target: e.Target, Action: e.Action, Result: e.Result, Details: details, Intact: e.Intact}
}

// list answers one page of events, newest first.
func (h *auditHandlers) list(view auditView) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f, ok := auditQuery(q, "before", "limit")
		before, limit := int64(0), audit.DefaultPage
		if v := q.Get("before"); ok && v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			before, ok = n, err == nil && n > 0
		}
		if v := q.Get("limit"); ok && v != "" {
			n, err := strconv.Atoi(v)
			limit, ok = n, err == nil && n > 0 && n <= audit.MaxPage
		}
		if !ok {
			writeError(w, http.StatusBadRequest, msgAuditFilter)
			return
		}
		list, err := h.log.Search(r.Context(), view(r), f, before, limit)
		if err != nil {
			h.fail(w, "reading the audit log", err)
			return
		}
		out := make([]auditEventJSON, 0, len(list))
		for _, e := range list {
			out = append(out, toAuditEventJSON(e))
		}
		next := int64(0)
		if len(list) == limit {
			next = list[len(list)-1].Seq
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": out, "next": next})
	}
}

var auditCSVHeader = []string{"seq", "time", "user", "user_id", "workspace", "workspace_id", "host", "host_id",
	"action", "result", "target", "details"}

// export streams every event the filter matches, as CSV or as the JSON
// lines `lumarack audit verify-export` reads. It is audited before the first
// byte, with the filter and the number of events, and holds the events up
// to that moment. More than audit.MaxExport are refused, never cut off.
func (h *auditHandlers) export(view auditView) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f, ok := auditQuery(q, "format")
		format := q.Get("format")
		if !ok || format != "csv" && format != "json" {
			writeError(w, http.StatusBadRequest, msgAuditFilter)
			return
		}
		v := view(r)
		head, err := h.log.Head(r.Context())
		if err != nil {
			h.fail(w, "exporting the audit log", err)
			return
		}
		n, err := h.log.CountUpTo(r.Context(), v, f, audit.MaxExport)
		if err != nil {
			h.fail(w, "exporting the audit log", err)
			return
		}
		if n > audit.MaxExport {
			writeErrorCode(w, http.StatusBadRequest, "too_many",
				"The filter matches more than 100,000 events. Choose a shorter time range.")
			return
		}
		ws, _ := workspaceFrom(r.Context())
		details := map[string]any{"format": format, "events": n}
		for k, s := range map[string]string{"user": f.User, "host": f.Host, "action": f.Action, "result": f.Result,
			"workspace": f.Workspace, "from": q.Get("from"), "to": q.Get("to")} {
			if s != "" {
				details[k] = s
			}
		}
		if !auditedExport(w, r, h.audit, h.logger, audit.Event{UserID: actor(r), WorkspaceID: ws, Target: "audit",
			Action: ActionAuditExport, Result: "success", Details: details}) {
			return
		}
		name, ctype := "lumarack-audit-"+time.Now().UTC().Format("20060102-150405"), "text/csv; charset=utf-8"
		if format == "json" {
			name, ctype = name+".jsonl", "application/x-ndjson"
		} else {
			name += ".csv"
		}
		sendExport(w, r, h.logger, name, ctype, func(bw *bufio.Writer) error {
			if format == "csv" {
				csvsafe.WriteRow(bw, auditCSVHeader)
			}
			return h.log.Each(r.Context(), v, f, head.Seq, func(e audit.Found) error {
				if format == "json" {
					line, err := e.JSONLine()
					if err != nil {
						return err
					}
					_, err = bw.Write(line)
					return err
				}
				csvsafe.WriteValues(bw, strconv.FormatInt(e.Seq, 10), e.TS, e.Username, e.UserID, e.Workspace, e.WorkspaceID,
					e.Host, e.HostID, e.Action, e.Result, e.Target, e.Details)
				return nil
			})
		})
	}
}

// auditedExport writes ev, without which nothing is sent.
func auditedExport(w http.ResponseWriter, r *http.Request, log AuditLog, logger *slog.Logger, ev audit.Event) bool {
	ctx, cancel := detach(r.Context())
	defer cancel()
	if err := log.Append(ctx, ev); err != nil {
		logger.Error("writing audit event", "action", ev.Action, "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong. Try again.")
		return false
	}
	return true
}

// sendExport sends what fn writes as a download. When fn fails, the
// connection is cut off, so that a short file never looks complete.
func sendExport(w http.ResponseWriter, _ *http.Request, logger *slog.Logger, name, ctype string, fn func(*bufio.Writer) error) {
	hd := w.Header()
	hd.Set("Cache-Control", "no-store")
	hd.Set("Content-Type", ctype)
	hd.Set("Content-Disposition", attachment(name))
	hd.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	bw := bufio.NewWriterSize(&deadlineWriter{w: w, rc: http.NewResponseController(w), end: time.Now().Add(maxLogExportTime)}, 32<<10)
	err := fn(bw)
	if err == nil {
		err = bw.Flush()
	}
	if err != nil {
		logger.Warn("sending an export", "err", err)
		panic(http.ErrAbortHandler)
	}
}

type auditVerifyJSON struct {
	OK       bool   `json:"ok"`
	Events   int64  `json:"events"`
	Head     string `json:"head"`
	BrokenAt int64  `json:"brokenAt,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// verify checks the whole hash chain, one check at a time.
func (h *auditHandlers) verify(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), verifyTimeout)
	defer cancel()
	rep, err := h.log.Verify(ctx)
	if err != nil {
		if ctx.Err() != nil {
			writeErrorCode(w, http.StatusServiceUnavailable, "too_long",
				"The log is too long to check here. Run “lumarack audit verify” on the server.")
			return
		}
		h.fail(w, "verifying the audit log", err)
		return
	}
	writeJSON(w, http.StatusOK, auditVerifyJSON{OK: rep.OK(), Events: rep.Events, Head: rep.Head.String(),
		BrokenAt: rep.BrokenAt, Reason: rep.Reason})
}

func (h *auditHandlers) fail(w http.ResponseWriter, doing string, err error) {
	switch {
	case errors.Is(err, audit.ErrInvalidFilter):
		writeError(w, http.StatusBadRequest, msgAuditFilter)
	case errors.Is(err, context.DeadlineExceeded):
		writeErrorCode(w, http.StatusServiceUnavailable, "too_long", "The search took too long. Choose a shorter time range or another filter.")
	default:
		h.logger.Error(doing, "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong. Try again.")
	}
}
