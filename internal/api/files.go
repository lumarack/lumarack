package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"strings"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/transfer"
)

// The two-sided file view (R0.11): changes and the editor on a host, and
// transfer jobs between two hosts or, on the desktop, a host and a folder
// of this computer.

// Bounds of the file view's requests.
const (
	maxTextBody     = 8 << 20 // 1 MiB of text, escaped as JSON
	maxTransferBody = 512 << 10
	maxNames        = 1000
)

// transferFiles names the local side of a job; only the desktop has one.
type transferFiles interface {
	// FS is the folder the user opened with that ID.
	FS(folder string) (transfer.FS, error)
	// Code is the constant word for an error of this computer's files.
	Code(err error) string
}

type fileHandlers struct {
	sftp  *sftpHandlers
	jobs  *transfer.Jobs
	local transferFiles // nil in the server
	authz Authorizer
}

func (h *fileHandlers) register(rt *router) {
	const base = "/api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/sftp"
	connect := workspace(rbac.PermConnect).scopedHost("host")
	rt.handle("POST "+base+"/mkdir", connect, h.mkdir)
	rt.handle("POST "+base+"/rename", connect, h.rename)
	rt.handle("POST "+base+"/delete", connect, h.delete)
	rt.handle("POST "+base+"/chmod", connect, h.chmod)
	rt.handle("POST "+base+"/text", connect, h.readText)
	rt.handle("PUT "+base+"/text", connect, h.writeText)
	rt.handle("POST "+base+"/transfers", connect, h.start)
	own := workspace(rbac.PermConnect).scopedOwn()
	rt.handle("GET /api/workspaces/{workspace}/transfers", own, h.list)
	rt.handle("DELETE /api/workspaces/{workspace}/transfers", own, h.clear)
	rt.handle("DELETE /api/workspaces/{workspace}/transfers/{job}", own, h.cancel)
}

// change runs one change on the request's connection.
func (h *fileHandlers) change(w http.ResponseWriter, r *http.Request, fn func(*sshx.Files) error) {
	if err := h.sftp.with(r, useRequest, fn); err != nil {
		h.sftp.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type fileName struct {
	Path string `json:"path"`
	Name string `json:"name"`
}

func (f fileName) valid() bool { return sshx.ValidPath(f.Path) == nil && sshx.ValidName(f.Name) == nil }

func (h *fileHandlers) mkdir(w http.ResponseWriter, r *http.Request) {
	var req fileName
	if !decodeJSONMax(w, r, &req, maxListBody) {
		return
	}
	if !req.valid() {
		h.sftp.fail(w, sshx.ErrBadPath)
		return
	}
	h.change(w, r, func(f *sshx.Files) error { return f.Mkdir(r.Context(), req.Path, req.Name) })
}

func (h *fileHandlers) rename(w http.ResponseWriter, r *http.Request) {
	var req struct {
		fileName
		To string `json:"to"`
	}
	if !decodeJSONMax(w, r, &req, maxListBody) {
		return
	}
	if !req.valid() || sshx.ValidName(req.To) != nil {
		h.sftp.fail(w, sshx.ErrBadPath)
		return
	}
	h.change(w, r, func(f *sshx.Files) error { return f.Rename(r.Context(), req.Path, req.Name, req.To) })
}

func (h *fileHandlers) delete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		fileName
		Recursive bool `json:"recursive"`
	}
	if !decodeJSONMax(w, r, &req, maxListBody) {
		return
	}
	if !req.valid() {
		h.sftp.fail(w, sshx.ErrBadPath)
		return
	}
	h.change(w, r, func(f *sshx.Files) error { return f.Delete(r.Context(), req.Path, req.Name, req.Recursive) })
}

func (h *fileHandlers) chmod(w http.ResponseWriter, r *http.Request) {
	var req struct {
		fileName
		Mode *uint32 `json:"mode"`
	}
	if !decodeJSONMax(w, r, &req, maxListBody) {
		return
	}
	if !req.valid() || req.Mode == nil || *req.Mode > 0o7777 {
		h.sftp.fail(w, sshx.ErrBadPath)
		return
	}
	h.change(w, r, func(f *sshx.Files) error { return f.Chmod(r.Context(), req.Path, req.Name, *req.Mode) })
}

type textJSON struct {
	Content string `json:"content"`
	Hash    string `json:"hash"`
}

func (h *fileHandlers) readText(w http.ResponseWriter, r *http.Request) {
	var req fileName
	if !decodeJSONMax(w, r, &req, maxListBody) {
		return
	}
	if !req.valid() {
		h.sftp.fail(w, sshx.ErrBadPath)
		return
	}
	var out textJSON
	err := h.sftp.with(r, useRequest, func(f *sshx.Files) error {
		t, err := f.ReadText(r.Context(), req.Path, req.Name)
		out = textJSON{Content: string(t.Content), Hash: t.Hash}
		return err
	})
	if err != nil {
		h.sftp.fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

func (h *fileHandlers) writeText(w http.ResponseWriter, r *http.Request) {
	var req struct {
		fileName
		textJSON
	}
	if !decodeJSONMax(w, r, &req, maxTextBody) {
		return
	}
	if !req.valid() || len(req.Hash) != 64 {
		h.sftp.fail(w, sshx.ErrBadPath)
		return
	}
	if len(req.Content) > sshx.MaxTextFile {
		h.sftp.fail(w, sshx.ErrNotText)
		return
	}
	var hash string
	err := h.sftp.with(r, useRequest, func(f *sshx.Files) error {
		var err error
		hash, err = f.WriteText(r.Context(), req.Path, req.Name, []byte(req.Content), req.Hash)
		return err
	})
	if err != nil {
		h.sftp.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"hash": hash})
}

// errNoConnection marks a file that failed because a side could not be
// reached at all, which ends the job.
var errNoConnection = errors.New("no connection")

// remoteSide is one host's side of a job. It keeps the context of the
// request that made the job, which says who asks: every connection is
// checked as that login's.
type remoteSide struct {
	h              *sftpHandlers
	who            context.Context
	host, endpoint string
}

func (s remoteSide) do(ctx context.Context, fn func(*sshx.Files) error) error {
	who, cancel := context.WithCancel(s.who)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	ran := false
	err := s.h.withEndpoint(who, s.host, s.endpoint, useJob, func(f *sshx.Files) error {
		ran = true
		return fn(f)
	})
	switch {
	case err == nil:
		return nil
	case !ran:
		return fmt.Errorf("%w: %w", errNoConnection, err)
	case errors.Is(err, sshx.ErrExists):
		return fmt.Errorf("%w: %w", transfer.ErrExists, err)
	}
	return err
}

func (s remoteSide) Join(dir, name string) string {
	return strings.TrimSuffix(dir, "/") + "/" + name
}

func (s remoteSide) List(ctx context.Context, dir string) (out []transfer.Entry, truncated bool, err error) {
	err = s.do(ctx, func(f *sshx.Files) error {
		l, err := f.List(ctx, dir)
		if err != nil {
			return err
		}
		truncated = l.Truncated
		for _, e := range l.Entries {
			out = append(out, transfer.Entry{Name: e.Name, Kind: e.Kind, Size: e.Size, Unsafe: e.Unsafe})
		}
		return nil
	})
	return out, truncated, err
}

func (s remoteSide) Mkdir(ctx context.Context, dir, name string) error {
	return s.do(ctx, func(f *sshx.Files) error { return f.Mkdir(ctx, dir, name) })
}

func (s remoteSide) Download(ctx context.Context, dir, name string, open func(int64) (io.Writer, error)) error {
	return s.do(ctx, func(f *sshx.Files) error {
		_, err := f.Download(ctx, s.Join(dir, name), func(_ string, size int64) (io.Writer, error) {
			w, err := open(size)
			return movingWriter{w, s.moved}, err
		})
		return err
	})
}

// Upload writes a new file in place. A file that is replaced is written
// next to it first, so that it stays whole until the copy is, also when
// both sides are the same file.
func (s remoteSide) Upload(ctx context.Context, dir, name string, size int64, overwrite bool, r io.Reader) error {
	r = movingReader{r, s.moved}
	return s.do(ctx, func(f *sshx.Files) error {
		if overwrite {
			_, err := f.ReplaceUpload(ctx, dir, name, size, r)
			return err
		}
		_, _, err := f.Upload(ctx, dir, name, size, false, r)
		return err
	})
}

// moved notes that data of a job passed, which keeps the login in use as a
// download does. A host that stopped answering moves none.
func (s remoteSide) moved() {
	sess, _ := sessionFrom(s.who)
	live, _ := liveFrom(s.who)
	ws, _ := workspaceFrom(s.who)
	s.h.reg.moved(filesKey{session: live.key, user: sess.User.ID, ws: ws, host: s.host, ep: s.endpoint})
}

type movingReader struct {
	r     io.Reader
	moved func()
}

func (m movingReader) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if n > 0 {
		m.moved()
	}
	return n, err
}

type movingWriter struct {
	w     io.Writer
	moved func()
}

func (m movingWriter) Write(p []byte) (int, error) {
	n, err := m.w.Write(p)
	if n > 0 {
		m.moved()
	}
	return n, err
}

// jobInfo is what a job is about, for the list.
type jobInfo struct {
	Names []string `json:"names"`
	// Receive says that the files come to the host of the request.
	Receive bool   `json:"receive"`
	Host    string `json:"host"`
	Dir     string `json:"dir"`
	// PeerHost is empty when the other side is a folder of this computer.
	PeerHost string `json:"peer_host,omitempty"`
	PeerDir  string `json:"peer_dir"`
}

type peerBody struct {
	Host     string `json:"host"`
	Endpoint string `json:"endpoint"`
	Folder   string `json:"folder"`
	Dir      string `json:"dir"`
}

// start queues a copy between the request's host and another one, or a
// folder of this computer.
func (h *fileHandlers) start(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Dir      string            `json:"dir"`
		Names    []string          `json:"names"`
		Peer     peerBody          `json:"peer"`
		Receive  bool              `json:"receive"`
		Conflict transfer.Conflict `json:"conflict"`
	}
	if !decodeJSONMax(w, r, &req, maxTransferBody) {
		return
	}
	bad := func() { writeError(w, http.StatusBadRequest, "The transfer is not valid.") }
	if len(req.Names) == 0 || len(req.Names) > maxNames || !req.Conflict.Valid() || sshx.ValidPath(req.Dir) != nil {
		bad()
		return
	}
	for _, n := range req.Names {
		if n == "" || len(n) > sshx.MaxNameBytes {
			bad()
			return
		}
	}
	local := req.Peer.Folder != ""
	if local == (req.Peer.Host != "" || req.Peer.Endpoint != "") {
		bad()
		return
	}
	who := context.WithoutCancel(r.Context())
	here := remoteSide{h: h.sftp, who: who, host: r.PathValue("host"), endpoint: r.PathValue("endpoint")}
	var peer transfer.FS
	if local {
		sess, _ := sessionFrom(r.Context())
		if h.local == nil || h.authz.Authorize(r.Context(), sess.User.ID, rbac.PermManageVault, "") != nil {
			writeError(w, http.StatusForbidden, "You do not have permission to do this.")
			return
		}
		folder, err := h.local.FS(req.Peer.Folder)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"code": h.local.Code(err),
				"error": "That folder is not open."})
			return
		}
		peer = folder
	} else {
		if sshx.ValidPath(req.Peer.Dir) != nil {
			bad()
			return
		}
		peer = remoteSide{h: h.sftp, who: who, host: req.Peer.Host, endpoint: req.Peer.Endpoint}
	}
	// Both sides are opened now, so that a side the user may not use is
	// refused here; connect checks each of them.
	sides := []remoteSide{here}
	if p, ok := peer.(remoteSide); ok {
		sides = append(sides, p)
	}
	for _, s := range sides {
		if err := h.sftp.withEndpoint(r.Context(), s.host, s.endpoint, useRequest,
			func(*sshx.Files) error { return nil }); err != nil {
			h.sftp.fail(w, err)
			return
		}
	}
	job := transfer.Request{From: here, FromDir: req.Dir, To: peer, ToDir: req.Peer.Dir, Names: req.Names,
		Conflict: req.Conflict, Fatal: fatalTransfer}
	if req.Receive {
		job.From, job.To, job.FromDir, job.ToDir = peer, here, req.Peer.Dir, req.Dir
	}
	info := jobInfo{Names: req.Names, Receive: req.Receive, Host: here.host, Dir: req.Dir,
		PeerHost: req.Peer.Host, PeerDir: req.Peer.Dir}
	out, err := h.jobs.Add(who, h.owner(r), job, info)
	if err != nil {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"code": "limit",
			"error": "Too many transfers are waiting. Wait for some to finish."})
		return
	}
	writeJSON(w, http.StatusAccepted, h.view(out))
}

// logJob puts what a job's record cannot say into the log, as a request's
// failure is.
func logJob(logger *slog.Logger) func(transfer.Job) {
	return func(j transfer.Job) {
		if logger == nil {
			return
		}
		errs := []error{j.Err}
		for _, f := range j.Progress.Failures {
			errs = append(errs, f.Err)
		}
		for _, err := range errs {
			if errors.Is(err, sshx.ErrNotAudited) {
				logger.Error("file transfer", "job", j.ID, "err", err)
				return
			}
		}
	}
}

// fatalTransfer reports an error after which no other file can follow.
func fatalTransfer(err error) bool {
	var abort sshx.Abort
	return errors.Is(err, errNoConnection) || errors.Is(err, sshx.ErrFilesClosed) || errors.As(err, &abort)
}

func (h *fileHandlers) owner(r *http.Request) transfer.Owner {
	sess, _ := sessionFrom(r.Context())
	live, _ := liveFrom(r.Context())
	ws, _ := workspaceFrom(r.Context())
	return transfer.Owner{Session: live.key, User: sess.User.ID, Workspace: ws}
}

type failureJSON struct {
	Name string `json:"name"`
	Code string `json:"code"`
	Left string `json:"left,omitempty"` // the copy a half-done change left beside it
}

type jobJSON struct {
	ID        string        `json:"id"`
	State     string        `json:"state"`
	Info      any           `json:"info"`
	Files     int           `json:"files"`
	FilesDone int           `json:"files_done"`
	Bytes     int64         `json:"bytes"`
	BytesDone int64         `json:"bytes_done"`
	Skipped   int           `json:"skipped"`
	Failed    int           `json:"failed"`
	Failures  []failureJSON `json:"failures"`
	Current   string        `json:"current,omitempty"`
	Code      string        `json:"code,omitempty"`
	Left      string        `json:"left,omitempty"`
}

// code is the constant word for why a file or job failed; nothing a host
// said reaches the page.
func (h *fileHandlers) code(err error) string {
	switch {
	case errors.Is(err, transfer.ErrTooMany):
		return "too_many"
	case errors.Is(err, transfer.ErrChanged):
		return "changed"
	case transfer.Stalled(err):
		return "timeout"
	}
	if h.local != nil {
		if c := h.local.Code(err); c != "" {
			return c
		}
	}
	switch {
	case errors.Is(err, transfer.ErrExists):
		return "exists"
	case errors.Is(err, transfer.ErrNotFound):
		return "no_such_file"
	}
	_, code, _ := sftpRefusal(err)
	return code
}

// leftName is the name, without its folder, of the copy that err says was
// left on the host, or "".
func leftName(err error) string {
	if left, ok := errors.AsType[*sshx.Left](err); ok {
		return path.Base(left.Name)
	}
	return ""
}

func (h *fileHandlers) view(j transfer.Job) jobJSON {
	p := j.Progress
	out := jobJSON{ID: j.ID, State: j.State, Info: j.Info, Files: p.Files, FilesDone: p.FilesDone, Bytes: p.Bytes,
		BytesDone: p.BytesDone, Skipped: p.Skipped, Failed: p.Failed, Failures: []failureJSON{}, Current: p.Current}
	for _, f := range p.Failures {
		out.Failures = append(out.Failures, failureJSON{Name: f.Name, Code: h.code(f.Err), Left: leftName(f.Err)})
	}
	if j.Err != nil {
		out.Code, out.Left = h.code(j.Err), leftName(j.Err)
	}
	return out
}

func (h *fileHandlers) list(w http.ResponseWriter, r *http.Request) {
	jobs := h.jobs.List(h.owner(r))
	out := make([]jobJSON, 0, len(jobs))
	for _, j := range jobs {
		out = append(out, h.view(j))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"transfers": out})
}

func (h *fileHandlers) clear(w http.ResponseWriter, r *http.Request) {
	h.jobs.Clear(h.owner(r))
	w.WriteHeader(http.StatusNoContent)
}

func (h *fileHandlers) cancel(w http.ResponseWriter, r *http.Request) {
	if !h.jobs.Cancel(h.owner(r), r.PathValue("job")) {
		writeError(w, http.StatusNotFound, "No such transfer.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
