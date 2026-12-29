package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// FilesOpener is what the HTTP layer needs from the sshx service for SFTP.
// The service checks connect again and audits every operation.
type FilesOpener interface {
	OpenFilesAsked(ctx context.Context, actorID, workspaceID, hostID, endpointID string, login *credential.Credential) (*sshx.Files, error)
}

// SFTP bounds.
const (
	// maxStreamUpload is the largest upload body.
	maxStreamUpload = sshx.MaxUploadSize
	// filesIdle closes a held connection without requests or transfers.
	filesIdle = 5 * time.Minute
	// filesCheckInterval is how often a held connection checks its
	// session, permission, vault and pins again.
	filesCheckInterval = 15 * time.Second
	// transferStall ends a transfer that moved no data for this long.
	transferStall = 60 * time.Second
	// transferMax bounds one transfer.
	transferMax         = 2 * time.Hour
	maxFilesPerUser     = 4
	maxFiles            = 64
	maxTransfersPerUser = 4
	filesOpensPerUser   = 20
	filesOpenWindow     = time.Minute
	maxListBody         = 8 << 10
)

const msgUploadTooLarge = "The file is too large: uploads are limited to 2 GiB."

var (
	errFilesLimit    = errors.New("sftp connection limit")
	errTransferLimit = errors.New("sftp transfer limit")
	errFilesRate     = errors.New("sftp open rate")
	errSessionEnded  = errors.New("session ended")
)

// sftpHandlers serves listing, download and upload on held SFTP
// connections, one per login session and endpoint.
type sftpHandlers struct {
	files   FilesOpener
	logger  *slog.Logger
	now     func() time.Time
	opens   *limiter
	reg     *filesRegistry
	checkIn time.Duration
	idle    time.Duration
	stall   time.Duration
	asked   *askedLogins
	tries   typedTries
}

func newSFTPHandlers(f FilesOpener, reg *filesRegistry, logger *slog.Logger, now func() time.Time) *sftpHandlers {
	return &sftpHandlers{files: f, logger: logger, now: now, reg: reg, asked: newAskedLogins(),
		opens:   newLimiter(filesOpensPerUser, filesOpenWindow, limiterKeys, now),
		checkIn: filesCheckInterval, idle: filesIdle, stall: transferStall}
}

func (h *sftpHandlers) register(rt *router) {
	const base = "/api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/sftp"
	rt.handle("POST "+base+"/list", workspace(rbac.PermConnect).scopedHost("host"), h.list)
	rt.stream("GET "+base+"/file", workspace(rbac.PermConnect).scopedHost("host"), h.download)
	rt.stream("PUT "+base+"/file", workspace(rbac.PermConnect).scopedHost("host"), h.upload)
}

type sftpEntry struct {
	Name       string    `json:"name"`
	Kind       string    `json:"kind"`
	Size       int64     `json:"size"`
	Mode       string    `json:"mode"`
	Modified   time.Time `json:"modified"`
	Target     string    `json:"target,omitempty"`
	TargetKind string    `json:"target_kind,omitempty"`
	Unsafe     bool      `json:"unsafe,omitempty"`
}

type sftpListing struct {
	Path      string      `json:"path"`
	Home      string      `json:"home"`
	Entries   []sftpEntry `json:"entries"`
	Truncated bool        `json:"truncated"`
}

// list answers POST …/sftp/list with {"path": …}; an empty path lists the
// home directory.
func (h *sftpHandlers) list(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
		// Login is the ticket of a typed login, for the connection this
		// request opens if there is none.
		Login string `json:"login"`
	}
	if !decodeJSONMax(w, r, &req, maxListBody) {
		return
	}
	if req.Login != "" {
		ws, _ := workspaceFrom(r.Context())
		live, _ := liveFrom(r.Context())
		c, ok := h.asked.take(req.Login, actor(r), live.key, ws, r.PathValue("host"), r.PathValue("endpoint"))
		if !ok {
			h.fail(w, errLoginTicket)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), askedForKey{}, &askedFor{login: c}))
		// Unused when the connection was open already.
		defer func() {
			if left := takeAsked(r.Context()); left != nil {
				left.Clear()
			}
		}()
	}
	if req.Path != "" && sshx.ValidPath(req.Path) != nil {
		h.fail(w, sshx.ErrBadPath)
		return
	}
	var out sftpListing
	err := h.with(r, useRequest, func(f *sshx.Files) error {
		l, err := f.List(r.Context(), req.Path)
		if err != nil {
			return err
		}
		out = sftpListing{Path: l.Path, Home: f.Home, Entries: make([]sftpEntry, 0, len(l.Entries)),
			Truncated: l.Truncated}
		for _, e := range l.Entries {
			out.Entries = append(out.Entries, sftpEntry{Name: e.Name, Kind: e.Kind, Size: e.Size, Mode: e.Mode,
				Modified: e.ModTime, Target: e.Target, TargetKind: e.TargetKind, Unsafe: e.Unsafe})
		}
		return nil
	})
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// download answers GET …/sftp/file?path=… with the file as an attachment
// that never renders: a fixed content type, nosniff and a safe filename
// (T21). Headers are sent once the file is open, so a refusal is a normal
// error; a failure after that aborts the response.
func (h *sftpHandlers) download(w http.ResponseWriter, r *http.Request) {
	p, ok := oneQuery(r, "path")
	if !ok || sshx.ValidPath(p) != nil {
		h.fail(w, sshx.ErrBadPath)
		return
	}
	tr := h.newTransfer(w, r)
	defer tr.finish()
	ctx := tr.ctx
	started := false
	err := h.with(r.WithContext(ctx), useTransfer, func(f *sshx.Files) error {
		_, err := f.Download(ctx, p, func(name string, size int64) (io.Writer, error) {
			hd := w.Header()
			hd.Set("Content-Type", "application/octet-stream")
			hd.Set("Content-Disposition", attachment(name))
			hd.Set("X-Content-Type-Options", "nosniff")
			hd.Set("Cache-Control", "no-store")
			hd.Set("Content-Length", strconv.FormatInt(size, 10))
			w.WriteHeader(http.StatusOK)
			started = true
			return tr.writer(w), nil
		})
		return err
	})
	switch {
	case err == nil:
	case started:
		h.logFailure("downloading file", err)
		// The client sees a broken transfer instead of a short file.
		panic(http.ErrAbortHandler)
	default:
		h.fail(w, err)
	}
}

// upload answers PUT …/sftp/file?dir=…&name=…&overwrite=true|false with
// the body as the file's contents.
func (h *sftpHandlers) upload(w http.ResponseWriter, r *http.Request) {
	dir, ok1 := oneQuery(r, "dir")
	name, ok2 := oneQuery(r, "name")
	overwrite := false
	if v := r.URL.Query()["overwrite"]; len(v) > 0 {
		if len(v) != 1 || (v[0] != "true" && v[0] != "false") {
			writeError(w, http.StatusBadRequest, "overwrite must be true or false.")
			return
		}
		overwrite = v[0] == "true"
	}
	if !ok1 || !ok2 || sshx.ValidPath(dir) != nil || sshx.ValidName(name) != nil {
		h.fail(w, sshx.ErrBadPath)
		return
	}
	size := r.ContentLength
	// The page says how long the file is. Where the webview sends no length,
	// the router takes this one; the upload below then holds the body to it.
	if v := r.URL.Query().Get("size"); v != "" && v != strconv.FormatInt(size, 10) {
		writeError(w, http.StatusBadRequest, "The file did not arrive whole; nothing was changed.")
		return
	}
	tr := h.newTransfer(w, r)
	defer tr.finish()
	ctx := tr.ctx
	// Nothing reads a body of no bytes, so look for one here.
	if size == 0 {
		if n, _ := io.ReadFull(r.Body, make([]byte, 1)); n != 0 {
			h.fail(w, errLongBody)
			return
		}
	}
	body := &exactReader{r: tr.reader(http.MaxBytesReader(w, r.Body, size+1)), left: size}
	var full string
	var n int64
	err := h.with(r.WithContext(ctx), useTransfer, func(f *sshx.Files) error {
		var err error
		if overwrite {
			// Beside the old file and moved over it, so that a body that ends
			// early or runs on leaves the old content.
			full = path.Join(dir, name)
			n, err = f.ReplaceUpload(ctx, dir, name, size, body)
			return err
		}
		full, n, err = f.Upload(ctx, dir, name, size, false, body)
		return err
	})
	if err != nil {
		// A failed upload may leave a body Read in sshx's own goroutine:
		// end it, and do not reuse the connection.
		tr.end(true)
		w.Header().Set("Connection", "close")
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"path": full, "size": n})
}

// errLongBody is a body that goes on after its declared size.
var errLongBody = errors.New("the request is longer than it declared")

// exactReader reads left bytes of r and fails, with the last of them, if
// r holds more: whoever stops reading at the size would not see that.
type exactReader struct {
	r    io.Reader
	left int64
}

func (e *exactReader) Read(p []byte) (int, error) {
	if int64(len(p)) > e.left {
		p = p[:e.left+1]
	}
	n, err := e.r.Read(p)
	if int64(n) > e.left {
		return int(e.left), errLongBody
	}
	e.left -= int64(n)
	if e.left == 0 && n > 0 && err == nil {
		var one [1]byte
		m, perr := e.r.Read(one[:])
		switch {
		case m > 0:
			err = errLongBody
		case perr != nil:
			err = perr
		}
	}
	return n, err
}

// fileTransfer bounds one download or upload. Its context ends at
// transferMax, when the request ends, or when no data moved for h.stall,
// from the start of the transfer (a device that never answers is cut off
// too); its cause names which (timeout or client_closed). Its reader and
// writer extend the connection's deadlines while data moves, and never
// touch the ResponseWriter once finish ran: sshx may still be reading the
// body in its own goroutine then. A connection deadline that expires ends
// the request's context too, racing the stall timer: a read or write that
// fails, or a request that ends, once a read or write ran past its
// deadline is a stall, so its cause is timeout.
type fileTransfer struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	rc     *http.ResponseController
	stall  time.Duration
	watch  *time.Timer
	stop   func() bool
	limit  *time.Timer

	mu       sync.Mutex
	done     bool
	deadline time.Time // the latest connection deadline extend set
	pending  bool      // a read or write runs under deadline
	expired  bool      // a read or write failed past its deadline
}

func (h *sftpHandlers) newTransfer(w http.ResponseWriter, r *http.Request) *fileTransfer {
	ctx, cancel := context.WithCancelCause(context.WithoutCancel(r.Context()))
	t := &fileTransfer{ctx: ctx, cancel: cancel, rc: http.NewResponseController(w), stall: h.stall}
	t.stop = context.AfterFunc(r.Context(), func() {
		if t.stalled() {
			cancel(sshx.Abort("timeout"))
			return
		}
		cancel(sshx.Abort("client_closed"))
	})
	t.limit = time.AfterFunc(transferMax, func() { cancel(sshx.Abort("timeout")) })
	t.watch = time.AfterFunc(h.stall, func() { cancel(sshx.Abort("timeout")) })
	return t
}

// finish ends the transfer and stops every later use of the
// ResponseWriter.
func (t *fileTransfer) finish() {
	t.end(false)
	t.stop()
	t.limit.Stop()
	t.watch.Stop()
	t.cancel(nil)
}

// end stops every later use of the ResponseWriter. With abandon, it also
// ends a body Read still blocked in another goroutine, for a failed
// upload whose body was not read to the end.
func (t *fileTransfer) end(abandon bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.done && abandon {
		_ = t.rc.SetReadDeadline(time.Now())
	}
	t.done = true
}

// extend sets a deadline unless the transfer finished, and reports
// whether it may go on.
func (t *fileTransfer) extend(set func(time.Time) error) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return false
	}
	t.deadline = time.Now().Add(t.stall)
	t.pending = true
	_ = set(t.deadline)
	return true
}

// stalled reports whether a read or write ran past the deadline extend
// set for it, so the connection or the request ended because no data
// moved for t.stall. Between reads and writes no deadline can end
// either, and a request that ends then was closed by the client.
func (t *fileTransfer) stalled() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.expired || t.overdue()
}

// overdue reports whether a read or write runs past its deadline.
func (t *fileTransfer) overdue() bool {
	return t.pending && !time.Now().Before(t.deadline)
}

// settle ends a read or write. One that failed past its deadline marks
// the transfer as stalled and sets its cause to timeout before sshx sees
// the error; one that succeeded leaves nothing behind.
func (t *fileTransfer) settle(err error) {
	t.mu.Lock()
	stalled := err != nil && !errors.Is(err, io.EOF) && t.overdue()
	if stalled {
		t.expired = true
	}
	t.pending = false
	t.mu.Unlock()
	if stalled {
		t.cancel(sshx.Abort("timeout"))
	}
}

func (t *fileTransfer) writer(w io.Writer) io.Writer { return &progress{t: t, w: w} }

func (t *fileTransfer) reader(r io.Reader) io.Reader { return &progress{t: t, r: r} }

type progress struct {
	t *fileTransfer
	w io.Writer
	r io.Reader
}

func (p *progress) Write(b []byte) (int, error) {
	if !p.t.extend(p.t.rc.SetWriteDeadline) {
		return 0, io.ErrClosedPipe
	}
	n, err := p.w.Write(b)
	p.t.settle(err)
	p.t.watch.Reset(p.t.stall)
	return n, err
}

func (p *progress) Read(b []byte) (int, error) {
	if !p.t.extend(p.t.rc.SetReadDeadline) {
		return 0, io.ErrClosedPipe
	}
	n, err := p.r.Read(b)
	p.t.settle(err)
	if n > 0 {
		p.t.watch.Reset(p.t.stall)
	}
	return n, err
}

// use is what a request does with a held connection.
type use int

const (
	useRequest  use = iota // a listing or a change
	useTransfer            // a download or upload, counted per user
	useJob                 // a transfer job's file; the queue bounds those
)

// with runs fn on the request's held connection, opening one if needed. A
// connection that closed meanwhile is replaced once.
func (h *sftpHandlers) with(r *http.Request, u use, fn func(*sshx.Files) error) error {
	return h.withEndpoint(r.Context(), r.PathValue("host"), r.PathValue("endpoint"), u, fn)
}

// withEndpoint is with for a named endpoint; ctx is a request's context,
// which says who asks. The service checks connect when it opens.
func (h *sftpHandlers) withEndpoint(ctx context.Context, host, endpoint string, u use, fn func(*sshx.Files) error) error {
	if h.files == nil {
		return errors.New("no sshx service configured")
	}
	for attempt := 0; ; attempt++ {
		lf, release, err := h.acquire(ctx, host, endpoint, u)
		if err != nil {
			return err
		}
		err = func() error {
			// Deferred, so that a panic cannot leak the counters.
			defer release()
			return fn(lf.files)
		}()
		if !errors.Is(err, sshx.ErrFilesClosed) || attempt > 0 {
			return err
		}
	}
}

// acquire returns the held connection for ctx's session and the endpoint,
// opening it if there is none, and counts the use on it.
func (h *sftpHandlers) acquire(ctx context.Context, host, endpoint string, u use) (*liveFiles, func(), error) {
	sess, _ := sessionFrom(ctx)
	live, _ := liveFrom(ctx)
	ws, _ := workspaceFrom(ctx)
	key := filesKey{session: live.key, user: sess.User.ID, ws: ws, host: host, ep: endpoint}
	lf, created, err := h.reg.get(key, time.Now())
	if err != nil {
		h.logger.Info("sftp refused", "user_id", key.user, "reason", "limit")
		return nil, nil, err
	}
	if created {
		go h.open(ctx, lf, live, takeAsked(ctx))
	}
	select {
	case <-lf.ready:
	case <-ctx.Done():
		h.reg.release(lf, useRequest, time.Now())
		return nil, nil, context.Cause(ctx)
	}
	if lf.err != nil {
		h.reg.release(lf, useRequest, time.Now())
		return nil, nil, lf.err
	}
	if u != useRequest {
		if err := h.reg.takeTransfer(lf, u); err != nil {
			h.reg.release(lf, useRequest, time.Now())
			h.logger.Info("sftp refused", "user_id", key.user, "reason", "transfers")
			return nil, nil, err
		}
	}
	return lf, func() { h.reg.release(lf, u, time.Now()) }, nil
}

// open opens lf's connection and starts its checks. The open is bounded by
// the request that started it.
func (h *sftpHandlers) open(ctx context.Context, lf *liveFiles, live liveSession, login *credential.Credential) {
	if login != nil {
		defer login.Clear()
	}
	err := func() error {
		if ok, _ := h.opens.take(lf.key.user); !ok {
			h.logger.Info("sftp refused", "user_id", lf.key.user, "reason", "rate")
			return errFilesRate
		}
		// A logout between the router's checks and the registry.
		if _, err := live.check(ctx, false); err != nil {
			return errSessionEnded
		}
		return tryTyped(h.tries, lf.key.ws, lf.key.ep, login, func() (err error) {
			lf.files, err = h.files.OpenFilesAsked(ctx, lf.key.user, lf.key.ws, lf.key.host, lf.key.ep, login)
			return err
		})
	}()
	h.reg.opened(lf, err)
	if err == nil {
		// A logout while connecting, after the check above.
		if _, cerr := live.check(ctx, false); cerr != nil && ctx.Err() == nil {
			h.reg.stop(lf, sshx.EndSessionEnded)
			return
		}
		// The connection outlives the request that opened it.
		go h.monitor(context.WithoutCancel(ctx), lf, live)
	}
}

// monitor closes lf when it was idle for h.idle, when its connection ended
// on its own, or when a check fails (T4, T14, G9): every h.checkIn it
// checks the session (marking it active only while a transfer runs, so an
// idle pane does not keep the login alive), connect, the vault and pins.
func (h *sftpHandlers) monitor(base context.Context, lf *liveFiles, live liveSession) {
	t := time.NewTicker(h.checkIn)
	defer t.Stop()
	for {
		select {
		case <-lf.stopped:
			return
		case <-lf.files.Done():
			h.reg.stop(lf, sshx.EndKeepalive)
			return
		case <-t.C:
		}
		ops, transfers, last := lf.usage()
		if ops == 0 && time.Since(last) >= h.idle {
			h.reg.stop(lf, sshx.EndIdle)
			return
		}
		ctx, cancel := context.WithTimeout(base, terminalWriteTimeout)
		reason := recheckLive(ctx, h.logger, lf.files, lf.files, live, transfers > 0 || lf.busy.Swap(false))
		cancel()
		if reason != "" {
			h.reg.stop(lf, reason)
			return
		}
	}
}

// fail answers err with a status and a constant message.
func (h *sftpHandlers) fail(w http.ResponseWriter, err error) {
	h.logFailure("sftp", err)
	status, code, msg := sftpRefusal(err)
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "60")
	}
	out := map[string]string{"error": msg, "code": code}
	if id, name, at := lockedKeyOf(err); id != "" {
		out["profileId"], out["profile"], out["at"] = id, name, at
	}
	writeJSON(w, status, out)
}

func (h *sftpHandlers) logFailure(doing string, err error) {
	if errors.Is(err, sshx.ErrNotAudited) {
		h.logger.Error(doing, "err", err)
		return
	}
	if _, code, _ := sftpRefusal(err); code == "internal" {
		h.logger.Error(doing, "err", err)
	}
}

// sftpRefusal maps an error to a status, a code and a constant message.
// No device output ever reaches the browser.
func sftpRefusal(err error) (status int, code, msg string) {
	var abort sshx.Abort
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return http.StatusRequestEntityTooLarge, "too_large", msgUploadTooLarge
	case errors.Is(err, sshx.ErrBadPath):
		return http.StatusBadRequest, "bad_path", "The path is not valid: use an absolute path without .., empty parts or control characters."
	case errors.Is(err, sshx.ErrNoSuchFile):
		return http.StatusNotFound, "no_such_file", "No such file or directory."
	case errors.Is(err, sshx.ErrPermissionDenied):
		return http.StatusForbidden, "permission_denied", "The host denied access to that file."
	case errors.Is(err, sshx.ErrExists):
		return http.StatusConflict, "exists", "A file with that name exists."
	case errors.Is(err, sshx.ErrNotRegular):
		return http.StatusConflict, "not_regular", "Only regular files can be downloaded or replaced."
	case errors.Is(err, sshx.ErrNotDirectory):
		return http.StatusConflict, "not_directory", "That is not a directory."
	case errors.Is(err, sshx.ErrUploadSize):
		return http.StatusRequestEntityTooLarge, "too_large", msgUploadTooLarge
	case errors.Is(err, errLongBody):
		return http.StatusBadRequest, "long", "The upload was longer than declared; nothing was changed."
	case errors.Is(err, sshx.ErrShortUpload):
		return http.StatusBadRequest, "short", "The upload ended before the whole file arrived."
	case errors.Is(err, sshx.ErrRemoteFailure):
		return http.StatusBadGateway, "remote_failure", "The host could not complete the operation."
	case errors.Is(err, sshx.ErrSFTPRefused):
		return http.StatusBadGateway, "sftp_refused", "The host refused SFTP."
	case errors.Is(err, errFilesLimit), errors.Is(err, errTransferLimit):
		return http.StatusTooManyRequests, "limit", "Too many open SFTP connections or transfers. Wait for some to finish."
	case errors.Is(err, errFilesRate):
		return http.StatusTooManyRequests, "rate", "Too many SFTP connections opened. Wait and try again."
	case errors.Is(err, sshx.ErrNotText):
		return http.StatusConflict, "not_text", "Only UTF-8 text files of up to 1 MiB can be edited."
	case errors.Is(err, sshx.ErrChangedMeanwhile):
		return http.StatusConflict, "changed", "The file changed since it was opened. Open it again."
	case errors.Is(err, sshx.ErrNotEmpty):
		return http.StatusConflict, "not_empty", "The folder is not empty."
	case errors.Is(err, sshx.ErrTreeTooLarge):
		return http.StatusConflict, "too_many", "Too many files or folders to delete at once."
	case errors.Is(err, sshx.ErrOwner):
		return http.StatusConflict, "owner", "The file belongs to another user, and replacing it would change its owner."
	case errors.Is(err, sshx.ErrLeftBehind):
		msg := "The change did not finish. Nothing was deleted."
		if name := leftName(err); name != "" {
			msg += " A copy is on the host: " + name
		}
		return http.StatusBadGateway, "left_behind", msg
	case errors.Is(err, errSessionEnded):
		return http.StatusUnauthorized, "session_ended", "Log in to continue."
	case errors.As(err, &abort):
		if abort == "timeout" {
			return http.StatusGatewayTimeout, "timeout", "The transfer stalled or took too long."
		}
		return http.StatusConflict, "closed", "The SFTP connection was closed."
	}
	code, msg = terminalRefusal(err)
	switch code {
	case "host_key_unconfirmed", "host_key_changed", "host_key_type", "denied_address", "jump_chain", "no_credential", "jump_no_credential", "new_address", "key_locked", "second_password", "login_second", "login_ticket", "login_stored":
		return http.StatusConflict, code, msg
	case "unreachable", "handshake", "auth_method", "login_method", "algorithms", "auth_failed", "jump_auth_failed", "login_refused":
		return http.StatusBadGateway, code, msg
	case "login_limit":
		return http.StatusTooManyRequests, code, msg
	case "sealed":
		return http.StatusServiceUnavailable, code, msg
	case "not_found":
		return http.StatusNotFound, code, msg
	case "forbidden":
		return http.StatusForbidden, code, msg
	case "timeout":
		return http.StatusGatewayTimeout, code, msg
	}
	return http.StatusInternalServerError, "internal", "Something went wrong on the server. Check the server log."
}

// oneQuery returns the query parameter name if it appears exactly once.
func oneQuery(r *http.Request, name string) (string, bool) {
	v := r.URL.Query()[name]
	if len(v) != 1 {
		return "", false
	}
	return v[0], true
}

// attachment is a Content-Disposition that always downloads: an ASCII
// filename with everything but letters, digits, ".", "-" and "_" replaced
// by "_", and the exact name percent-encoded in filename* (RFC 6266).
func attachment(name string) string {
	var ascii, enc strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		safe := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_'
		if safe {
			ascii.WriteByte(c)
			enc.WriteByte(c)
			continue
		}
		if utf8RuneStartByte(c) {
			ascii.WriteByte('_')
		}
		enc.WriteString("%" + strings.ToUpper(strconv.FormatUint(uint64(c)>>4, 16)+strconv.FormatUint(uint64(c)&15, 16)))
	}
	a := strings.Trim(ascii.String(), ".")
	if strings.Trim(a, "_") == "" {
		a = "download"
	}
	return `attachment; filename="` + a + `"; filename*=UTF-8''` + enc.String()
}

// utf8RuneStartByte reports whether c starts a UTF-8 sequence, so that a
// non-ASCII character becomes one "_".
func utf8RuneStartByte(c byte) bool { return c&0xC0 != 0x80 }

// rechecker is what recheckLive checks besides the session.
type rechecker interface {
	Recheck(ctx context.Context) error
}

// recheckLive checks the session, permission, vault and pins, and returns
// why the connection must end, or "". active marks the session used. If
// ctx ended meanwhile, it returns "" and the caller reads its own reason.
func recheckLive(ctx context.Context, logger *slog.Logger, what any, rc rechecker, live liveSession, active bool) sshx.EndReason {
	s, err := live.check(ctx, active)
	switch {
	case ctx.Err() != nil:
		return ""
	case errors.Is(err, auth.ErrSessionInvalid):
		return sshx.EndSessionEnded
	case err != nil:
		logger.Error("checking session", "connection", what, "err", err)
		return sshx.EndError
	case s.User.PasswordChangeRequired:
		return sshx.EndSessionEnded
	}
	err = rc.Recheck(ctx)
	switch {
	case err == nil, ctx.Err() != nil:
		return ""
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return sshx.EndAccessRevoked
	case errors.Is(err, sshx.ErrSealed):
		return sshx.EndSealed
	case errors.Is(err, sshx.ErrPinRevoked):
		return sshx.EndPinRevoked
	default:
		logger.Error("checking access", "connection", what, "err", err)
		return sshx.EndError
	}
}

// filesKey names a held connection: one per login session, user,
// workspace, host and endpoint.
type filesKey struct{ session, user, ws, host, ep string }

// liveFiles is one held SFTP connection in the registry.
type liveFiles struct {
	key   filesKey
	ready chan struct{} // closed once the open finished
	files *sshx.Files   // set before ready closes, if err is nil
	err   error

	mu        sync.Mutex
	ops       int
	transfers int
	last      time.Time
	stopOnce  sync.Once
	stopped   chan struct{}
	// busy is set when a job's data passed since the last check.
	busy atomic.Bool
	// pending is why lf must close once it opens: a logout or shutdown
	// while it was opening. Guarded by the registry's mutex.
	pending sshx.EndReason
}

func (lf *liveFiles) usage() (ops, transfers int, last time.Time) {
	lf.mu.Lock()
	defer lf.mu.Unlock()
	return lf.ops, lf.transfers, lf.last
}

// filesRegistry holds the SFTP connections, counts them and their
// transfers per user, and finds them by session, so logout and shutdown
// can close them.
type filesRegistry struct {
	mu        sync.Mutex
	conns     map[filesKey]*liveFiles
	byUser    map[string]int
	transfers map[string]int
	closing   bool
	wg        sync.WaitGroup
}

func newFilesRegistry() *filesRegistry {
	return &filesRegistry{conns: map[filesKey]*liveFiles{}, byUser: map[string]int{}, transfers: map[string]int{}}
}

// get returns the connection for key and counts a request on it, or
// registers a new one to open (created). It refuses over a limit or during
// shutdown.
func (g *filesRegistry) get(key filesKey, now time.Time) (*liveFiles, bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closing {
		return nil, false, errFilesLimit
	}
	if lf := g.conns[key]; lf != nil {
		lf.mu.Lock()
		lf.ops++
		lf.last = now
		lf.mu.Unlock()
		return lf, false, nil
	}
	if len(g.conns) >= maxFiles || g.byUser[key.user] >= maxFilesPerUser {
		return nil, false, errFilesLimit
	}
	lf := &liveFiles{key: key, ready: make(chan struct{}), stopped: make(chan struct{}), ops: 1, last: now}
	g.conns[key] = lf
	g.byUser[key.user]++
	g.wg.Add(1)
	return lf, true, nil
}

// opened records the result of lf's open. A failed open is removed.
func (g *filesRegistry) opened(lf *liveFiles, err error) {
	lf.err = err
	if err != nil {
		g.drop(lf)
	}
	close(lf.ready)
	g.mu.Lock()
	pending := lf.pending
	if g.closing {
		pending = sshx.EndShutdown
	}
	g.mu.Unlock()
	if err == nil && pending != "" {
		g.stop(lf, pending)
	}
}

// drop removes lf from the registry, once.
func (g *filesRegistry) drop(lf *liveFiles) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.conns[lf.key] != lf {
		return
	}
	delete(g.conns, lf.key)
	if g.byUser[lf.key.user]--; g.byUser[lf.key.user] == 0 {
		delete(g.byUser, lf.key.user)
	}
	g.wg.Done()
}

func (g *filesRegistry) takeTransfer(lf *liveFiles, u use) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if u == useTransfer {
		if g.transfers[lf.key.user] >= maxTransfersPerUser {
			return errTransferLimit
		}
		g.transfers[lf.key.user]++
		lf.mu.Lock()
		lf.transfers++
		lf.mu.Unlock()
	}
	return nil
}

// moved marks key's connection as moving a job's data.
func (g *filesRegistry) moved(key filesKey) {
	g.mu.Lock()
	lf := g.conns[key]
	g.mu.Unlock()
	if lf != nil {
		lf.busy.Store(true)
	}
}

// release ends a request on lf.
func (g *filesRegistry) release(lf *liveFiles, u use, now time.Time) {
	if u == useTransfer {
		g.mu.Lock()
		if g.transfers[lf.key.user]--; g.transfers[lf.key.user] <= 0 {
			delete(g.transfers, lf.key.user)
		}
		g.mu.Unlock()
	}
	lf.mu.Lock()
	defer lf.mu.Unlock()
	lf.ops--
	if u == useTransfer {
		lf.transfers--
	}
	lf.last = now
}

// stop closes lf for reason, once: new requests open a new connection,
// running operations are aborted with reason, and the end event is
// written before stop returns.
func (g *filesRegistry) stop(lf *liveFiles, reason sshx.EndReason) {
	lf.stopOnce.Do(func() {
		close(lf.stopped)
		g.mu.Lock()
		held := g.conns[lf.key] == lf
		if held {
			delete(g.conns, lf.key)
			if g.byUser[lf.key.user]--; g.byUser[lf.key.user] == 0 {
				delete(g.byUser, lf.key.user)
			}
		}
		g.mu.Unlock()
		if lf.files != nil {
			_ = lf.files.Close(reason)
		}
		if held {
			g.wg.Done()
		}
	})
}

// end closes every connection matching keep for reason. One still opening
// closes as soon as it opened.
func (g *filesRegistry) end(keep func(filesKey) bool, reason sshx.EndReason) {
	g.mu.Lock()
	var ready []*liveFiles
	for k, lf := range g.conns {
		if !keep(k) {
			continue
		}
		select {
		case <-lf.ready:
			if lf.err == nil {
				ready = append(ready, lf)
			}
		default:
			lf.pending = reason
		}
	}
	g.mu.Unlock()
	for _, lf := range ready {
		go g.stop(lf, reason)
	}
}

// closeSession closes every connection of the session named by ref.
func (g *filesRegistry) closeSession(ref string) {
	g.end(func(k filesKey) bool { return k.session == ref }, sshx.EndSessionEnded)
}

// closeAll closes every connection and refuses new ones.
func (g *filesRegistry) closeAll() {
	g.mu.Lock()
	g.closing = true
	g.mu.Unlock()
	g.end(func(filesKey) bool { return true }, sshx.EndShutdown)
}

// wait returns once every connection closed and wrote its end event, or
// when ctx ends.
func (g *filesRegistry) wait(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		g.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}
