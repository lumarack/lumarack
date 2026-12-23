package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

const (
	// maxDialogWait is how long the Save panel may stay open before the
	// request ends.
	maxDialogWait = 10 * time.Minute
	// maxSavePath bounds the path the panel returns.
	maxSavePath = 4096
	// maxSaveFrom bounds the download's own path with its query.
	maxSaveFrom = 8192
	// maxSaveRefusal bounds a refusal that is passed to the page.
	maxSaveRefusal = 64 << 10
)

// SaveDialog opens the desktop's native Save panel with a suggested file
// name and returns the path the user chose, or "" when they cancelled. The
// path comes from the operating system's panel, never from the page.
type SaveDialog func(ctx context.Context, name string) (string, error)

// saveHandlers is every download of a WebView that can neither download nor
// pick a file itself (macOS and Linux, T10.4). Go opens the native Save
// panel; the path the user picks comes from the operating system, never
// from the page (T60). Then the download's own GET route is asked here in
// the process, with the page's session, so its permission check, workspace
// filter and audit event are the same as those of a link (T91).
//
// The answer goes to a hidden temporary file (.lumarack-save-*, mode 0600)
// beside the chosen one, which is renamed when complete: a refusal or a
// failure never leaves a partial or empty file at the chosen name. A crash
// between the two leaves that file behind; the docs say so.
type saveHandlers struct {
	rt     *router
	dialog SaveDialog
	logger *slog.Logger
	// open is set while a Save panel is open.
	open atomic.Bool
	// unlocked ends when the app is locked: a save that began before, its
	// panel open or its download on the way, saves nothing (G9).
	mu       sync.Mutex
	unlocked context.Context //nolint:containedctx // the time until the next Lock, not a request
	lockNow  context.CancelFunc
	// placing is held while a file is put in place.
	placing sync.Mutex
}

// untilLock returns a context that ends at the next Lock.
func (h *saveHandlers) untilLock() context.Context {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.unlocked == nil {
		h.unlocked, h.lockNow = context.WithCancel(context.Background())
	}
	return h.unlocked
}

// lock ends every save that has begun. After wait returned, none of them puts
// a file in place; it waits for one that is doing so, on a slow share
// perhaps.
func (h *saveHandlers) lock() (wait func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.lockNow != nil {
		h.lockNow()
		h.unlocked, h.lockNow = nil, nil
	}
	return func() {
		h.placing.Lock()
		defer h.placing.Unlock()
	}
}

type saveBody struct {
	// From is the download's path in this API, with its query.
	From string `json:"from"`
	// Name is what the panel suggests.
	Name string `json:"name"`
}

type saveJSON struct {
	Saved bool `json:"saved"`
	// Name is the file's base name, for the page to show; the page never
	// learns the folder.
	Name string `json:"name,omitempty"`
}

func (h *saveHandlers) register(rt *router) {
	h.rt = rt
	// A stream route: the answer waits for the user, longer than the API's
	// request timeout.
	rt.stream("POST /api/desktop/save", instance(rbac.PermManageVault), h.save)
}

// download returns the GET request for from, when it names a route that
// streams downloads and the window may ask for it.
func (h *saveHandlers) download(r *http.Request, from string) (*http.Request, bool) {
	if len(from) > maxSaveFrom || !strings.HasPrefix(from, "/api/") {
		return nil, false
	}
	u, err := url.ParseRequestURI(from)
	if err != nil || u.Host != "" || u.Scheme != "" {
		return nil, false
	}
	if id := teamWindowFrom(r.Context()); id != "" && !teamWindowMay(http.MethodGet, u.Path, id) {
		return nil, false
	}
	in := r.Clone(r.Context())
	in.Method, in.URL, in.RequestURI, in.Pattern = http.MethodGet, u, from, ""
	in.Body, in.ContentLength = http.NoBody, 0
	in.Header.Del("Content-Type")
	in.Header.Del("Content-Length")
	return in, h.rt.isDownloadRoute(in)
}

func (h *saveHandlers) save(w http.ResponseWriter, r *http.Request) {
	var body saveBody
	if !decodeJSON(w, r, &body) {
		return
	}
	in, ok := h.download(r, body.From)
	if !ok {
		writeError(w, http.StatusBadRequest, "That is not a download.")
		return
	}
	if h.dialog == nil {
		writeError(w, http.StatusServiceUnavailable, "Saving a file is not available here.")
		return
	}
	// One panel at a time: the page cannot stack native dialogs.
	if !h.open.CompareAndSwap(false, true) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "A Save dialog is already open.", "code": "busy"})
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	unlocked := h.untilLock()
	ctx, cancel := context.WithTimeout(r.Context(), maxDialogWait)
	path, err := func() (string, error) {
		defer h.open.Store(false)
		defer cancel()
		return h.dialog(ctx, safeFileName(body.Name))
	}()
	switch {
	case err != nil:
		h.logger.Warn("opening the save panel", "err", err)
		writeError(w, http.StatusInternalServerError, "The Save dialog could not be opened. Try again.")
		return
	case path == "":
		writeJSON(w, http.StatusOK, saveJSON{})
		return
	case !validSavePath(path):
		h.logger.Warn("the save panel returned an unusable path")
		writeError(w, http.StatusInternalServerError, "That place cannot be written. Choose another.")
		return
	case unlocked.Err() != nil:
		writeError(w, http.StatusConflict, savedNothing)
		return
	}

	// The panel may have stayed open while the session ended: the route
	// checks the session again.
	f := &savedAnswer{dir: filepath.Dir(path), header: http.Header{}}
	defer f.discard()
	dctx, stop := context.WithCancel(in.Context())
	defer stop()
	defer context.AfterFunc(unlocked, stop)()
	aborted := f.serve(h.rt, in.WithContext(dctx))
	switch {
	case unlocked.Err() != nil:
		writeError(w, http.StatusConflict, savedNothing)
	case f.err != nil:
		h.logger.Warn("writing a saved file", "err", f.err)
		writeError(w, http.StatusInternalServerError, "The file could not be written there. Choose another place.")
	case f.tmp == nil:
		f.refuse(w)
	case aborted || !f.complete():
		writeError(w, http.StatusBadGateway, "The download was interrupted, and the file was not saved.")
	default:
		locked, err := h.keep(unlocked, f, path)
		if locked {
			writeError(w, http.StatusConflict, savedNothing)
			return
		}
		if err != nil {
			h.logger.Warn("writing a saved file", "err", err)
			writeError(w, http.StatusInternalServerError, "The file could not be written there. Choose another place.")
			return
		}
		writeJSON(w, http.StatusOK, saveJSON{Saved: true, Name: filepath.Base(path)})
	}
}

const savedNothing = "Lumarack was locked meanwhile. Nothing was saved."

// keep puts the file in place unless the app was locked since the save
// began. A Lock waits for the rename, or comes before it.
func (h *saveHandlers) keep(unlocked context.Context, f *savedAnswer, path string) (locked bool, err error) {
	h.placing.Lock()
	defer h.placing.Unlock()
	if unlocked.Err() != nil {
		return true, nil
	}
	return false, f.keep(path)
}

// savedAnswer is the http.ResponseWriter of a download that goes to a file.
type savedAnswer struct {
	dir     string
	header  http.Header
	status  int
	tmp     *os.File
	written int64
	refusal []byte
	err     error // from the file, not from the route
}

// serve runs the download and reports whether its route gave it up.
func (f *savedAnswer) serve(h http.Handler, r *http.Request) (aborted bool) {
	defer func() {
		if v := recover(); v != nil {
			if v != http.ErrAbortHandler { //nolint:errorlint // a recovered value
				panic(v)
			}
			aborted = true
		}
	}()
	h.ServeHTTP(f, r)
	return false
}

func (f *savedAnswer) Header() http.Header { return f.header }

// WriteHeader opens the file, for an answer that is a file.
func (f *savedAnswer) WriteHeader(status int) {
	if f.status != 0 {
		return
	}
	f.status = status
	if d, _, err := mime.ParseMediaType(f.header.Get("Content-Disposition")); status == http.StatusOK && err == nil && d == "attachment" {
		f.tmp, f.err = os.CreateTemp(f.dir, ".lumarack-save-*")
	}
}

func (f *savedAnswer) Write(p []byte) (int, error) {
	f.WriteHeader(http.StatusOK)
	if f.err != nil {
		return 0, f.err
	}
	if f.tmp == nil {
		if len(f.refusal)+len(p) > maxSaveRefusal {
			return 0, errors.New("the answer is no file")
		}
		f.refusal = append(f.refusal, p...)
		return len(p), nil
	}
	n, err := f.tmp.Write(p)
	f.written += int64(n)
	f.err = err
	return n, err
}

// The routes move these on while data moves; a file needs none.
func (*savedAnswer) SetReadDeadline(time.Time) error  { return nil }
func (*savedAnswer) SetWriteDeadline(time.Time) error { return nil }
func (*savedAnswer) FlushError() error                { return nil }

// complete reports whether as much came as the route said.
func (f *savedAnswer) complete() bool {
	v := f.header.Get("Content-Length")
	if v == "" {
		return true
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return err == nil && n == f.written
}

func (f *savedAnswer) keep(path string) error {
	name := f.tmp.Name()
	if err := f.tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil { // #nosec G703 -- the path the user picked in the system's panel
		return err
	}
	f.tmp = nil
	return nil
}

func (f *savedAnswer) discard() {
	if f.tmp != nil {
		_ = f.tmp.Close()
		_ = os.Remove(f.tmp.Name())
	}
}

// refuse passes on why the route gave no file.
func (f *savedAnswer) refuse(w http.ResponseWriter) {
	if f.status < 400 || !json.Valid(f.refusal) {
		writeError(w, http.StatusBadGateway, "The download was interrupted, and the file was not saved.")
		return
	}
	if v := f.header.Get("Retry-After"); v != "" {
		w.Header().Set("Retry-After", v)
	}
	writeJSON(w, f.status, json.RawMessage(f.refusal))
}

// validSavePath accepts what an operating system panel returns: an
// absolute, clean, bounded path that names a file, with no NUL.
func validSavePath(p string) bool {
	return len(p) <= maxSavePath && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsRune(p, 0) &&
		filepath.Base(p) != string(filepath.Separator)
}

// safeFileName makes a file's name out of one that someone else chose.
func safeFileName(name string) string {
	name = strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf) || strings.ContainsRune(`/\:*?"<>|`, c) {
			return '_'
		}
		return c
	}, name)
	if name = strings.TrimLeft(name, ". "); name == "" || len(name) > 200 {
		return "download"
	}
	return name
}
