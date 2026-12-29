package sshx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential"
)

// SFTP audit actions. Their events carry the connection ID of their
// ssh.connect event, never file contents or listing entries.
const (
	ActionFiles    = "sftp.session"
	ActionList     = "sftp.list"
	ActionDownload = "sftp.download"
	ActionUpload   = "sftp.upload"
)

// SFTP bounds.
const (
	// MaxPathBytes and MaxNameBytes bound a path and each of its
	// components.
	MaxPathBytes = 4096
	MaxNameBytes = 255
	// MaxUploadSize is the largest upload.
	MaxUploadSize int64 = 2 << 30
	// MaxListEntries is the most entries a listing returns.
	MaxListEntries = 10000
	// maxListBytes bounds what a listing reads from the device, so that a
	// hostile directory cannot grow memory without bound (X4).
	maxListBytes = 4 << 20
	// maxLinkTargets is how many links of a listing get their target read.
	maxLinkTargets = 256
	// uploadConcurrency is how many writes an upload keeps in flight.
	uploadConcurrency = 16
	// auditPathBytes bounds a path in an audit event.
	auditPathBytes = 1024
	// opsWait bounds how long Close waits for running operations to write
	// their events.
	opsWait = 5 * time.Second
)

// SFTP errors. Their texts are constant.
var (
	ErrBadPath          = errors.New("the path is not a valid absolute path")
	ErrNoSuchFile       = errors.New("no such file or directory")
	ErrPermissionDenied = errors.New("the device denied access to the file")
	ErrExists           = errors.New("a file with that name exists")
	ErrNotRegular       = errors.New("not a regular file")
	ErrNotDirectory     = errors.New("not a directory")
	ErrUploadSize       = errors.New("the upload size is out of range")
	ErrShortUpload      = errors.New("the upload ended before its declared size")
	ErrSFTPRefused      = errors.New("the device refused the SFTP session")
	// ErrRemoteFailure: the device answered with an error status other
	// than not-found or permission denied; its text is dropped (X4).
	ErrRemoteFailure = errors.New("the device could not complete the operation")
	// ErrFilesClosed: the connection closed; the caller opens a new one.
	ErrFilesClosed = errors.New("the SFTP connection is closed")
	// errListCap: the listing read maxListBytes.
	errListCap = errors.New("listing too large")
	// errFileGrew: the file grew while it was downloaded.
	errFileGrew = errors.New("file grew during download")
)

// EndIdle ends an SFTP connection that was not used for a while.
const EndIdle EndReason = "idle"

// Abort is a constant reason for stopping an operation, set by the caller
// as the cause of the operation's context (context.WithCancelCause). It is
// audited as the operation's error.
type Abort string

func (a Abort) Error() string { return string(a) }

// ValidPath reports whether p is an absolute POSIX path that the SFTP
// operations accept (T37): at most MaxPathBytes, valid UTF-8, and every
// component valid for ValidName. Paths are refused, never cleaned: "..",
// ".", empty components and a trailing "/" (except "/" itself) are errors.
func ValidPath(p string) error {
	if p == "" || len(p) > MaxPathBytes || p[0] != '/' {
		return ErrBadPath
	}
	if p == "/" {
		return nil
	}
	for _, c := range strings.Split(p[1:], "/") {
		if ValidName(c) != nil {
			return ErrBadPath
		}
	}
	return nil
}

// ValidName reports whether n is one path component: not empty, "." or
// "..", at most MaxNameBytes, valid UTF-8, without "/", control characters
// (C0, DEL, C1) or invisible format characters such as bidirectional
// overrides, which could make a name look like another.
func ValidName(n string) error {
	if n == "" || n == "." || n == ".." || len(n) > MaxNameBytes || !utf8.ValidString(n) {
		return ErrBadPath
	}
	for _, r := range n {
		if r == '/' || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ErrBadPath
		}
	}
	return nil
}

// Entry is one entry of a listing. Names and targets come from the device
// and are untrusted: an entry whose name ValidName refuses has Unsafe set
// and a lossy display Name, and must not be acted on.
type Entry struct {
	Name string
	// Kind is "file", "dir", "link" or "other".
	Kind    string
	Size    int64
	Mode    string
	ModTime time.Time
	// Target is a link's target as display text, and TargetKind what it
	// points to ("" when not read).
	Target, TargetKind string
	Unsafe             bool
}

// Listing is a directory's resolved absolute path and its entries,
// directories first.
type Listing struct {
	Path      string
	Entries   []Entry
	Truncated bool
}

// Files is an SFTP connection to an endpoint, over a connection that
// Connect opened. Each operation runs in its own SSH session with the
// "sftp" subsystem. Close ends it, waits briefly for running operations,
// and writes its end event; the caller must call Close once it is done,
// also after Done. It formats and logs as its IDs.
type Files struct {
	// Connection is the ID of the ssh.connect event.
	Connection, HostID, EndpointID string
	// Home is the remote account's home directory.
	Home string

	s                         *Service
	actorID, workspaceID      string
	client                    *Client
	started                   time.Time
	lists, downloads, uploads atomic.Int64

	life    context.Context // ends when Close starts
	cancel  context.CancelFunc
	mu      sync.Mutex
	closing bool
	ops     sync.WaitGroup
	reason  EndReason
	endOnce sync.Once
	ended   chan struct{}
	closed  sync.Once
}

// OpenFiles opens an SFTP connection to an endpoint (connect), through
// Connect: the host key, jump chain and credential rules are Connect's,
// and Connect writes ssh.connect. It opens one SFTP session to read the
// home directory, then writes the sftp.session start event, or a failure
// event if the device refuses SFTP (G4, T18).
func (s *Service) OpenFiles(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (*Files, error) {
	return s.openFiles(ctx, actorID, workspaceID, hostID, endpointID, opening{})
}

// OpenFilesAsked is OpenFiles for a person who can be asked: a host without a
// stored login is dialled up to its host key first, and login, if any, is
// used for this connection only (T222). It stays the caller's, who clears it.
func (s *Service) OpenFilesAsked(ctx context.Context, actorID, workspaceID, hostID, endpointID string, login *credential.Credential) (*Files, error) {
	return s.openFiles(ctx, actorID, workspaceID, hostID, endpointID, opening{asking: true, typed: login})
}

func (s *Service) openFiles(ctx context.Context, actorID, workspaceID, hostID, endpointID string, how opening) (*Files, error) {
	cctx, cancel := context.WithTimeout(ctx, connectBudget)
	defer cancel()
	c, err := s.connect(cctx, actorID, workspaceID, hostID, hostID, endpointID, how)
	if err != nil {
		return nil, err
	}
	f := &Files{Connection: c.ID, HostID: c.HostID, EndpointID: c.EndpointID, s: s, actorID: actorID,
		workspaceID: workspaceID, client: c, ended: make(chan struct{})}
	f.life, f.cancel = context.WithCancel(context.Background())
	ev := f.event(ActionFiles)
	ev.Details["phase"] = "start"
	sc, release, err := f.open(cctx, 0)
	if err == nil {
		f.Home, err = sc.Getwd()
		release()
	}
	if err != nil {
		f.cancel()
		_ = c.Close()
		if ctx.Err() != nil {
			return nil, s.auditFailure(ctx, ev, fmt.Errorf("opening SFTP session: %w", ctx.Err()))
		}
		return nil, s.auditFailure(ctx, ev, ErrSFTPRefused)
	}
	if ValidPath(f.Home) != nil {
		f.Home = "/"
	}
	f.started = s.now()
	actx, acancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer acancel()
	if err := s.audit.Append(actx, ev); err != nil {
		f.cancel()
		_ = c.Close()
		return nil, fmt.Errorf("writing audit event: %w", err)
	}
	go keepalive(c, s.keepalive, f.ended, f.end)
	return f, nil
}

func (f *Files) event(action string) auditEvent {
	ev := newEvent(action, f.actorID, f.workspaceID, f.EndpointID)
	ev.Details["host"] = auditID(f.HostID)
	ev.Details["connection"] = f.Connection
	return ev
}

// open starts an SFTP session. A device that does not answer within the
// handshake's bound is ErrSFTPRefused. With limit > 0, the session fails
// once it read limit bytes, and capped reports whether it did. The session
// closes when ctx ends or release is called.
func (f *Files) open(ctx context.Context, limit int64) (sc *sftp.Client, release func(), err error) {
	return f.openCapped(ctx, limit, nil)
}

func (f *Files) openCapped(ctx context.Context, limit int64, capped *atomic.Bool) (*sftp.Client, func(), error) {
	type opened struct {
		sess *ssh.Session
		sc   *sftp.Client
		err  error
	}
	ch := make(chan opened, 1)
	go func() {
		sess, err := f.client.newSession()
		if err != nil {
			ch <- opened{err: err}
			return
		}
		sc, err := startSFTP(sess, limit, capped)
		ch <- opened{sess: sess, sc: sc, err: err}
	}()
	sctx, cancel := context.WithTimeout(ctx, HandshakeTimeout)
	defer cancel()
	var o opened
	select {
	case o = <-ch:
	case <-sctx.Done():
		go func() {
			if o := <-ch; o.sess != nil {
				_ = o.sess.Close()
			}
		}()
		if ctx.Err() != nil {
			return nil, nil, fmt.Errorf("opening SFTP session: %w", ctx.Err())
		}
		return nil, nil, ErrSFTPRefused
	}
	if o.err != nil {
		if o.sess != nil {
			_ = o.sess.Close()
		}
		return nil, nil, ErrSFTPRefused
	}
	// Closing the session first ends the client's reader, so that its
	// Close does not wait on the device.
	stop := context.AfterFunc(ctx, func() { _ = o.sess.Close() })
	release := func() {
		stop()
		_ = o.sess.Close()
		_ = o.sc.Close()
	}
	return o.sc, release, nil
}

func startSFTP(sess *ssh.Session, limit int64, capped *atomic.Bool) (*sftp.Client, error) {
	in, err := sess.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := sess.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := sess.RequestSubsystem("sftp"); err != nil {
		return nil, err
	}
	if limit > 0 {
		out = &capReader{r: out, left: limit, capped: capped}
	}
	return sftp.NewClientPipe(out, in)
}

// capReader fails with errListCap once it read its limit.
type capReader struct {
	r      io.Reader
	left   int64
	capped *atomic.Bool
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		if c.capped != nil {
			c.capped.Store(true)
		}
		return 0, errListCap
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

// begin registers an operation. Its context ends with ctx or when the
// connection closes, with the close reason as cause.
func (f *Files) begin(ctx context.Context) (context.Context, func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closing {
		return nil, nil, ErrFilesClosed
	}
	f.ops.Add(1)
	octx, cancel := context.WithCancelCause(ctx)
	stop := context.AfterFunc(f.life, func() { cancel(Abort(f.EndReason())) })
	return octx, func() {
		stop()
		cancel(nil)
		f.ops.Done()
	}, nil
}

// List lists the directory at p, or the home directory if p is empty. It
// follows links: the listing's Path is the directory's resolved path. It
// writes sftp.list with the requested and resolved paths and the number of
// entries, never the entries.
func (f *Files) List(ctx context.Context, p string) (Listing, error) {
	ev := f.event(ActionList)
	ev.Details["path"] = auditPath(p)
	if p == "" {
		p = f.Home
	}
	if ValidPath(p) != nil {
		return Listing{}, f.fail(ctx, ctx, ev, ErrBadPath)
	}
	octx, done, err := f.begin(ctx)
	if err != nil {
		return Listing{}, err
	}
	defer done()
	f.lists.Add(1)
	var capped atomic.Bool
	sc, release, err := f.openCapped(octx, f.s.listBytes, &capped)
	if err != nil {
		return Listing{}, f.fail(ctx, octx, ev, err)
	}
	defer release()
	resolved, err := resolve(sc, p)
	if err != nil {
		return Listing{}, f.fail(ctx, octx, ev, err)
	}
	ev.Details["resolved"] = auditPath(resolved)
	st, err := sc.Stat(resolved)
	if err != nil {
		return Listing{}, f.fail(ctx, octx, ev, err)
	}
	if !st.IsDir() {
		return Listing{}, f.fail(ctx, octx, ev, ErrNotDirectory)
	}
	infos, err := sc.ReadDirContext(octx, resolved)
	l := Listing{Path: resolved, Truncated: capped.Load()}
	if err != nil && !l.Truncated {
		return Listing{}, f.fail(ctx, octx, ev, err)
	}
	l.Entries = make([]Entry, 0, min(len(infos), MaxListEntries))
	for _, fi := range infos {
		l.Entries = append(l.Entries, entryOf(fi))
	}
	slices.SortFunc(l.Entries, func(a, b Entry) int {
		if (a.Kind == "dir") != (b.Kind == "dir") {
			if a.Kind == "dir" {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	if len(l.Entries) > MaxListEntries {
		l.Entries, l.Truncated = l.Entries[:MaxListEntries], true
	}
	links := 0
	for i := range l.Entries {
		e := &l.Entries[i]
		if e.Kind != "link" || e.Unsafe || capped.Load() || octx.Err() != nil || links >= maxLinkTargets {
			continue
		}
		links++
		full := join(resolved, e.Name)
		if t, err := sc.ReadLink(full); err == nil {
			e.Target = displayName(t)
		}
		if st, err := sc.Stat(full); err == nil {
			e.TargetKind = kindOf(st.Mode())
		}
	}
	if octx.Err() != nil {
		return Listing{}, f.fail(ctx, octx, ev, octx.Err())
	}
	l.Truncated = l.Truncated || capped.Load()
	ev.Details["entries"] = len(l.Entries)
	ev.Details["truncated"] = l.Truncated
	if err := f.append(ctx, ev); err != nil {
		return Listing{}, err
	}
	return l, nil
}

// Download writes the regular file at p to the writer that open returns,
// after open got the file's base name and size. It follows links, but
// refuses anything that is not a regular file (ErrNotRegular), so a device
// or FIFO cannot stream forever or block. It never writes more than the
// size given to open. It writes sftp.download with the path, size and
// bytes written, never the contents.
func (f *Files) Download(ctx context.Context, p string, open func(name string, size int64) (io.Writer, error)) (int64, error) {
	ev := f.event(ActionDownload)
	ev.Details["path"] = auditPath(p)
	if ValidPath(p) != nil || p == "/" {
		return 0, f.fail(ctx, ctx, ev, ErrBadPath)
	}
	octx, done, err := f.begin(ctx)
	if err != nil {
		return 0, err
	}
	defer done()
	f.downloads.Add(1)
	start := f.s.now()
	sc, release, err := f.open(octx, 0)
	if err != nil {
		return 0, f.fail(ctx, octx, ev, err)
	}
	defer release()
	// Stat before opening: opening a FIFO would block on the device.
	st, err := sc.Stat(p)
	if err == nil && !st.Mode().IsRegular() {
		err = ErrNotRegular
	}
	if err != nil {
		return 0, f.fail(ctx, octx, ev, err)
	}
	fh, err := sc.Open(p)
	if err != nil {
		return 0, f.fail(ctx, octx, ev, err)
	}
	defer func() { _ = fh.Close() }()
	if st, err = fh.Stat(); err == nil && !st.Mode().IsRegular() {
		err = ErrNotRegular
	}
	if err != nil {
		return 0, f.fail(ctx, octx, ev, err)
	}
	size := st.Size()
	if size < 0 {
		// A size of 2^63 or more from the device (X4).
		return 0, f.fail(ctx, octx, ev, ErrRemoteFailure)
	}
	ev.Details["size"] = size
	w, err := open(path.Base(p), size)
	if err != nil {
		return 0, f.fail(ctx, octx, ev, err)
	}
	cw := &capWriter{w: w, left: size}
	n, err := fh.WriteTo(cw)
	ev.Details["bytes"] = n
	ev.Details["duration_ms"] = f.s.now().Sub(start).Milliseconds()
	switch {
	case errors.Is(err, errFileGrew) && n == size:
		ev.Details["changed"] = true
		err = nil
	case err == nil && n < size:
		ev.Details["changed"] = true
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return n, f.fail(ctx, octx, ev, err)
	}
	if err := f.append(ctx, ev); err != nil {
		return n, err
	}
	return n, nil
}

// maxLinkFollows bounds following links when resolving a listing's path.
const maxLinkFollows = 8

// resolve returns p's absolute path as the device resolves it (realpath),
// following a final link that the device's realpath left alone. A result
// that is not a valid path falls back to p.
func resolve(sc *sftp.Client, p string) (string, error) {
	cur := p
	for range maxLinkFollows {
		r, err := sc.RealPath(cur)
		if err != nil {
			return "", err
		}
		if ValidPath(r) != nil {
			return p, nil
		}
		st, err := sc.Lstat(r)
		if err != nil || st.Mode()&fs.ModeSymlink == 0 {
			return r, nil
		}
		t, err := sc.ReadLink(r)
		if err != nil {
			return r, nil
		}
		if !path.IsAbs(t) {
			t = path.Join(path.Dir(r), t)
		}
		cur = path.Clean(t)
	}
	return p, nil
}

// capWriter writes at most left bytes, then fails with errFileGrew.
type capWriter struct {
	w    io.Writer
	left int64
}

func (c *capWriter) Write(p []byte) (int, error) {
	if c.left <= 0 {
		if len(p) == 0 {
			return 0, nil
		}
		return 0, errFileGrew
	}
	grew := false
	if int64(len(p)) > c.left {
		p, grew = p[:c.left], true
	}
	n, err := c.w.Write(p)
	c.left -= int64(n)
	if err == nil && grew {
		err = errFileGrew
	}
	return n, err
}

// Upload writes size bytes from r to dir/name and returns the file's path
// and the bytes read. The file is created exclusively; an existing name is
// ErrExists unless overwrite is set, and only a regular file is
// overwritten (never through a link). A failed or short upload removes a
// file it created, unless the connection itself was closed (a revocation,
// logout or shutdown acts on the device no further); an overwritten file
// is left as it is. It writes
// sftp.upload with the path, sizes and whether a partial file was removed,
// never the contents.
func (f *Files) Upload(ctx context.Context, dir, name string, size int64, overwrite bool, r io.Reader) (string, int64, error) {
	full := join(dir, name)
	ev := f.event(ActionUpload)
	ev.Details["path"] = auditPath(full)
	ev.Details["size"] = size
	ev.Details["overwrite"] = overwrite
	if ValidPath(dir) != nil || ValidName(name) != nil || ValidPath(full) != nil {
		return "", 0, f.fail(ctx, ctx, ev, ErrBadPath)
	}
	if size < 0 || size > MaxUploadSize {
		return "", 0, f.fail(ctx, ctx, ev, ErrUploadSize)
	}
	octx, done, err := f.begin(ctx)
	if err != nil {
		return "", 0, err
	}
	defer done()
	f.uploads.Add(1)
	start := f.s.now()
	sc, release, err := f.open(octx, 0)
	if err != nil {
		return "", 0, f.fail(ctx, octx, ev, err)
	}
	defer release()
	st, err := sc.Lstat(full)
	exists := err == nil
	switch {
	case exists && !overwrite:
		err = ErrExists
	case exists && !st.Mode().IsRegular():
		err = ErrNotRegular
	case errors.Is(err, os.ErrNotExist):
		err = nil
	}
	if err != nil {
		return "", 0, f.fail(ctx, octx, ev, err)
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if exists {
		flags = os.O_WRONLY | os.O_TRUNC
	}
	fh, err := sc.OpenFile(full, flags)
	if err != nil {
		if !exists {
			if replied(err) {
				if _, serr := sc.Lstat(full); serr == nil {
					err = ErrExists // created meanwhile
				}
				ev.Details["removed"] = false
			} else {
				// The reply was lost, so the device may have created the
				// file: remove it as a failed transfer's, but only while it
				// is still empty. Another writer's file created in the same
				// instant cannot be told apart; at worst an empty one goes.
				ev.Details["removed"] = f.remove(full, true)
			}
		}
		return "", 0, f.fail(ctx, octx, ev, err)
	}
	n, err := fh.ReadFromWithConcurrency(abortable(octx, io.LimitReader(r, size)), uploadConcurrency)
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	if err == nil && n < size {
		err = ErrShortUpload
	}
	ev.Details["bytes"] = n
	ev.Details["duration_ms"] = f.s.now().Sub(start).Milliseconds()
	if err != nil {
		if !exists {
			ev.Details["removed"] = f.remove(full, false)
		}
		return "", n, f.fail(ctx, octx, ev, err)
	}
	if err := f.append(ctx, ev); err != nil {
		return "", n, err
	}
	return full, n, nil
}

// abortable returns a reader of r that fails as soon as ctx ends, even
// while a Read of r blocks: r is read by a goroutine, which ends with the
// next Read of r that returns (the caller bounds those, as the HTTP layer
// does with read deadlines and by closing the body).
func abortable(ctx context.Context, r io.Reader) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		_, err := io.Copy(pw, r)
		_ = pw.CloseWithError(err)
	}()
	context.AfterFunc(ctx, func() { _ = pr.CloseWithError(context.Cause(ctx)) })
	return pr
}

// replied reports whether err is the device's answer to a request, rather
// than the session ending before the answer arrived.
func replied(err error) bool {
	var st *sftp.StatusError
	return errors.As(err, &st) || errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission)
}

// remove deletes a partial upload in a session of its own, since the
// upload's session may have closed with its context. With onlyEmpty, it
// deletes only an empty regular file.
func (f *Files) remove(p string, onlyEmpty bool) bool {
	// Close ends the removal too: a closed connection acts on the device
	// no further.
	ctx, cancel := context.WithTimeout(f.life, HandshakeTimeout)
	defer cancel()
	if f.life.Err() != nil {
		return false
	}
	sc, release, err := f.open(ctx, 0)
	if err != nil {
		return false
	}
	defer release()
	if onlyEmpty {
		if st, err := sc.Lstat(p); err != nil || !st.Mode().IsRegular() || st.Size() != 0 {
			return false
		}
	}
	return sc.Remove(p) == nil
}

// fail records a failed operation and returns its error as a sentinel, or
// as the Abort that stopped it. octx is the operation's context, whose
// cause names an abort.
func (f *Files) fail(ctx, octx context.Context, ev auditEvent, err error) error {
	err = fileError(err)
	// An operation stopped by its caller fails with the caller's reason,
	// not with whatever the closed session made the client return.
	var left *Left
	if errors.As(err, &left) {
		ev.Details["left"] = auditPath(left.Name)
	}
	var abort Abort
	if left == nil && errors.As(context.Cause(octx), &abort) && validAbort(abort) {
		err = abort
	}
	code := errorCode(octx, err)
	if a := Abort(f.EndReason()); left == nil && f.life.Err() != nil && validAbort(a) &&
		(code == "internal" || code == "cancelled" || code == "refused") {
		// Close started, and its closed connection failed the operation
		// before begin named the reason as the cause: the reason still wins
		// over what the torn-down session made the client return.
		err, code = a, string(a)
	}
	ev.Result = "failure"
	ev.Details["error"] = code
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if aerr := f.s.audit.Append(actx, ev); aerr != nil {
		return fmt.Errorf("%w (%w: %w)", err, ErrNotAudited, aerr)
	}
	return err
}

func (f *Files) append(ctx context.Context, ev auditEvent) error {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := f.s.audit.Append(actx, ev); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	return nil
}

// fileError maps the SFTP client's errors to sentinels; others are
// returned as they are.
func fileError(err error) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return ErrNoSuchFile
	case errors.Is(err, os.ErrPermission):
		return ErrPermissionDenied
	}
	var st *sftp.StatusError
	if errors.As(err, &st) {
		return fmt.Errorf("%w (status %d)", ErrRemoteFailure, st.Code)
	}
	return err
}

// errorCode is the constant code audited for a failed operation.
func errorCode(octx context.Context, err error) string {
	if errors.Is(err, ErrLeftBehind) {
		return "left_behind"
	}
	var a Abort
	if (errors.As(context.Cause(octx), &a) || errors.As(err, &a)) && validAbort(a) {
		return string(a)
	}
	codes := []struct {
		err  error
		code string
	}{{ErrBadPath, "bad_path"}, {ErrNoSuchFile, "not_found"}, {ErrPermissionDenied, "permission_denied"},
		{ErrExists, "exists"}, {ErrNotRegular, "not_regular"}, {ErrNotDirectory, "not_directory"},
		{ErrUploadSize, "too_large"}, {ErrShortUpload, "short"}, {io.ErrUnexpectedEOF, "short"},
		{ErrSFTPRefused, "refused"}, {ErrRemoteFailure, "remote_failure"},
		{ErrNotText, "not_text"}, {ErrChangedMeanwhile, "changed"}, {ErrNotEmpty, "not_empty"}, {ErrTreeTooLarge, "too_many"}, {ErrOwner, "owner"}, {ErrLeftBehind, "left_behind"}, {context.DeadlineExceeded, "timeout"}, {context.Canceled, "cancelled"}}
	for _, c := range codes {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	if octx.Err() != nil {
		return "cancelled"
	}
	return "internal"
}

func validAbort(a Abort) bool {
	if a == "" || len(a) > 32 {
		return false
	}
	for _, r := range a {
		if (r < 'a' || r > 'z') && r != '_' {
			return false
		}
	}
	return true
}

// entryOf converts a listed file's attributes.
func entryOf(fi fs.FileInfo) Entry {
	e := Entry{Name: fi.Name(), Kind: kindOf(fi.Mode()), Size: fi.Size(), Mode: fi.Mode().String(),
		ModTime: fi.ModTime().UTC()}
	if ValidName(e.Name) != nil {
		e.Name, e.Unsafe = displayName(e.Name), true
	}
	if e.Kind != "file" || e.Size < 0 {
		e.Size = 0
	}
	return e
}

func kindOf(m fs.FileMode) string {
	switch {
	case m&fs.ModeSymlink != 0:
		return "link"
	case m.IsDir():
		return "dir"
	case m.IsRegular():
		return "file"
	}
	return "other"
}

// displayName is name with invalid UTF-8, control and format characters
// replaced by U+FFFD, bounded to MaxPathBytes.
func displayName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(name, "�") {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			r = utf8.RuneError
		}
		if b.Len()+utf8.RuneLen(r) > MaxPathBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// auditPath is p as audit text: quoted if it is not a valid path, and
// bounded to auditPathBytes.
func auditPath(p string) string {
	if p != "" && ValidPath(p) != nil {
		p = strconv.QuoteToASCII(p)
	}
	if len(p) <= auditPathBytes {
		return p
	}
	cut := auditPathBytes
	for cut > 0 && !utf8.RuneStart(p[cut]) {
		cut--
	}
	return p[:cut] + "…"
}

func join(dir, name string) string {
	if dir == "/" {
		return "/" + name
	}
	return dir + "/" + name
}

// end marks the connection ended for reason, if it has not ended yet.
func (f *Files) end(reason EndReason) {
	f.endOnce.Do(func() {
		f.mu.Lock()
		f.reason = reason
		f.mu.Unlock()
		close(f.ended)
	})
}

// Done is closed when the connection ended on its own (keepalive) or
// Close started.
func (f *Files) Done() <-chan struct{} { return f.ended }

// EndReason is why the connection ended, or "" while it runs.
func (f *Files) EndReason() EndReason {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reason
}

// Recheck checks again that the user may still connect, that the vault
// is unsealed and that every pin of the chain is unchanged. It returns
// rbac.ErrForbidden, rbac.ErrNotMember, ErrSealed or ErrPinRevoked when not.
func (f *Files) Recheck(ctx context.Context) error {
	return f.s.recheck(ctx, f.actorID, f.workspaceID, f.client)
}

// Close ends the connection and its chain, aborting running operations
// with reason as their cause, and writes the end event with the reason,
// the duration and the operation counts. Only the first call does
// anything; it returns an error only if the event could not be written.
func (f *Files) Close(reason EndReason) error {
	var err error
	f.closed.Do(func() {
		if !reason.valid() {
			reason = EndError
		}
		f.mu.Lock()
		f.closing = true
		f.mu.Unlock()
		f.end(reason)
		f.cancel()
		_ = f.client.Close()
		done := make(chan struct{})
		go func() {
			f.ops.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(opsWait):
		}
		ev := f.event(ActionFiles)
		ev.Details["phase"] = "end"
		ev.Details["reason"] = string(f.EndReason())
		ev.Details["duration_ms"] = f.s.now().Sub(f.started).Milliseconds()
		ev.Details["lists"] = f.lists.Load()
		ev.Details["downloads"] = f.downloads.Load()
		ev.Details["uploads"] = f.uploads.Load()
		ctx, cancel := context.WithTimeout(context.Background(), failureAuditTimeout)
		defer cancel()
		if aerr := f.s.audit.Append(ctx, ev); aerr != nil {
			err = fmt.Errorf("writing audit event: %w", aerr)
		}
	})
	return err
}

func (f *Files) String() string {
	return fmt.Sprintf("sshx.Files{Connection:%s HostID:%s EndpointID:%s}", f.Connection, f.HostID, f.EndpointID)
}

// GoString implements fmt.GoStringer for %#v.
func (f *Files) GoString() string { return f.String() }

// Format writes the String form for every verb.
func (f *Files) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, f.String()) }

// LogValue implements slog.LogValuer.
func (f *Files) LogValue() slog.Value {
	return slog.GroupValue(slog.String("connection", f.Connection), slog.String("host", f.HostID),
		slog.String("endpoint", f.EndpointID))
}
