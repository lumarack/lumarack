package vmedia

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Handler returns the listener's handler. It serves only GET and HEAD of
// /vm/<token>/<image name>, to the token's source address, with at most
// one range. Everything else gets the same empty 404 (T9.9 Decision 3).
// The source is checked before the token is looked up, so a request from
// any other address learns nothing about tokens. Only the right source
// with a live token can see a 410 (the file changed) or a 503 (too many
// reads).
func (s *Service) Handler() http.Handler { return http.HandlerFunc(s.serveHTTP) }

func (s *Service) serveHTTP(w http.ResponseWriter, r *http.Request) {
	// Every answer, refusals included, gets the stall limit: a client that
	// pipelines requests and never reads cannot pin the connection.
	rc := http.NewResponseController(w) // #nosec G117 -- used only inside this request
	_ = rc.SetWriteDeadline(time.Now().Add(s.stall))
	// Close waits for requests in flight, so none writes to the store
	// after it.
	s.mu.Lock()
	closed := s.closed
	if !closed {
		s.reqWG.Add(1)
	}
	s.mu.Unlock()
	if closed {
		s.notFound(w, ReasonBusy)
		return
	}
	defer s.reqWG.Done()
	// A request body is never read: one is refused, and the connection
	// closed, so a slow body cannot hold it open.
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || r.ContentLength != 0 ||
		len(r.TransferEncoding) > 0 {
		w.Header().Set("Connection", "close")
		s.notFound(w, ReasonMethod)
		return
	}
	src, ok := remoteAddr(r)
	if ok {
		s.mu.Lock()
		ok = s.sources[src] > 0
		s.mu.Unlock()
	}
	if !ok {
		s.notFound(w, ReasonSource)
		return
	}
	raw, name, ok := parsePath(r)
	if !ok {
		s.notFound(w, ReasonPath)
		return
	}
	sum := sha256.Sum256(raw)
	clear(raw)
	s.mu.Lock()
	tok := s.byHash[sum]
	s.mu.Unlock()
	if tok == nil || subtle.ConstantTimeCompare(tok.hash[:], sum[:]) != 1 {
		s.notFound(w, ReasonToken)
		return
	}
	if !slices.Contains(tok.sources, src) {
		s.notFound(w, ReasonSource)
		return
	}
	if !s.now().Before(tok.expires) {
		s.notFound(w, ReasonExpired)
		return
	}
	if name != tok.f.name {
		s.notFound(w, ReasonToken)
		return
	}
	if ranges := r.Header.Values("Range"); len(ranges) > 1 || (len(ranges) == 1 && strings.Contains(ranges[0], ",")) {
		s.notFound(w, ReasonRange)
		return
	}
	if !s.endpointCurrent(r.Context(), tok) {
		s.notFound(w, ReasonToken)
		return
	}
	if !s.acquire(tok) {
		s.refuse(ReasonBusy)
		h := w.Header()
		setSafeHeaders(h)
		h.Set("Retry-After", "5")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer s.release(tok)

	var fh *os.File
	var err error
	if slices.Contains(s.dirs, tok.f.dir) {
		fh, err = openImage(tok.f)
	} else {
		err = errChanged // the directory is no longer configured
	}
	if err != nil {
		s.refuse(ReasonGone)
		setSafeHeaders(w.Header())
		w.WriteHeader(http.StatusGone)
		return
	}
	defer func() { _ = fh.Close() }()

	// A token revoked while this read runs stops it, as does the client.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(tok.ctx, cancel)
	defer stop()

	h := w.Header()
	setSafeHeaders(h)
	h.Set("Content-Type", "application/octet-stream")
	sw := &stallWriter{ResponseWriter: w, rc: rc, stall: s.stall, tok: tok}
	if r.Method == http.MethodGet {
		// The first fetch is audited when its first bytes are written, not
		// when the read ends.
		sw.onFirst = func() { s.recordFirst(tok, src) }
	}
	http.ServeContent(sw, r, "", time.Unix(0, tok.f.mtime), &fileReader{ctx: ctx, f: fh})
	s.persistBytes(tok, sw.n)
}

// notFound answers the constant 404: no body, the same headers for every
// reason.
func (s *Service) notFound(w http.ResponseWriter, reason string) {
	s.refuse(reason)
	setSafeHeaders(w.Header())
	w.WriteHeader(http.StatusNotFound)
}

func setSafeHeaders(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
}

// acquire takes a read slot of the token and of the server.
func (s *Service) acquire(tok *token) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tok.streams >= perTokenStreams || s.streams.Load() >= serverStreams {
		return false
	}
	tok.streams++
	s.streams.Add(1)
	return true
}

func (s *Service) release(tok *token) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok.streams--
	s.streams.Add(-1)
}

// remoteAddr is the connection's peer address, unmapped and without zone.
// The listener is reached directly by BMCs: no forwarded header is read.
func remoteAddr(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().WithZone("").Unmap(), true
}

// parsePath splits /vm/<token>/<image name>: a 43-character base64url
// token (32 bytes) and a valid image name, with nothing escaped.
func parsePath(r *http.Request) ([]byte, string, bool) {
	if r.URL.RawPath != "" {
		return nil, "", false
	}
	return parseTokenPath(r.URL.Path)
}

// parseTokenPath splits a decoded /vm/<token>/<image name> path.
func parseTokenPath(path string) ([]byte, string, bool) {
	rest, ok := strings.CutPrefix(path, "/vm/")
	if !ok {
		return nil, "", false
	}
	text, name, ok := strings.Cut(rest, "/")
	if !ok || len(text) != base64.RawURLEncoding.EncodedLen(tokenBytes) || !ValidImageName(name) {
		return nil, "", false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil || len(raw) != tokenBytes {
		return nil, "", false
	}
	return raw, name, true
}

// stallWriter gives each write the stall limit to complete, so a client
// that stops reading is dropped. It records the status and body bytes,
// adds them to the token as they are written, and calls onFirst once at
// the first body bytes of a 200 or 206.
type stallWriter struct {
	http.ResponseWriter
	rc      *http.ResponseController
	stall   time.Duration
	tok     *token
	onFirst func()
	status  int
	n       int64
}

func (w *stallWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *stallWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	_ = w.rc.SetWriteDeadline(time.Now().Add(w.stall))
	n, err := w.ResponseWriter.Write(p)
	w.n += int64(n)
	w.tok.bytes.Add(int64(n))
	if n > 0 && w.onFirst != nil && (w.status == http.StatusOK || w.status == http.StatusPartialContent) {
		f := w.onFirst
		w.onFirst = nil
		f()
	}
	return n, err
}

// fileReader is the image file for ServeContent; reads stop when ctx ends.
type fileReader struct {
	ctx context.Context
	f   *os.File
}

func (r *fileReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.f.Read(p)
}

func (r *fileReader) Seek(offset int64, whence int) (int64, error) { return r.f.Seek(offset, whence) }

var _ io.ReadSeeker = (*fileReader)(nil)

// Server timeouts. There is no overall read or write timeout: an install
// reads a multi-GiB image for a long time, and a read deadline left on the
// connection would cancel the request while it streams. Headers are
// bounded, bodies refused, and stallWriter bounds each write.
const (
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 60 * time.Second
	maxHeaderBytes    = 8 << 10
)

// NewServer returns the listener's server. With cert it serves HTTPS with
// the app's modern settings (TLS 1.2 or later, Go's default suites; never
// tlslegacy); without it, plain HTTP, which the operator opted into.
func NewServer(h http.Handler, cert *tls.Certificate, logger *slog.Logger) *http.Server {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
	if logger != nil {
		srv.ErrorLog = slog.NewLogLogger(logger.Handler(), slog.LevelWarn)
	}
	if cert != nil {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*cert}}
	}
	// HTTP/1.1 only: BMCs do not use HTTP/2, and its multiplexing would
	// add surface for nothing.
	srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	return srv
}

// MaxConns bounds the listener's open connections.
const MaxConns = 64

// LimitListener accepts at most n open connections at a time; further
// clients wait in the kernel's backlog.
func LimitListener(ln net.Listener, n int) net.Listener {
	return &limitListener{Listener: ln, sem: make(chan struct{}, n)}
}

type limitListener struct {
	net.Listener
	sem chan struct{}
}

func (l *limitListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
