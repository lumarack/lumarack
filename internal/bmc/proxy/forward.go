package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
)

// Bounds on proxied requests (T30).
const (
	maxResponseBytes = 64 << 20
	maxRequestBytes  = 256 << 20
	// exchangeMax bounds a whole exchange, and stallMax the time without
	// a byte moving in either direction.
	exchangeMax = 10 * time.Minute
	stallMax    = 60 * time.Second
	// maxInflightSession and maxInflightUser bound requests in flight.
	maxInflightSession = 32
	maxInflightUser    = 64
)

// Constant texts of proxied requests; none quotes the BMC.
const (
	msgFetchSite   = "This request did not come from the panel's own page."
	msgServiceWkr  = "Service workers are not allowed on BMC panels."
	msgBadTarget   = "Bad request."
	msgNotFound    = "Not found."
	msgUpgrade     = "Only WebSocket upgrades are passed to BMC panels."
	msgHeaders     = "The request headers are too large."
	msgUploadSize  = "The upload is larger than 256 MiB."
	msgBusy        = "Too many requests to this panel at once. Try again."
	msgBMCTimeout  = "The BMC did not answer in time."
	msgBMCInvalid  = "The BMC's response was too large or invalid."
	msgBMCRedirect = "The BMC redirected to another address." // #nosec G101 -- a page text
	msgBMCReach    = "The BMC could not be reached."
)

var allowedMethods = map[string]bool{http.MethodGet: true, http.MethodHead: true, http.MethodPost: true,
	http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true, http.MethodOptions: true}

// precheck refuses, before any session is looked up or touched, a request
// a panel page on this origin could not have sent: another site or BMC
// host (by fetch metadata or Origin), a service worker script, a method
// or target the proxy does not pass, and the reserved prefix (T25, T27,
// T4.2a follow-up). Upgrades are checked by wsPrecheck. It answers and returns false on refusal.
func (s *Service) precheck(w http.ResponseWriter, r *http.Request, endpoint string) bool {
	switch {
	case !strings.HasPrefix(r.RequestURI, "/"):
		s.page(w, http.StatusBadRequest, msgBadTarget, "")
	case strings.HasPrefix(r.URL.Path, "/.lumarack/") && (r.URL.Path != shimPath || r.Method != http.MethodGet):
		s.page(w, http.StatusNotFound, msgNotFound, "")
	case !oneOf(r.Header, "Sec-Fetch-Site", "same-origin") && !oneOf(r.Header, "Sec-Fetch-Site", "none"):
		s.page(w, http.StatusForbidden, msgFetchSite, "")
	case len(r.Header.Values("Service-Worker")) > 0:
		s.page(w, http.StatusForbidden, msgServiceWkr, "")
	case !allowedMethods[r.Method]:
		w.Header().Set("Allow", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
		s.page(w, http.StatusMethodNotAllowed, msgMethod, "")
	case r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions &&
		!oneOf(r.Header, "Origin", s.origin(endpoint)):
		s.page(w, http.StatusForbidden, msgFetchSite, "")
	default:
		return true
	}
	return false
}

// navigation reports whether r is a top-level document navigation, which
// counts as activity on the app session (T4.2 Question 1).
func navigation(r *http.Request) bool {
	return oneOf(r.Header, "Sec-Fetch-Mode", "navigate") && oneOf(r.Header, "Sec-Fetch-Dest", "document")
}

// forward sends one browser request to the session's BMC and streams the
// answer back, with headers rebuilt both ways and its bounds (T26, T28,
// T30).
func (s *Service) forward(w http.ResponseWriter, r *http.Request, ps *session) {
	if !s.sessions.enter(ps) {
		w.Header().Set("Retry-After", "1")
		s.page(w, http.StatusTooManyRequests, msgBusy, "")
		return
	}
	defer s.sessions.leave(ps)

	if r.ContentLength > s.bounds.upload {
		s.page(w, http.StatusRequestEntityTooLarge, msgUploadSize, "")
		return
	}
	t := newTarget(ps.ready.Address, ps.ready.Port)
	origin := s.origin(ps.endpoint)
	h, ok := upHeader(r.Header, origin, t.origin)
	if !ok {
		s.page(w, http.StatusRequestHeaderFieldsTooLarge, msgHeaders, "")
		return
	}
	up, err := s.upstream(r.Context(), ps)
	if err != nil {
		s.upstreamFailed(w, r, ps, err)
		return
	}
	// Driver matchers compare one spelling of a path (T47).
	foldSlashes(r)
	if v, ok := typedLogin(r, up); ok {
		h.Set("Authorization", v)
	}
	if driverMatched(up) && !canonicalPath(r) {
		s.page(w, http.StatusBadRequest, msgBadTarget, "")
		return
	}
	if s.panelLogout(r.Context(), w, r, ps, up) || s.panelLogin(w, r, ps, up) ||
		s.consolePage(r.Context(), w, r, ps, up) {
		return
	}
	if _, ok := rewrites(up, r); ok {
		// A rewritten answer is always whole: no part or cached copy of
		// the BMC's own bytes (T4.4 item 6).
		for _, k := range noRewriteConditionals {
			h.Del(k)
		}
		h.Set("Accept-Encoding", "identity")
	} else if _, ok := up.(SecretChecker); ok {
		// Parts of an answer would get the session past the guard.
		h.Del("Range")
		h.Del("If-Range")
	}

	x := newExchange(r.Context(), w, s.bounds)
	defer x.finish()
	// Ending the session (logout, lost access, shutdown) aborts the
	// exchange at once, uploads and downloads included.
	if ps.ctx != nil {
		stop := context.AfterFunc(ps.ctx, x.abort)
		defer stop()
	}
	var body *upBody
	out := &http.Request{Method: r.Method, URL: t.url(r), Host: t.host, Header: h, Proto: "HTTP/1.1",
		ProtoMajor: 1, ProtoMinor: 1, ContentLength: r.ContentLength}
	if r.ContentLength != 0 {
		body = &upBody{x: x, r: r.Body, left: s.bounds.upload, n: &ps.bytesUp}
		out.Body = body
	}
	resp, err := up.RoundTrip(noteDialed(x.ctx, ps), out)
	if err != nil {
		switch {
		case body != nil && body.tooLarge.Load():
			s.page(w, http.StatusRequestEntityTooLarge, msgUploadSize, "")
		case x.stalled.Load() || errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, tlslegacy.ErrHTTPTimeout):
			s.page(w, http.StatusGatewayTimeout, msgBMCTimeout, "")
		default:
			if errors.Is(err, ErrUpstreamEnded) {
				ps.dropUpstream(up)
				if r.Method == http.MethodGet && navigation(r) {
					// Opened anew, or told why it cannot be.
					s.page(w, http.StatusOK, msgBMCReopen, "/")
					return
				}
			}
			s.upstreamFailed(w, r, ps, err)
		}
		return
	}
	defer func() { _ = resp.Body.Close() }()
	// The BMC may answer a cut upload before the transport reports the
	// cut: the answer still says the upload was too large (T30). The flag
	// is stored before the transport cuts the body, so in practice any
	// answer the cut caused sees it. An answer sent before the cut passes
	// as before; either way at most the upload bound reaches the BMC.
	if body != nil && body.tooLarge.Load() {
		s.page(w, http.StatusRequestEntityTooLarge, msgUploadSize, "")
		return
	}
	if resp.StatusCode < 200 || resp.ContentLength > s.bounds.response {
		s.page(w, http.StatusBadGateway, msgBMCInvalid, "")
		return
	}
	hd, ok := t.downHeader(resp, up.ResponseHeaders(r, resp.StatusCode), origin, r.Method == http.MethodHead)
	if !ok {
		s.page(w, http.StatusBadGateway, msgBMCRedirect, "")
		return
	}
	if mislabeled(r, resp) {
		hd.Del("X-Content-Type-Options")
	}
	for _, vs := range hd {
		if echoes(up, []byte(strings.Join(vs, "\n"))) {
			s.page(w, http.StatusBadGateway, msgDriver, "")
			return
		}
	}
	if rw, ok := rewrites(up, r); ok && resp.StatusCode == http.StatusOK && !drivers.Picture(resp) {
		// Buffered and rewritten by the driver; never passed unrewritten.
		out, ok := s.rewrite(x, r, resp, up, rw, origin)
		if !ok {
			s.page(w, http.StatusBadGateway, msgDriver, "")
			return
		}
		if takesShim(r, resp) {
			if out, err = io.ReadAll(&shimmed{r: bytes.NewReader(out)}); err != nil {
				s.page(w, http.StatusBadGateway, msgDriver, "")
				return
			}
		}
		for _, k := range []string{"Accept-Ranges", "Content-Range", "Etag", "Last-Modified"} {
			hd.Del(k)
		}
		hd.Set("Content-Length", strconv.Itoa(len(out)))
		for k, v := range hd {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		ps.bytesDown.Add(int64(len(out)))
		_, _ = w.Write(out)
		return
	}
	if drivers.Redirects(resp.StatusCode) && hd.Get("Location") != "" {
		// The browser follows it without its text, which may be cut or hold
		// the session and would then stop it (R0.19).
		for _, k := range []string{"Content-Encoding", "Content-Type", "Accept-Ranges", "Etag", "Last-Modified"} {
			hd.Del(k)
		}
		hd.Set("Content-Length", "0")
		for k, v := range hd {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		return
	}
	var down io.Reader = resp.Body
	if takesShim(r, resp) {
		down = &shimmed{r: resp.Body, gz: hd.Get("Content-Encoding") == "gzip"}
		for _, k := range []string{"Content-Encoding", "Content-Length", "Accept-Ranges", "Etag", "Last-Modified"} {
			hd.Del(k)
		}
	}
	for k, v := range hd {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead {
		return
	}
	_, err = x.copy(io.LimitReader(down, s.bounds.response+1), s.bounds.response, &ps.bytesDown)
	// A body that ended after the exchange was cut (stall, time limit,
	// session end) may read as a clean end: never pass it as whole.
	if err != nil && !errors.Is(err, io.EOF) || x.ctx.Err() != nil {
		// The status is sent: abort the connection, so the browser never
		// takes a cut body for a whole one.
		panic(http.ErrAbortHandler)
	}
}

// upstream returns the session's upstream, opening it on first use. The
// lock is not held while it opens, which may mean a BMC login (T4.3), so
// ending the session never waits for one; concurrent requests wait for
// the same opening, and an end meanwhile stops the wait.
func (s *Service) upstream(ctx context.Context, ps *session) (Upstream, error) {
	if s.cfg.Upstreams == nil {
		return nil, errNoUpstreams
	}
	if ps.ctx != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(ps.ctx, cancel)
		defer stop()
	}
	ps.upMu.Lock()
	for ps.up == nil && ps.opening != nil {
		ch := ps.opening
		ps.upMu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ErrSessionEnded
		}
		ps.upMu.Lock()
	}
	if ps.up != nil {
		up := ps.up
		ps.upMu.Unlock()
		return up, nil
	}
	ch := make(chan struct{})
	ps.opening = ch
	ps.upMu.Unlock()

	up, err := s.openUpstream(ctx, ps)

	ps.upMu.Lock()
	defer ps.upMu.Unlock()
	ps.opening = nil
	close(ch)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ErrSessionEnded
		}
		return nil, err
	}
	ps.mu.Lock()
	ended := ps.ended
	ps.mu.Unlock()
	if ended {
		up.Close(endSessionEnded)
		return nil, ErrSessionEnded
	}
	ps.up = up
	ps.noteUpstream(up)
	return up, nil
}

var (
	errNoUpstreams   = errors.New("the BMC proxy has no upstreams")
	errUpstreamPanic = errors.New("opening the BMC side failed")
)

// openUpstream opens the session's upstream. A panic in it, such as a
// driver's on a hostile BMC's answer (T48), is an error, so the session's
// waiters are always released.
func (s *Service) openUpstream(ctx context.Context, ps *session) (up Upstream, err error) {
	defer func() {
		if recover() != nil {
			up, err = nil, errUpstreamPanic
		}
	}()
	pub := ps.public()
	ps.mu.Lock()
	pub.Manual = ps.manual
	ps.mu.Unlock()
	return s.cfg.Upstreams.Open(ctx, pub)
}

// dialReasons are the constant reasons of tlslegacy refusals, in order of
// precedence (T29); pin refusals end the session.
var dialReasons = []struct {
	err    error
	reason string
	pin    bool
}{
	{tlslegacy.ErrPinRevoked, "pin_revoked", true},
	{tlslegacy.ErrEndpointChanged, "endpoint_changed", true},
	{tlslegacy.ErrPinMismatch, "pin_mismatch", true},
	{tlslegacy.ErrUnpinned, "unpinned", true},
	{tlslegacy.ErrKeyType, "key_type", false},
	{tlslegacy.ErrCertificate, "certificate", false},
	{tlslegacy.ErrProfile, "profile", false},
	{tlslegacy.ErrHandshake, "handshake", false},
	{tlslegacy.ErrTimeout, "handshake_timeout", false},
	{tlslegacy.ErrDeniedAddress, "denied_address", false},
	{tlslegacy.ErrUnreachable, "unreachable", false},
}

// upstreamFailed answers a request the upstream refused or could not
// send. Lost access ends the session; a tlslegacy refusal writes
// bmc.proxy.dial, and a pin refusal also ends the session.
func (s *Service) upstreamFailed(w http.ResponseWriter, r *http.Request, ps *session, err error) {
	ctx := r.Context()
	if reason := readyReason(err); reason != "" && reason != endPin && reason != endError {
		s.end(ctx, ps, reason)
		if reason == endSealed {
			s.page(w, http.StatusServiceUnavailable, msgSealed, "")
		} else {
			s.page(w, http.StatusForbidden, msgNotAllowed, "")
		}
		return
	}
	if s.poolFailed(w, ps, err) {
		return
	}
	for _, d := range dialReasons {
		if !errors.Is(err, d.err) {
			continue
		}
		s.auditDial(ctx, ps, d.reason)
		if d.pin {
			s.end(ctx, ps, endPin)
			s.page(w, http.StatusConflict, msgPin, "")
		} else {
			s.page(w, http.StatusBadGateway, msgBMCReach, "")
		}
		return
	}
	if errors.Is(err, tlslegacy.ErrBodyTooLarge) || errors.Is(err, tlslegacy.ErrHTTP) {
		s.page(w, http.StatusBadGateway, msgBMCInvalid, "")
		return
	}
	if !errors.Is(err, context.Canceled) && !errors.Is(err, ErrSessionEnded) {
		// A url.Error names the BMC URL, whose query may hold a console
		// token (T23), and what it wraps may quote a redirect.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = tlslegacy.CleanErr(ue)
		}
		s.cfg.Logger.Error("proxying a BMC request", "session", ps.id, "err", err)
	}
	s.page(w, http.StatusBadGateway, msgBMCInvalid, "")
}

// exchange is one proxied request's bounds: its context ends after
// exchangeMax, or stallMax after the last byte moved either way, and the
// connection's deadlines follow (T30).
type exchange struct {
	stall   time.Duration
	ctx     context.Context
	cancel  context.CancelFunc
	rc      *http.ResponseController
	w       http.ResponseWriter
	watch   *time.Timer
	stalled atomic.Bool

	mu   sync.Mutex
	done bool
}

func newExchange(parent context.Context, w http.ResponseWriter, b bounds) *exchange {
	ctx, cancel := context.WithTimeout(parent, b.exchange)
	x := &exchange{stall: b.stall, ctx: ctx, cancel: cancel, rc: http.NewResponseController(w), w: w}
	x.watch = time.AfterFunc(b.stall, func() {
		x.stalled.Store(true)
		cancel()
	})
	x.progress()
	return x
}

// progress records that bytes moved: the stall timer and the
// connection's deadlines start again.
func (x *exchange) progress() {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.done {
		return
	}
	x.watch.Reset(x.stall)
	d := time.Now().Add(x.stall)
	_ = x.rc.SetReadDeadline(d)
	_ = x.rc.SetWriteDeadline(d)
}

// abort ends the exchange now: its context, and any read from or write
// to the browser blocked meanwhile.
func (x *exchange) abort() {
	x.cancel()
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.done {
		_ = x.rc.SetReadDeadline(time.Now())
		_ = x.rc.SetWriteDeadline(time.Now())
	}
}

// finish ends the exchange; the connection's write deadline is cleared
// for the next request on it.
func (x *exchange) finish() {
	x.mu.Lock()
	x.done = true
	x.mu.Unlock()
	x.watch.Stop()
	x.cancel()
	_ = x.rc.SetWriteDeadline(time.Time{})
}

// copy streams the BMC's body to the browser and returns the bytes sent;
// more than limit bytes is an error.
func (x *exchange) copy(body io.Reader, limit int64, count *atomic.Int64) (int64, error) {
	buf := make([]byte, 32<<10)
	var n int64
	for {
		k, rerr := body.Read(buf)
		if k > 0 {
			x.progress()
			if n+int64(k) > limit {
				return n, errResponseTooLarge
			}
			wk, werr := x.w.Write(buf[:k])
			n += int64(wk)
			count.Add(int64(wk))
			if werr != nil {
				return n, werr
			}
			_ = x.rc.Flush()
			x.progress()
		}
		if rerr != nil {
			return n, rerr
		}
	}
}

// upBody is a request body on its way to the BMC: at most maxRequestBytes,
// an error past it rather than a cut, and progress for the stall timer.
type upBody struct {
	x        *exchange
	r        io.ReadCloser
	left     int64
	n        *atomic.Int64
	tooLarge atomic.Bool
}

var (
	errUploadTooLarge   = errors.New("the upload is too large")
	errResponseTooLarge = errors.New("the response is too large")
	errResponseCoding   = errors.New("the response is not packed as it says")
)

// bounds are a service's limits on proxied requests: the constants, or
// shorter ones in tests.
type bounds struct {
	upload, response int64
	stall, exchange  time.Duration
	// Relays (T4.2c): the wait for the BMC's upgrade, the idle limit, and
	// pings.
	handshake, relayIdle, ping, pong time.Duration
	// consoleGrace keeps a console's lock after its last relay (T4.3b).
	consoleGrace time.Duration
}

var defaultBounds = bounds{upload: maxRequestBytes, response: maxResponseBytes, stall: stallMax,
	exchange: exchangeMax, handshake: relayHandshake, relayIdle: relayIdleMax, ping: relayPing, pong: relayPong,
	consoleGrace: consoleGrace}

func (b *upBody) Read(p []byte) (int, error) {
	if b.left < 0 {
		return 0, errUploadTooLarge
	}
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.r.Read(p)
	if int64(n) > b.left {
		b.left = -1
		b.tooLarge.Store(true)
		return 0, errUploadTooLarge
	}
	b.left -= int64(n)
	b.n.Add(int64(n))
	if n > 0 {
		b.x.progress()
	}
	return n, err
}

func (b *upBody) Close() error { return b.r.Close() }
