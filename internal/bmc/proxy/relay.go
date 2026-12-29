package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
)

// Bounds on WebSocket relays (T30).
const (
	// maxRelayMessage bounds one message, either way.
	maxRelayMessage = 4 << 20
	// relayIdleMax ends a relay with no message either way.
	relayIdleMax = 15 * time.Minute
	// relayPing and relayPong: both sides are pinged, as terminals are.
	relayPing = 30 * time.Second
	relayPong = 15 * time.Second
	// relayHandshake bounds the BMC's answer to the upgrade.
	relayHandshake = tlslegacy.ResponseHeaderTimeout
	// relayWrite bounds one message write.
	relayWrite = 10 * time.Second
	// Relays running at once per proxy session, per user, per endpoint
	// for all users, and in all. Each is a connection to the BMC beyond
	// the endpoint's pool of 4 (net/http releases an upgraded connection
	// from the pool's count). The endpoint cap counts the panel
	// WebSockets other than the console: console streams have their own
	// allowance, the one hold's maxConsoleStreams, so panel sockets never
	// block the console or its reconnect, nor it them (T4.3b2). An
	// endpoint sees at most 4 + 2 + 2 connections.
	maxRelaysSession  = 4
	maxRelaysUser     = 8
	maxRelaysEndpoint = 2
	maxRelays         = 256
	// maxOfferedProtocols bounds the browser's Sec-WebSocket-Protocol
	// list.
	maxOfferedProtocols = 16
)

// Close codes sent to the browser. Codes and reasons are constant; the
// BMC's are never passed.
const (
	closeLimit websocket.StatusCode = 4429
	closeEnded websocket.StatusCode = 4403
	// closeReleased: an admin released the console (T4.3b2).
	closeReleased websocket.StatusCode = 4409
)

// End reasons of a relay besides the session's.
const (
	relayClientClosed = "client_closed"
	relayClientLost   = "client_lost"
	relayBMCClosed    = "bmc_closed"
	relayBMCLost      = "bmc_lost"
	relayTooLarge     = "too_large"
	relayIdle         = "idle"
	relayReleased     = "released"
)

// relayClose is the browser's close code and reason for each end reason.
func relayClose(reason string) (websocket.StatusCode, string) {
	switch reason {
	case relayClientClosed, relayClientLost:
		return websocket.StatusNormalClosure, ""
	case relayBMCClosed:
		return websocket.StatusNormalClosure, "The BMC closed the connection."
	case relayBMCLost:
		return websocket.StatusBadGateway, "The connection to the BMC was lost."
	case relayTooLarge:
		return websocket.StatusMessageTooBig, "A message was too large."
	case relayIdle:
		return websocket.StatusGoingAway, "The connection was idle."
	case relayReleased:
		return closeReleased, "A workspace admin released this console."
	case endShutdown:
		return websocket.StatusGoingAway, "The server is shutting down."
	case endError:
		return websocket.StatusInternalError, "Something went wrong on the server."
	default:
		return closeEnded, "The panel session ended."
	}
}

// upgrade serves a WebSocket upgrade on a proxy host: it checks who may
// upgrade, dials the BMC through the session's upstream, accepts the
// browser with the protocol the BMC chose, and relays until either side or
// the session ends (T4.2c).
func (s *Service) upgrade(w http.ResponseWriter, r *http.Request, endpoint string) {
	offered, ok := s.wsPrecheck(w, r, endpoint)
	if !ok {
		return
	}
	ps := s.current(r, endpoint)
	if ps == nil {
		s.page(w, http.StatusForbidden, msgOpenFromApp, "")
		return
	}
	s.running.add()
	defer s.running.done()

	t := newTarget(ps.ready.Address, ps.ready.Port)
	h, ok := upHeader(r.Header, s.origin(ps.endpoint), t.origin)
	if !ok {
		s.page(w, http.StatusRequestHeaderFieldsTooLarge, msgHeaders, "")
		return
	}
	if len(offered) > 0 {
		h.Set("Sec-WebSocket-Protocol", strings.Join(offered, ", "))
	}
	up, err := s.upstream(r.Context(), ps)
	if err != nil {
		s.upstreamFailed(w, r, ps, err)
		return
	}
	// Driver matchers compare one spelling of a path (T47).
	if driverMatched(up) {
		foldSlashes(r)
	}
	if driverMatched(up) && !canonicalPath(r) {
		s.page(w, http.StatusBadRequest, msgBadTarget, "")
		return
	}
	// A console stream needs the endpoint's console lock, taken before
	// the relay caps and before the BMC is contacted (T4.3b).
	var hd *hold
	var released <-chan struct{}
	consoleReason := ""
	if consoleKind(up, r) == drivers.ConsoleStream {
		id, err := newRelayID()
		if err != nil {
			s.cfg.Logger.Error("starting BMC console", "session", ps.id, "err", err)
			s.page(w, http.StatusInternalServerError, msgServerError, "")
			return
		}
		var why refusal
		var holder string
		if hd, why, holder = s.consoles.reserve(ps, id, s.cfg.Now()); hd == nil {
			if why == refuseFull {
				s.relayLimit(w, r)
				return
			}
			s.consoleRefused(r.Context(), w, ps, why, holder, "stream")
			return
		}
		released = hd.stop
		defer func() {
			if ended := s.consoles.release(hd, consoleReason, consoleReason == consoleShutdown,
				s.bounds.consoleGrace, s.consoleExpire); ended != nil {
				s.auditConsoleEnd(r.Context(), ended)
			}
		}()
	}
	if !s.sessions.enterRelay(ps, hd != nil) {
		s.relayLimit(w, r)
		return
	}
	defer s.sessions.leaveRelay(ps, hd != nil)
	hctx, cancel := context.WithTimeout(r.Context(), s.bounds.handshake)
	stop := context.AfterFunc(ps.ctx, cancel)
	// A release also ends a dial in progress, so a released hold's
	// streams do not reach the BMC next to its new holder's.
	if released != nil {
		go func() {
			select {
			case <-released:
				cancel()
			case <-hctx.Done():
			}
		}()
	}
	bmc, resp, err := up.DialWebSocket(hctx, &http.Request{Method: http.MethodGet, URL: t.url(r), Host: t.host,
		Header: h, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1})
	timedOut := errors.Is(hctx.Err(), context.DeadlineExceeded)
	releasedNow := released != nil && hd.isReleased(s.consoles)
	stop()
	cancel()
	if resp != nil && resp.Body != nil {
		// Only a failed handshake leaves a body: the BMC's text, never
		// passed.
		_ = resp.Body.Close()
	}
	if err != nil {
		switch {
		case releasedNow:
			s.consoleRefused(r.Context(), w, ps, refuseReleased, "", "stream")
		case timedOut || errors.Is(err, tlslegacy.ErrHTTPTimeout):
			s.page(w, http.StatusGatewayTimeout, msgBMCTimeout, "")
		case resp != nil:
			// The BMC answered, but not with a WebSocket upgrade.
			s.page(w, http.StatusBadGateway, msgBMCInvalid, "")
		default:
			if errors.Is(err, ErrUpstreamEnded) {
				ps.dropUpstream(up)
			}
			s.upstreamFailed(w, r, ps, err)
		}
		return
	}
	if rel, ok := up.(WebSocketReleaser); ok {
		defer rel.ReleaseWebSocket(bmc)
	}
	// The browser gets only a protocol it offered, spelled as it did.
	var chosen []string
	if p := bmc.Subprotocol(); p != "" {
		if !slices.Contains(offered, p) {
			_ = bmc.CloseNow()
			s.page(w, http.StatusBadGateway, msgBMCInvalid, "")
			return
		}
		chosen = []string{p}
	}
	// A session that ended during the handshake starts no relay.
	if !ps.addRelay() {
		_ = bmc.CloseNow()
		s.page(w, http.StatusForbidden, msgNotAllowed, "")
		return
	}
	if hd != nil {
		ref := ""
		if sr, ok := up.(SessionRef); ok {
			ref = sr.BMCSession()
		}
		if err = s.consoleStart(r.Context(), hd, ref); err != nil {
			ps.relays.Add(-1)
			_ = bmc.CloseNow()
			if errors.Is(err, errConsoleReleased) {
				s.consoleRefused(r.Context(), w, ps, refuseReleased, "", "stream")
				return
			}
			s.cfg.Logger.Error("starting BMC console", "session", ps.id, "err", err)
			s.page(w, http.StatusInternalServerError, msgServerError, "")
			return
		}
	}
	rl := &relay{ps: ps, started: s.cfg.Now()}
	if rl.id, err = newRelayID(); err == nil {
		err = s.auditRelayStart(r.Context(), rl)
	}
	if err != nil {
		ps.relays.Add(-1)
		_ = bmc.CloseNow()
		s.cfg.Logger.Error("starting BMC relay", "session", ps.id, "err", err)
		s.page(w, http.StatusInternalServerError, msgServerError, "")
		return
	}
	browser, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: chosen,
		CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		_ = bmc.CloseNow()
		s.auditRelayEnd(r.Context(), rl, relayClientLost)
		consoleReason = consoleLost
		return
	}
	reason := s.runRelay(rl, browser, bmc, released)
	// The shared BMC session ending cut the BMC side.
	if e, ok := up.(BMCSessionEnder); ok && reason == relayBMCLost && e.BMCSessionEnded() {
		reason = endBMCSession
	}
	s.auditRelayEnd(r.Context(), rl, reason)
	consoleReason = consoleEndOf(reason)
}

// relayLimit refuses a WebSocket over a relay cap; it learns why only
// from a close code.
func (s *Service) relayLimit(w http.ResponseWriter, r *http.Request) {
	if c, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled}); err == nil {
		_ = c.Close(closeLimit, "Too many open connections to BMC panels.")
	}
}

// wsPrecheck checks, before any session is looked up, that r is a
// WebSocket handshake a panel page on this origin sent: exactly one
// Origin equal to this proxy origin, and same-origin fetch metadata when
// present (T25, T27). It returns the protocols the browser offered, or
// answers and returns false.
func (s *Service) wsPrecheck(w http.ResponseWriter, r *http.Request, endpoint string) ([]string, bool) {
	offered, okProtocols := offeredList(r.Header)
	site := r.Header.Values("Sec-Fetch-Site")
	switch {
	case !strings.HasPrefix(r.RequestURI, "/"):
		s.page(w, http.StatusBadRequest, msgBadTarget, "")
	case strings.HasPrefix(r.URL.Path, "/.lumarack/"):
		s.page(w, http.StatusNotFound, msgNotFound, "")
	case !isWebSocket(r):
		s.page(w, http.StatusNotImplemented, msgUpgrade, "")
	case !oneOf(r.Header, "Origin", s.origin(endpoint)),
		len(site) > 0 && !oneOf(r.Header, "Sec-Fetch-Site", "same-origin"),
		len(r.Header.Values("Service-Worker")) > 0:
		s.page(w, http.StatusForbidden, msgFetchSite, "")
	case !okProtocols:
		s.page(w, http.StatusBadRequest, msgBadTarget, "")
	default:
		return offered, true
	}
	return nil, false
}

// isWebSocket reports whether r is an HTTP/1.1 WebSocket handshake.
func isWebSocket(r *http.Request) bool {
	key := r.Header.Values("Sec-WebSocket-Key")
	return r.Method == http.MethodGet && r.ProtoAtLeast(1, 1) && r.ProtoMajor == 1 &&
		headerToken(r.Header, "Connection", "upgrade") && oneOf(r.Header, "Upgrade", "websocket") &&
		oneOf(r.Header, "Sec-WebSocket-Version", "13") && len(key) == 1 && key[0] != ""
}

// headerToken reports whether a comma-separated header holds token,
// ignoring case.
func headerToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// offeredList parses the browser's Sec-WebSocket-Protocol list: tokens
// only, at most maxOfferedProtocols. It reports false for anything else.
func offeredList(h http.Header) ([]string, bool) {
	var out []string
	for _, v := range h.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			p = strings.TrimSpace(p)
			if !isToken(p) || len(out) >= maxOfferedProtocols {
				return nil, false
			}
			out = append(out, p)
		}
	}
	return out, true
}

// OfferedProtocols is offeredList for an upstream, which gets a list the
// proxy already checked.
func OfferedProtocols(h http.Header) []string {
	out, _ := offeredList(h)
	return out
}

// isToken reports whether v is an RFC 9110 token.
func isToken(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	for _, c := range []byte(v) {
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`"(),/:;<=>?@[\]{}`, c) >= 0 {
			return false
		}
	}
	return true
}

// tracker counts running relays and lets shutdown wait for them.
type tracker struct {
	mu   sync.Mutex
	n    int
	idle chan struct{} // closed when n drops to zero
}

func (t *tracker) add() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.n == 0 {
		t.idle = make(chan struct{})
	}
	t.n++
}

func (t *tracker) done() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.n--; t.n == 0 {
		close(t.idle)
	}
}

// wait returns once no relay runs, or ctx ends.
func (t *tracker) wait(ctx context.Context) {
	t.mu.Lock()
	if t.n == 0 {
		t.mu.Unlock()
		return
	}
	idle := t.idle
	t.mu.Unlock()
	select {
	case <-idle:
	case <-ctx.Done():
	}
}

func newRelayID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// relay is one WebSocket relay of a proxy session, for its audit events.
type relay struct {
	id      string
	ps      *session
	started time.Time
	// Messages and bytes each way: up is browser to BMC.
	msgsUp, msgsDown, bytesUp, bytesDown atomic.Int64
}

// runRelay relays messages both ways until either side closes, a bound is
// hit, the session ends or stop is closed (an admin released the console;
// nil for other relays), closes both sides and returns why it ended.
func (s *Service) runRelay(rl *relay, browser, bmc *websocket.Conn, stop <-chan struct{}) string {
	browser.SetReadLimit(maxRelayMessage)
	bmc.SetReadLimit(maxRelayMessage)
	// Reads end when a connection closes; they must not use a context
	// that ends with the relay, or the close frames would be lost.
	conn := context.Background()
	ctx, cancel := context.WithCancel(conn)
	var last atomic.Int64
	last.Store(time.Now().UnixNano())

	ended := make(chan string, 4)
	var wg sync.WaitGroup
	run := func(f func() string) {
		wg.Go(func() { ended <- f() })
	}
	run(func() string {
		return s.pump(conn, browser, bmc, rl.ps, &last, &rl.msgsUp, &rl.bytesUp, true)
	})
	run(func() string {
		return s.pump(conn, bmc, browser, rl.ps, &last, &rl.msgsDown, &rl.bytesDown, false)
	})
	run(func() string { return s.pinger(ctx, conn, browser, relayClientLost) })
	run(func() string { return s.pinger(ctx, conn, bmc, relayBMCLost) })

	idle := time.NewTimer(s.bounds.relayIdle)
	defer idle.Stop()
	var reason string
	for reason == "" {
		select {
		case reason = <-ended:
		case <-rl.ps.ctx.Done():
			if reason = rl.ps.reason(); reason == "" {
				reason = endSessionEnded
			}
		case <-stop:
			reason = relayReleased
		case <-idle.C:
			if left := s.bounds.relayIdle - time.Since(time.Unix(0, last.Load())); left > 0 {
				idle.Reset(left)
				continue
			}
			reason = relayIdle
		}
	}
	cancel()
	code, text := relayClose(reason)
	var cw sync.WaitGroup
	cw.Go(func() { _ = browser.Close(code, text) })
	cw.Go(func() { _ = bmc.Close(websocket.StatusNormalClosure, "") })
	cw.Wait()
	_ = browser.CloseNow()
	_ = bmc.CloseNow()
	wg.Wait()
	return reason
}

// pump relays src's messages to dst, keeping their type, and returns why
// it stopped. fromBrowser names src's side.
func (s *Service) pump(ctx context.Context, src, dst *websocket.Conn, ps *session, last *atomic.Int64,
	msgs, bytes *atomic.Int64, fromBrowser bool) string {
	srcClosed, srcLost, dstLost := relayBMCClosed, relayBMCLost, relayClientLost
	if fromBrowser {
		srcClosed, srcLost, dstLost = relayClientClosed, relayClientLost, relayBMCLost
	}
	for {
		typ, b, err := src.Read(ctx)
		switch {
		case errors.Is(err, websocket.ErrMessageTooBig):
			return relayTooLarge
		case err != nil && websocket.CloseStatus(err) != -1:
			return srcClosed
		case err != nil:
			return srcLost
		}
		wctx, cancel := context.WithTimeout(ctx, relayWrite)
		err = dst.Write(wctx, typ, b)
		cancel()
		if err != nil {
			return dstLost
		}
		msgs.Add(1)
		bytes.Add(int64(len(b)))
		now := s.cfg.Now()
		last.Store(time.Now().UnixNano())
		ps.active(now)
	}
}

// pinger pings c until ctx ends and returns lost when a pong does not come
// in time; each ping uses conn, so ending the relay during a ping does
// not cut the connection before its close frame.
func (s *Service) pinger(ctx, conn context.Context, c *websocket.Conn, lost string) string {
	t := time.NewTicker(s.bounds.ping)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ""
		case <-t.C:
		}
		pctx, cancel := context.WithTimeout(conn, s.bounds.pong)
		err := c.Ping(pctx)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return ""
			}
			return lost
		}
	}
}
