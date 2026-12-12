package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/recording"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// Moving a live terminal to another window (T9.2a): the window that has
// it sends {"type":"detach"}, the server answers {"type":"detached",
// "ticket":"…"} and stops reading the terminal, and the new window opens
// …/terminal/attach with the ticket as a subprotocol. The terminal never
// belongs to a socket: a heldTerminal owns it from open to end (review M7).
const (
	// reattachProtocol prefixes the reattach ticket in
	// Sec-WebSocket-Protocol, beside the CSRF subprotocol. A subprotocol
	// never lands in a URL, a log or a Referer.
	reattachProtocol = "lumarack.reattach."
	// reattachTicketTTL is how long a reattach ticket can be redeemed.
	reattachTicketTTL = 30 * time.Second
	// reattachTicketBytes is a ticket's random length.
	reattachTicketBytes = 32
	// terminalAttachTimeout ends a detached terminal nobody attached.
	terminalAttachTimeout = 30 * time.Second
	// closeMoved closes a socket whose terminal another window attached.
	closeMoved websocket.StatusCode = 4002
	// closeMovedReason is closeMoved's constant reason.
	closeMovedReason = "moved"
)

// msgAttachRefused is the one refusal of an attach, whatever the cause: a
// window learns nothing about another user's or session's terminals.
const msgAttachRefused = "The terminal could not be moved to this window. It may have ended."

// reattachTicket is what a ticket is bound to: the user, the app session
// (its registry key), the workspace, host and endpoint, and the terminal.
type reattachTicket struct {
	user, session, ws, host, ep string
	held                        *heldTerminal
	expires                     time.Time
}

// reattachTickets are the outstanding reattach tickets, one at most per
// terminal, so at most maxTerminals. Only each ticket's SHA-256 is kept;
// the first redemption uses it up, refused or not.
type reattachTickets struct {
	mu      sync.Mutex
	now     func() time.Time
	pending map[[sha256.Size]byte]reattachTicket
}

func newReattachTickets(now func() time.Time) *reattachTickets {
	return &reattachTickets{now: now, pending: map[[sha256.Size]byte]reattachTicket{}}
}

// issue returns a new ticket for t, replacing any earlier one of t.
func (rt *reattachTickets) issue(t reattachTicket) string {
	var raw [reattachTicketBytes]byte
	_, _ = rand.Read(raw[:]) // never fails (crypto/rand)
	v := base64.RawURLEncoding.EncodeToString(raw[:])
	rt.mu.Lock()
	defer rt.mu.Unlock()
	now := rt.now()
	for k, p := range rt.pending {
		if !now.Before(p.expires) || p.held == t.held {
			delete(rt.pending, k)
		}
	}
	t.expires = now.Add(reattachTicketTTL)
	rt.pending[sha256.Sum256([]byte(v))] = t
	return v
}

// redeem uses up the ticket v and returns what it is bound to, if it was
// valid and has not expired.
func (rt *reattachTickets) redeem(v string) (reattachTicket, bool) {
	if len(v) != base64.RawURLEncoding.EncodedLen(reattachTicketBytes) {
		return reattachTicket{}, false
	}
	k := sha256.Sum256([]byte(v))
	rt.mu.Lock()
	defer rt.mu.Unlock()
	p, ok := rt.pending[k]
	delete(rt.pending, k)
	if !ok || !rt.now().Before(p.expires) {
		return reattachTicket{}, false
	}
	return p, true
}

// drop removes the ticket of the terminal held, once it ended.
func (rt *reattachTickets) drop(held *heldTerminal) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for k, p := range rt.pending {
		if p.held == held {
			delete(rt.pending, k)
		}
	}
}

// matches reports whether the ticket is bound to this user, session and
// path. Every field is compared, so the time does not say which differed.
func (t reattachTicket) matches(user, session, ws, host, ep string) bool {
	eq := func(a, b string) int { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) }
	return eq(t.user, user)&eq(t.session, session)&eq(t.ws, ws)&eq(t.host, host)&eq(t.ep, ep) == 1
}

// reattachTicketsOf returns the reattach tickets r offers as
// subprotocols.
func reattachTicketsOf(r *http.Request) []string {
	var got []string
	for _, v := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			if t, ok := strings.CutPrefix(strings.TrimSpace(p), reattachProtocol); ok {
				got = append(got, t)
			}
		}
	}
	return got
}

// termSocket is one browser socket of a held terminal.
type termSocket struct {
	conn *websocket.Conn
	// detached is set once the socket gave its terminal up; any later
	// message closes it.
	detached atomic.Bool
	// moved is closed when another window attached the terminal.
	moved chan struct{}
}

// heldTerminal owns one open terminal for its whole life (T9.2a, review
// M7): the registry slot under the app session that opened it, the
// recording, the rechecks, the session's expiry and, while no socket is
// attached, the attach deadline. Sockets only attach and detach. One pump
// reads the output and sends it to the attached socket.
type heldTerminal struct {
	h    *terminalHandlers
	term *sshx.Terminal
	rec  *recording.Recorder
	lt   *liveTerminal
	live liveSession
	// cancel ends ctx, the registry's context of the terminal.
	ctx    context.Context
	cancel context.CancelFunc

	user, ws, host, ep string
	expires            time.Time

	active atomic.Bool
	// endCh takes the first reason a socket or the pump reports.
	endCh chan sshx.EndReason
	// ending is closed once the terminal stops; done once its end event
	// was written, with reason set before.
	ending, done chan struct{}
	reason       sshx.EndReason

	// outMu orders output with moving the socket: a chunk goes only to the
	// socket attached when its write starts, and the detached message is
	// the old socket's last output.
	outMu sync.Mutex
	sock  atomic.Pointer[termSocket] // nil while detached
	// old is the detached socket, closed with closeMoved on attach.
	old *termSocket
	// gen counts detaches, so run restarts the deadline on each.
	gen atomic.Int64
	// wake tells the pump a socket was attached; state tells run that the
	// terminal was detached or attached.
	wake, state chan struct{}

	// inMu orders writes to the shell: typed input, mirror frames and
	// MultiExec lines (T9.4), so a line never lands inside another write.
	inMu sync.Mutex
	// mirrorDropped counts mirror frames dropped because the terminal was
	// not in a live group (T9.4).
	mirrorDropped atomic.Int64
	// lineBusy is set while a MultiExec line waits for or makes its write.
	lineBusy atomic.Bool
}

// write sends input to the shell, one write at a time.
func (t *heldTerminal) write(b []byte) error {
	t.inMu.Lock()
	defer t.inMu.Unlock()
	_, err := t.term.Write(b)
	return err
}

// writeIf writes b once it holds the input lock and ok still reports true;
// otherwise it returns errNotMember and writes nothing.
func (t *heldTerminal) writeIf(b []byte, ok func() bool) error {
	t.inMu.Lock()
	defer t.inMu.Unlock()
	if !ok() {
		return errNotMember
	}
	_, err := t.term.Write(b)
	return err
}

// hold makes the holder of an open, rechecked terminal.
func (h *terminalHandlers) hold(ctx context.Context, cancel context.CancelFunc, lt *liveTerminal, live liveSession,
	term *sshx.Terminal, rec *recording.Recorder, user, ws, host, ep string, expires time.Time) *heldTerminal {
	return &heldTerminal{h: h, term: term, rec: rec, lt: lt, live: live, ctx: ctx, cancel: cancel,
		user: user, ws: ws, host: host, ep: ep, expires: expires,
		endCh: make(chan sshx.EndReason, 1), ending: make(chan struct{}), done: make(chan struct{}),
		wake: make(chan struct{}, 1), state: make(chan struct{}, 1)}
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

func isDone(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// endWith ends the terminal for r, unless a reason was reported already.
func (t *heldTerminal) endWith(r sshx.EndReason) {
	select {
	case t.endCh <- r:
	default:
	}
}

// run keeps the terminal until it ends, then closes the recording and the
// terminal, writes its end event and frees its registry slot.
func (t *heldTerminal) run() {
	defer t.h.reg.remove(t.user, t.live.key, t.lt)
	defer t.cancel()
	go t.pump()
	reason := t.watch()
	// Under outMu, so an attach either completes before the end or never
	// starts: no attach event after the end event.
	t.outMu.Lock()
	close(t.ending)
	t.outMu.Unlock()
	// The terminal leaves its MultiExec group before it ends. After
	// ending is closed, so a join racing the end either is undone here or
	// sees ending closed and does nothing.
	t.h.mx.leave(t.ctx, t, leaveEnded)
	if n := t.mirrorDropped.Load(); n > 0 {
		t.h.logger.Info("mirror frames dropped", "connection", t.term, "frames", n)
	}
	t.h.tickets.drop(t)
	t.h.finish(t.term, t.rec, reason)
	t.reason = reason
	close(t.done)
}

// watch rechecks the terminal, attached or not, and returns why it ends.
func (t *heldTerminal) watch() sshx.EndReason {
	check := time.NewTicker(t.h.checkIn)
	defer check.Stop()
	expiry := time.NewTimer(t.expires.Sub(t.h.now()))
	defer expiry.Stop()
	var deadline *time.Timer
	var deadlineC <-chan time.Time
	var deadlineGen int64
	defer func() {
		if deadline != nil {
			deadline.Stop()
		}
	}()
	for {
		select {
		case r := <-t.endCh:
			// A logout or shutdown at the same moment wins: its reason is
			// the one the audit event must carry.
			if sr := t.lt.stopReason(); sr != "" {
				return sr
			}
			return r
		case <-t.ctx.Done():
			if r := t.lt.stopReason(); r != "" {
				return r
			}
			return sshx.EndShutdown
		case <-expiry.C:
			return sshx.EndExpired
		case <-check.C:
			if r := t.h.recheck(t.ctx, t.term, t.live, t.active.Swap(false)); r != "" {
				return r
			}
			// run_fleet, the host's environment and live mode's idle
			// time of a MultiExec member (T9.4).
			t.h.mx.recheck(t.ctx, t)
		case <-t.state:
			attached := t.sock.Load() != nil
			if gen := t.gen.Load(); !attached && (deadline == nil || gen != deadlineGen) {
				if deadline != nil {
					deadline.Stop()
				}
				deadline, deadlineGen = time.NewTimer(t.h.attachIn), gen
				deadlineC = deadline.C
			} else if attached && deadline != nil {
				deadline.Stop()
				deadline, deadlineC = nil, nil
			}
		case <-deadlineC:
			return sshx.EndDetachExpired
		}
	}
}

// pump reads the output and sends it to the attached socket. With a
// recording, output is recorded when it is read, before it is sent, so the
// recording runs on across a move. A chunk read just before a detach waits
// for the next socket: one chunk at most is held, never a buffer.
func (t *heldTerminal) pump() {
	buf := make([]byte, terminalChunk)
	for {
		n, err := t.term.Read(buf)
		if n > 0 && t.rec != nil {
			if rerr := t.rec.Output(buf[:n]); rerr != nil {
				t.endWith(sshx.EndRecordingFailed)
				return
			}
		}
		if n > 0 && !t.deliver(buf[:n]) {
			return
		}
		if err != nil {
			r := t.term.EndReason()
			if r == "" {
				r = sshx.EndError
			}
			t.endWith(r)
			return
		}
	}
}

// deliver sends b to the attached socket, waiting for one while the
// terminal is detached. It reports false once the terminal stops.
func (t *heldTerminal) deliver(b []byte) bool {
	connCtx := context.WithoutCancel(t.ctx)
	for {
		t.outMu.Lock()
		if s := t.sock.Load(); s != nil {
			wctx, cancel := context.WithTimeout(connCtx, terminalWriteTimeout)
			err := s.conn.Write(wctx, websocket.MessageBinary, b)
			cancel()
			t.outMu.Unlock()
			if err != nil {
				t.endWith(sshx.EndClientClosed)
				return false
			}
			return true
		}
		t.outMu.Unlock()
		select {
		case <-t.wake:
		case <-t.ending:
			return false
		}
	}
}

// connect makes s the terminal's socket and sends it the connected
// message. With attach, the terminal must be detached; it is attached
// again and its old socket is closed with closeMoved.
func (t *heldTerminal) connect(s *termSocket, attach bool) bool {
	t.outMu.Lock()
	defer t.outMu.Unlock()
	if isDone(t.ending) || (attach && t.sock.Load() != nil) {
		return false
	}
	// The browser shows the recording indicator before any output.
	connected := []byte(`{"type":"connected"}`)
	if t.rec != nil {
		connected = []byte(`{"type":"connected","recording":true}`)
	}
	// The attach is committed before the window is told it is connected.
	if attach {
		if err := t.term.Attach(t.ctx); err != nil {
			t.h.logger.Error("attaching terminal", "terminal", t.term, "err", err)
			return false
		}
		if t.old != nil {
			close(t.old.moved)
			t.old = nil
		}
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(t.ctx), terminalWriteTimeout)
	defer cancel()
	if err := s.conn.Write(wctx, websocket.MessageText, connected); err != nil {
		// The window is gone: the terminal has no socket and ends.
		t.endWith(sshx.EndClientClosed)
		return false
	}
	t.sock.Store(s)
	signal(t.wake)
	signal(t.state)
	return true
}

// detachedMessage hands the reattach ticket to the window that detached.
type detachedMessage struct {
	Type   string `json:"type"` // "detached"
	Ticket string `json:"ticket"`
}

// detach gives the terminal up from s, if s has it: reading stops, a
// ticket is issued and sent on s as its last message, and the attach
// deadline starts. It returns a reason only when the terminal must end.
func (t *heldTerminal) detach(s *termSocket) sshx.EndReason {
	t.outMu.Lock()
	defer t.outMu.Unlock()
	if t.sock.Load() != s {
		return ""
	}
	if err := t.term.Detach(t.ctx); err != nil {
		t.h.logger.Error("detaching terminal", "terminal", t.term, "err", err)
		return sshx.EndError
	}
	v := t.h.tickets.issue(reattachTicket{user: t.user, session: t.live.key, ws: t.ws, host: t.host, ep: t.ep, held: t})
	t.sock.Store(nil)
	s.detached.Store(true)
	t.old = s
	t.gen.Add(1)
	signal(t.state)
	// A group lives in one page: a moved pane leaves it (T9.4 Decision 6).
	t.h.mx.leave(t.ctx, t, leaveMoved)
	if b, err := json.Marshal(detachedMessage{Type: "detached", Ticket: v}); err == nil {
		wctx, cancel := context.WithTimeout(context.WithoutCancel(t.ctx), terminalWriteTimeout)
		_ = s.conn.Write(wctx, websocket.MessageText, b)
		cancel()
	}
	return ""
}

// serveSocket runs conn as the terminal's socket until the terminal ends,
// the socket closes, or another window takes the terminal. A socket that
// closes while it has the terminal ends it, as before T9.2a; one that gave
// it up does not. With attach, a refused attach closes with closeRefused.
func (t *heldTerminal) serveSocket(conn *websocket.Conn, attach bool) {
	s := &termSocket{conn: conn, moved: make(chan struct{})}
	connCtx := context.WithoutCancel(t.ctx)
	if !t.connect(s, attach) {
		if attach {
			t.h.refuse(connCtx, conn, "attach_refused", msgAttachRefused)
			return
		}
		t.endWith(sshx.EndClientClosed)
		<-t.done
		closeEnded(conn, t.reason)
		return
	}
	sctx, scancel := context.WithCancel(connCtx)
	defer scancel()
	read := make(chan sshx.EndReason, 1)
	go func() { read <- t.input(connCtx, s) }()
	go func() {
		if r := t.h.ping(sctx, connCtx, conn); r != "" {
			if t.sock.Load() == s {
				t.endWith(r)
				return
			}
			_ = conn.CloseNow()
		}
	}()
	select {
	case r := <-read:
		if r == "" {
			// A socket that gave its terminal up closed; the terminal
			// waits for its next window.
			return
		}
		t.endWith(r)
		<-t.done
		closeEnded(conn, t.reason)
	case <-t.done:
		closeEnded(conn, t.reason)
	case <-s.moved:
		_ = conn.Close(closeMoved, closeMovedReason)
	}
}

// closeEnded closes conn with the terminal's end reason; an error closes
// with 1011.
func closeEnded(conn *websocket.Conn, reason sshx.EndReason) {
	code := websocket.StatusNormalClosure
	if reason == sshx.EndError {
		code = websocket.StatusInternalError
	}
	_ = conn.Close(code, string(reason))
}

// attach serves GET …/terminal/attach: a window takes over a detached
// terminal with the reattach ticket the detaching window received. The
// tickets offered are used up first, so a refused attach spends them too. It must be
// bound to this user, this app session and this route's workspace, host
// and endpoint, and must not be offered in the query string. Every refusal
// has the same code and message.
func (h *terminalHandlers) attach(w http.ResponseWriter, r *http.Request, live liveSession) {
	ws, hostID, endpointID, ok := keyPath(w, r)
	if !ok {
		return
	}
	// Every ticket offered is used up; only exactly one can attach.
	offered := reattachTicketsOf(r)
	var tk reattachTicket
	valid := false
	for _, v := range offered {
		tk, valid = h.tickets.redeem(v)
	}
	sess, _ := sessionFrom(r.Context())
	reason := ""
	switch {
	case r.URL.RawQuery != "":
		reason = "query"
	case len(offered) != 1:
		reason = "ticket_count"
	case !valid:
		reason = "invalid_ticket"
	case !tk.matches(sess.User.ID, live.key, ws, hostID, endpointID):
		reason = "ticket_mismatch"
		// A valid ticket for someone else's terminal or another route:
		// the terminal's owner sees the attempt in the audit trail (T71).
		if err := tk.held.term.AttachRefused(r.Context(), sess.User.ID, reason); err != nil {
			h.logger.Error("auditing refused attach", "terminal", tk.held.term, "err", err)
		}
	default:
		// Attaches share the opens' rate limit: each writes an event, and
		// a loop of moves must not flood the audit log.
		if ok, _ := h.opens.take(sess.User.ID); !ok {
			reason = "rate"
		}
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{terminalProtocol},
		CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		h.logger.Info("terminal upgrade failed", "user_id", sess.User.ID, "err", err)
		return
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(maxTerminalMessage)
	ctx := context.WithoutCancel(r.Context())
	if conn.Subprotocol() != terminalProtocol {
		_ = conn.Close(websocket.StatusPolicyViolation, "unsupported protocol")
		return
	}
	if reason != "" {
		h.logger.Info("terminal attach refused", "user_id", sess.User.ID, "reason", reason)
		h.refuse(ctx, conn, "attach_refused", msgAttachRefused)
		return
	}
	tk.held.serveSocket(conn, true)
}
