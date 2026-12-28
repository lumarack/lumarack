package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/recording"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/shellprompt"
)

// msgRecordingUnavailable is the refusal when a terminal must be recorded
// and cannot be.
const msgRecordingUnavailable = "This terminal must be recorded, but recording is unavailable (disk space or the recordings quota). Ask an admin."

// Terminals is what the HTTP layer needs from the sshx service for
// terminals. The service checks connect again and audits every terminal.
type Terminals interface {
	OpenTerminalAsked(ctx context.Context, actorID, workspaceID, hostID, endpointID string,
		login *credential.Credential, size sshx.TerminalSize, prompt ...sshx.Prompt) (*sshx.Terminal, error)
}

// Terminal bounds.
const (
	// maxTerminalMessage is the largest message a browser may send; the
	// client splits larger pastes.
	maxTerminalMessage = 64 << 10
	// maxControlMessage is the largest control (text) message.
	maxControlMessage = 1 << 10
	// terminalChunk is the largest output message.
	terminalChunk = 32 << 10
	// terminalWriteTimeout bounds sending one message; a browser that does
	// not read stalls the SSH channel instead of growing a buffer.
	terminalWriteTimeout = 10 * time.Second
	// terminalCheckInterval is how often a terminal checks its session,
	// permission and the vault again.
	terminalCheckInterval = 15 * time.Second
	terminalPingInterval  = 30 * time.Second
	terminalPongTimeout   = 15 * time.Second
	maxTerminalsPerUser   = 16
	maxTerminals          = 256
	terminalOpensPerUser  = 20
	terminalOpenWindow    = time.Minute
)

// Close codes besides the standard ones: an open that was refused, after
// an error message.
const closeRefused websocket.StatusCode = 4001

// terminalError is the message sent before a refused terminal closes. Its
// text is constant: never server output, a key or a secret.
type terminalError struct {
	Type    string `json:"type"` // "error"
	Code    string `json:"code"`
	Message string `json:"message"`
	// The login whose passphrase (key_locked) or second password
	// (second_password) is asked for, and for the latter the endpoint.
	ProfileID string `json:"profileId,omitempty"`
	Profile   string `json:"profile,omitempty"`
	At        string `json:"at,omitempty"`
}

// lockedKeyOf names the login that err asks something for: the passphrase of
// its key, or the password that the server of endpoint at wants after it.
func lockedKeyOf(err error) (profileID, name, at string) {
	if e, ok := errors.AsType[*sshx.KeyLockedError](err); ok {
		return e.ProfileID, e.Name, ""
	}
	if e, ok := errors.AsType[*sshx.SecondPasswordError](err); ok && e.ProfileID != "" {
		return e.ProfileID, e.Name, e.EndpointID
	}
	return "", "", ""
}

var errTerminalLimit = errors.New("terminal limit")

// terminalHandlers serves browser terminals over WebSockets.
type iconDetector interface {
	DetectIcon(ctx context.Context, workspaceID, hostID, banner string) error
}

type terminalHandlers struct {
	terms   Terminals
	rec     Recordings // nil records nothing (tests)
	icons   iconDetector
	logger  *slog.Logger
	now     func() time.Time
	opens   *limiter
	reg     *terminalRegistry
	checkIn time.Duration // terminalCheckInterval; shorter in tests
	pingIn  time.Duration
	// attachIn ends a detached terminal nobody attached (T9.2a).
	attachIn time.Duration
	// attachOver is a test's deadline; nil, so never, in the app.
	attachOver <-chan struct{}
	tickets    *reattachTickets
	// asked are the typed logins that wait for a terminal, tries counts the
	// refused ones.
	asked *askedLogins
	tries typedTries
	// mx serves MultiExec groups (T9.4).
	mx *multiExec
}

func newTerminalHandlers(t Terminals, reg *terminalRegistry, logger *slog.Logger, now func() time.Time) *terminalHandlers {
	return &terminalHandlers{terms: t, logger: logger, now: now, reg: reg,
		opens:   newLimiter(terminalOpensPerUser, terminalOpenWindow, limiterKeys, now),
		checkIn: terminalCheckInterval, pingIn: terminalPingInterval, attachIn: terminalAttachTimeout,
		tickets: newReattachTickets(now), asked: newAskedLogins(), mx: newMultiExec(logger, now)}
}

func (h *terminalHandlers) register(rt *router) {
	rt.websocket("GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/terminal",
		workspace(rbac.PermConnect).scopedHost("host"), h.serve)
	rt.websocket("GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/terminal/attach",
		workspace(rbac.PermConnect).scopedHost("host"), h.attach)
	// run_fleet on the route: the router checks it through rbac.Authorize
	// on every line, not only at the terminals' rechecks (T9.4, T14). A
	// folder-scoped member passes the router and is checked per member
	// host in lines (T10.1b2c).
	rt.handle("POST /api/workspaces/{workspace}/multiexec/lines", workspace(rbac.PermRunFleet).scopedOwn(), h.mx.lines)
}

// serve upgrades the request and runs one terminal until either side ends
// it. The size comes from the cols and rows query parameters.
func (h *terminalHandlers) serve(w http.ResponseWriter, r *http.Request, live liveSession) {
	if h.terms == nil {
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
		h.logger.Error("serving terminal", "err", "no sshx service configured")
		return
	}
	ws, hostID, endpointID, ok := keyPath(w, r)
	if !ok {
		return
	}
	size, ok := querySize(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "The terminal size is out of range.")
		return
	}
	sess, _ := sessionFrom(r.Context())
	conn, err := websocket.Accept(w, r, wsAcceptOptions(r, []string{terminalProtocol}))
	if err != nil {
		h.logger.Info("terminal upgrade failed", "user_id", sess.User.ID, "err", err)
		return
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(maxTerminalMessage)
	if conn.Subprotocol() != terminalProtocol {
		_ = conn.Close(websocket.StatusPolicyViolation, "unsupported protocol")
		return
	}
	// The request's context ends when the handler returns; the terminal
	// lives on its own, ended by the registry or by its holder.
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	lt := &liveTerminal{cancel: cancel}
	if err := h.reg.add(sess.User.ID, live.key, lt); err != nil {
		cancel()
		h.logger.Info("terminal refused", "user_id", sess.User.ID, "reason", "limit")
		h.refuse(ctx, conn, "limit", "Too many open terminals. Close some and try again.")
		return
	}
	// Once held, the holder frees the slot when the terminal ends.
	held := false
	defer func() {
		if !held {
			cancel()
			h.reg.remove(sess.User.ID, live.key, lt)
		}
	}()
	if ok, _ := h.opens.take(sess.User.ID); !ok {
		h.logger.Info("terminal refused", "user_id", sess.User.ID, "reason", "rate")
		h.refuse(ctx, conn, "rate", "Too many terminals opened. Wait and try again.")
		return
	}
	// A logout between the router's checks and the registry is caught
	// here; one while connecting, by the check right after.
	if _, err := live.check(ctx, false); err != nil {
		h.refuse(ctx, conn, string(sshx.EndSessionEnded), "Your session ended. Log in again.")
		return
	}

	// Whether this terminal must be recorded is decided before it
	// connects; one that must and cannot is refused (T8.D3 Decision 5).
	var plan recording.Plan
	if h.rec != nil {
		if plan, err = h.rec.Plan(ctx, sess.User.ID, sess.User.Username, ws, hostID); err != nil {
			if !errors.Is(err, recording.ErrUnavailable) {
				h.logger.Error("planning recording", "err", err)
			}
			h.refuse(ctx, conn, string(sshx.EndRecordingUnavailable), msgRecordingUnavailable)
			return
		}
	}

	var typed *credential.Credential
	if v, offered, one := askedTicket(r); offered {
		if typed, ok = h.asked.take(v, sess.User.ID, live.key, ws, hostID, endpointID); !one || !ok {
			h.refuse(ctx, conn, "login_ticket", "The login waited too long. Enter it again.")
			return
		}
		defer typed.Clear()
	}
	var term *sshx.Terminal
	err = tryTyped(h.tries, ws, endpointID, typed, func() (err error) {
		term, err = h.terms.OpenTerminalAsked(ctx, sess.User.ID, ws, hostID, endpointID, typed, size, queryPrompt(r))
		return err
	})
	if typed != nil {
		typed.Clear() // not kept for as long as the terminal is open
	}
	if err != nil {
		if errors.Is(err, sshx.ErrNotAudited) {
			h.logger.Error("opening terminal", "err", err)
		}
		code, msg := terminalRefusal(err)
		if code == "internal" && ctx.Err() == nil {
			h.logger.Error("opening terminal", "err", err)
		}
		if reason := lt.stopReason(); reason != "" {
			code, msg = string(reason), "The terminal was closed before it connected."
		}
		h.refuseFor(ctx, conn, code, msg, err)
		return
	}
	// How the host is drawn follows what its SSH server says it is.
	if h.icons != nil {
		if err := h.icons.DetectIcon(ctx, ws, hostID, term.ServerVersion()); err != nil {
			h.logger.Warn("detecting host icon", "err", err)
		}
	}
	var rec *recording.Recorder
	if h.rec != nil {
		rec, err = h.rec.Start(ctx, plan, term.EndpointID, term.Connection,
			recording.Size{Cols: size.Cols, Rows: size.Rows})
		if err != nil {
			if cerr := term.Close(sshx.EndRecordingUnavailable); cerr != nil {
				h.logger.Error("closing terminal", "terminal", term, "err", cerr)
			}
			h.refuse(ctx, conn, string(sshx.EndRecordingUnavailable), msgRecordingUnavailable)
			return
		}
	}
	reason := h.recheck(ctx, term, live, false)
	if lt.stopReason() != "" {
		reason = lt.stopReason()
	}
	if reason != "" {
		h.finish(term, rec, reason)
		// The close frame carries the end reason.
		closeEnded(conn, reason)
		return
	}
	t := h.hold(ctx, cancel, lt, live, term, rec, sess.User.ID, ws, hostID, endpointID, sess.ExpiresAt)
	held = true
	go t.run()
	t.serveSocket(conn, false)
}

// finish closes the recording and the terminal, which writes its end event.
func (h *terminalHandlers) finish(term *sshx.Terminal, rec *recording.Recorder, reason sshx.EndReason) {
	if rec != nil {
		if err := rec.Close(string(reason)); err != nil {
			h.logger.Error("closing recording", "recording", rec.ID(), "err", err)
		}
	}
	if err := term.Close(reason); err != nil {
		h.logger.Error("closing terminal", "terminal", term, "err", err)
	}
}

// refuse sends an error message and closes with closeRefused.
func (h *terminalHandlers) refuse(ctx context.Context, conn *websocket.Conn, code, msg string) {
	h.refuseWith(ctx, conn, terminalError{Code: code, Message: msg})
}

// refuseFor is refuse, naming the locked key that err asks for.
func (h *terminalHandlers) refuseFor(ctx context.Context, conn *websocket.Conn, code, msg string, err error) {
	e := terminalError{Code: code, Message: msg}
	e.ProfileID, e.Profile, e.At = lockedKeyOf(err)
	h.refuseWith(ctx, conn, e)
}

func (h *terminalHandlers) refuseWith(ctx context.Context, conn *websocket.Conn, e terminalError) {
	e.Type = "error"
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), terminalWriteTimeout)
	defer cancel()
	if b, err := json.Marshal(e); err == nil {
		_ = conn.Write(wctx, websocket.MessageText, b)
	}
	_ = conn.Close(closeRefused, e.Code)
}

// recheck checks the session, permission, vault and pins, and returns why
// the terminal must end, or "". The session counts as active only if the
// browser reported user activity since the last check. Input bytes do not
// count: xterm.js answers the remote's queries by itself, so they would
// let the remote keep an idle login alive (T4). If ctx ended meanwhile, it
// returns "" and the caller reads the registry's reason.
func (h *terminalHandlers) recheck(ctx context.Context, term *sshx.Terminal, live liveSession, active bool) sshx.EndReason {
	cctx, cancel := context.WithTimeout(ctx, terminalWriteTimeout)
	defer cancel()
	reason := recheckLive(cctx, h.logger, term, term, live, active)
	if ctx.Err() != nil {
		return ""
	}
	return reason
}

// controlMessage is a resize, {"type":"resize","cols":…,"rows":…}; an
// activity report, {"type":"active"}, which the browser sends from key,
// paste and mouse events, at most once per check interval; the statistics
// bar's switch, {"type":"stats","on":true|false} (T9.1); or a detach,
// {"type":"detach"}, which gives the terminal up to another window (T9.2a);
// a MultiExec join, {"type":"group","group":"<id>","confirm":"prod"?}, or
// leave, {"type":"group","group":null}; or live mode,
// {"type":"live","on":true|false} (T9.4).
type controlMessage struct {
	Type    string          `json:"type"`
	Cols    int             `json:"cols"`
	Rows    int             `json:"rows"`
	On      *bool           `json:"on"`
	Group   json.RawMessage `json:"group"`
	Confirm string          `json:"confirm"`
}

// input relays the browser's messages on s: binary is input, text is a
// control message. Anything else closes the socket. A binary frame starts
// with a tag (T9.4): 0x00 is typed input, 0x01 a mirror frame of live
// MultiExec, written only while the terminal is in a live group and
// otherwise dropped and counted. It returns why the
// terminal must end, or "" once s gave the terminal up and closed: after a
// detach, any message closes s and the terminal is not touched.
func (t *heldTerminal) input(ctx context.Context, s *termSocket) sshx.EndReason {
	conn := s.conn
	for {
		kind, b, err := conn.Read(ctx)
		if s.detached.Load() {
			if err == nil {
				_ = conn.Close(websocket.StatusPolicyViolation, "detached")
			}
			return ""
		}
		if err != nil {
			return sshx.EndClientClosed
		}
		if kind == websocket.MessageBinary {
			if len(b) == 0 || (b[0] != frameTyped && b[0] != frameMirror) {
				_ = conn.Close(websocket.StatusPolicyViolation, "invalid input frame")
				return sshx.EndClientClosed
			}
			if b[0] == frameMirror && !t.h.mx.mirror(t, len(b)-1) {
				t.mirrorDropped.Add(1)
				continue
			}
			if err := t.write(b[1:]); err != nil && !errors.Is(err, sshx.ErrTerminalEnded) {
				return sshx.EndError
			}
			continue
		}
		var m controlMessage
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		ok := len(b) <= maxControlMessage && dec.Decode(&m) == nil && !dec.More()
		// Only group messages carry group and confirm.
		ok = ok && (m.Type == "group" || (m.Group == nil && m.Confirm == ""))
		noSize := m.Cols == 0 && m.Rows == 0
		switch {
		case ok && m.Type == "group" && noSize && m.On == nil && m.Group != nil:
			t.h.mx.control(ctx, t, m)
			continue
		case ok && m.Type == "live" && noSize && m.On != nil:
			t.h.mx.control(ctx, t, m)
			continue
		case ok && m.Type == "active" && noSize && m.On == nil:
			t.active.Store(true)
			continue
		case ok && m.Type == "stats" && noSize && m.On != nil:
			// The service checks host_stats and the caps, and audits.
			t.term.SetStats(ctx, *m.On, t.statsSink(ctx, s))
			continue
		case ok && m.Type == "detach" && noSize && m.On == nil:
			if r := t.detach(s); r != "" {
				return r
			}
			continue
		}
		size := sshx.TerminalSize{}
		if ok && m.Type == "resize" && m.On == nil {
			size = sshx.TerminalSize{Cols: m.Cols, Rows: m.Rows}
		}
		if !size.Valid() {
			_ = conn.Close(websocket.StatusPolicyViolation, "invalid control message")
			return sshx.EndClientClosed
		}
		if err := t.term.Resize(size); err != nil && !errors.Is(err, sshx.ErrTerminalEnded) {
			return sshx.EndError
		}
		if t.rec != nil {
			if err := t.rec.Resize(recording.Size{Cols: size.Cols, Rows: size.Rows}); err != nil {
				return sshx.EndRecordingFailed
			}
		}
	}
}

// statsMessage is a statistics sample or state for the browser (T9.1):
// numbers and a constant state only, never host output. Sizes are KiB,
// rates bytes per second; cpu, rx and tx are null until two samples exist.
type statsMessage struct {
	Type      string      `json:"type"` // "stats"
	State     string      `json:"state,omitempty"`
	CPU       *float64    `json:"cpu,omitempty"`
	MemTotal  *uint64     `json:"mem_total,omitempty"`
	MemUsed   *uint64     `json:"mem_used,omitempty"`
	SwapTotal *uint64     `json:"swap_total,omitempty"`
	SwapUsed  *uint64     `json:"swap_used,omitempty"`
	DiskTotal *uint64     `json:"disk_total,omitempty"`
	DiskUsed  *uint64     `json:"disk_used,omitempty"`
	Load      *[3]float64 `json:"load,omitempty"`
	Uptime    *int64      `json:"uptime,omitempty"`
	Rx        *float64    `json:"rx,omitempty"`
	Tx        *float64    `json:"tx,omitempty"`
}

func statsMessageOf(u sshx.StatsUpdate) statsMessage {
	m := statsMessage{Type: "stats", State: string(u.State)}
	if s := u.Sample; s != nil {
		m.State = ""
		m.CPU, m.Rx, m.Tx = s.CPU, s.RxRate, s.TxRate
		m.MemTotal, m.MemUsed, m.SwapTotal, m.SwapUsed = &s.MemTotal, &s.MemUsed, &s.SwapTotal, &s.SwapUsed
		m.DiskTotal, m.DiskUsed, m.Load, m.Uptime = &s.DiskTotal, &s.DiskUsed, &s.Load, &s.Uptime
	}
	return m
}

// statsSink sends statistics updates on s while s has the terminal, each
// within the write bound. Writes on a coder/websocket connection may run
// concurrently.
func (t *heldTerminal) statsSink(ctx context.Context, s *termSocket) func(sshx.StatsUpdate) {
	conn := s.conn
	return func(u sshx.StatsUpdate) {
		if t.sock.Load() != s {
			return
		}
		b, err := json.Marshal(statsMessageOf(u))
		if err != nil {
			return
		}
		wctx, cancel := context.WithTimeout(ctx, terminalWriteTimeout)
		defer cancel()
		_ = conn.Write(wctx, websocket.MessageText, b)
	}
}

// ping ends the terminal when the browser stops answering pings. It stops
// when ctx ends and then returns "": the terminal ended for a reason run
// reads from the registry, and a reason from ping would race it in run's
// select, so a logout could be recorded as a shutdown. Each ping uses
// connCtx, so that ending the terminal during a ping does not cut the
// connection before its close frame.
func (h *terminalHandlers) ping(ctx, connCtx context.Context, conn *websocket.Conn) sshx.EndReason {
	t := time.NewTicker(h.pingIn)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ""
		case <-t.C:
		}
		pctx, cancel := context.WithTimeout(connCtx, terminalPongTimeout)
		err := conn.Ping(pctx)
		cancel()
		if err != nil {
			return sshx.EndClientClosed
		}
	}
}

// querySize reads the initial size from the cols and rows parameters.
func querySize(r *http.Request) (sshx.TerminalSize, bool) {
	q := r.URL.Query()
	cols, err1 := strconv.Atoi(q.Get("cols"))
	rows, err2 := strconv.Atoi(q.Get("rows"))
	size := sshx.TerminalSize{Cols: cols, Rows: rows}
	return size, err1 == nil && err2 == nil && size.Valid()
}

// queryPrompt reads the prompt the user wants: a style of a closed list and
// whether it is their default. Anything else is no prompt.
func queryPrompt(r *http.Request) sshx.Prompt {
	q := r.URL.Query()
	style, ok := shellprompt.ParseStyle(q.Get("prompt"))
	if !ok {
		return sshx.Prompt{}
	}
	return sshx.Prompt{Style: style, ByDefault: q.Get("promptDefault") == "1", Root: q.Get("promptRoot") == "1"}
}

// terminalRefusal maps an OpenTerminal error to a code and a constant
// message for the browser.
func terminalRefusal(err error) (code, msg string) {
	_, jump := errors.AsType[*sshx.JumpHopError](err)
	switch {
	case errors.Is(err, sshx.ErrKeyLocked):
		return "key_locked", "The SSH key for this host, or for a jump host in front of it, is locked. Enter its passphrase once in a terminal of this host."
	case errors.Is(err, sshx.ErrPasswordNeeded):
		return passwordNeeded(err)
	case errors.Is(err, sshx.ErrLoginStored):
		return "login_stored", "Somebody saved a login for this host meanwhile. What you typed was not used. Connect again to use the saved one."
	case errors.Is(err, errLoginRefused):
		return "login_refused", "The host refused this login." + refusedWhy(err)
	case errors.Is(err, errLoginMethod):
		return "login_method", loginMethod(err)
	case errors.Is(err, errLoginLimit):
		return "login_limit", "This host refused several logins. Wait 15 minutes: more wrong ones can lock the account."
	case errors.Is(err, errLoginTicket):
		return "login_ticket", "The login waited too long. Enter it again."
	case jump && errors.Is(err, sshx.ErrAuthFailed):
		return "jump_auth_failed", "A jump host in front of this host refused its own login. This host was not asked."
	case jump && errors.Is(err, sshx.ErrNoCredential):
		return "jump_no_credential", "A jump host in front of this host has no usable SSH login."
	case errors.Is(err, sshx.ErrHostKeyUnconfirmed):
		return "host_key_unconfirmed", "The host key is not confirmed. A workspace admin must confirm it in the host's detail panel, for this host or a jump host."
	case errors.Is(err, sshx.ErrHostKeyChanged):
		return "host_key_changed", "The host key changed. A workspace admin must check and confirm the new key, for this host or a jump host."
	case errors.Is(err, sshx.ErrHostKeyType):
		return "host_key_type", msgKeyType
	case errors.Is(err, sshx.ErrDeniedAddress):
		return "denied_address", msgDenied
	case errors.Is(err, sshx.ErrUnreachable):
		return "unreachable", "The host or a jump host cannot be reached."
	case errors.Is(err, sshx.ErrNoPassword), errors.Is(err, sshx.ErrNoKeyLogin):
		return "auth_method", loginMethod(err)
	case errors.Is(err, sshx.ErrAlgorithms):
		return "algorithms", msgAlgorithms
	case errors.Is(err, sshx.ErrHandshake):
		return "handshake", msgHandshake
	case errors.Is(err, sshx.ErrAuthFailed):
		return "auth_failed", "The host refused the stored login." + refusedWhy(err)
	case errors.Is(err, sshx.ErrJumpChain):
		return "jump_chain", msgJumpChain
	case errors.Is(err, credential.ErrNewAddress):
		return "new_address", msgNewAddress
	case errors.Is(err, sshx.ErrNoCredential):
		return "no_credential", "No usable SSH login is stored for this host."
	case errors.Is(err, sshx.ErrSealed):
		return "sealed", "The vault is sealed. An admin must unseal it first."
	case errors.Is(err, sshx.ErrSessionRefused):
		return "session_refused", "The host refused to open a terminal."
	case errors.Is(err, sshx.ErrNotFound):
		return "not_found", msgNoHost
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return "forbidden", "You do not have permission to do this."
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout", "Connecting took too long."
	}
	return "internal", "Something went wrong on the server. Check the server log."
}

// passwordNeeded says which password a server wants after the key.
func passwordNeeded(err error) (code, msg string) {
	e, ok := errors.AsType[*sshx.SecondPasswordError](err)
	switch {
	case ok && e.ProfileID == "":
		return "login_second", "The host took the key and wants a password as well. Enter both."
	case ok && e.Refused:
		return "second_password", "The host took the key but did not accept the password."
	}
	return "second_password", "The host, or a jump host in front of it, took the key and wants a password as well."
}

// refusedWhy adds what is known about a refused login: never a secret, and
// nothing the host wrote.
func refusedWhy(err error) string {
	r, ok := errors.AsType[*sshx.RefusedError](err)
	switch {
	case !ok:
		return ""
	case r.SecondStep:
		return " It accepted the first step but wants something else as well, such as a code. Lumarack cannot answer that yet."
	case r.Password:
		return " It took the key but refused the password."
	case r.Lost:
		return " It ended the connection after the login was sent."
	case r.Key != "":
		return " It does not accept the key " + r.Key + " for the user " + r.User + "."
	}
	return " The user name was " + r.User + "."
}

// loginMethod says which kind of login a host, or a jump host in front of it,
// wants instead.
func loginMethod(err error) string {
	if errors.Is(err, sshx.ErrNoKeyLogin) {
		return "The host, or a jump host in front of it, does not accept SSH keys. Use a password."
	}
	return "The host, or a jump host in front of it, does not accept a password alone. Use an SSH key."
}

// liveTerminal is one open terminal in the registry.
type liveTerminal struct {
	cancel context.CancelFunc
	mu     sync.Mutex
	reason sshx.EndReason
}

// stop ends the terminal for reason, unless it was stopped already.
func (lt *liveTerminal) stop(reason sshx.EndReason) {
	lt.mu.Lock()
	if lt.reason == "" {
		lt.reason = reason
	}
	lt.mu.Unlock()
	lt.cancel()
}

func (lt *liveTerminal) stopReason() sshx.EndReason {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	return lt.reason
}

// terminalRegistry counts open terminals per user and in all, and finds
// them by session, so logout and shutdown can end them.
type terminalRegistry struct {
	mu        sync.Mutex
	byUser    map[string]int
	bySession map[string]map[*liveTerminal]bool
	total     int
	closing   bool
	wg        sync.WaitGroup
}

func newTerminalRegistry() *terminalRegistry {
	return &terminalRegistry{byUser: map[string]int{}, bySession: map[string]map[*liveTerminal]bool{}}
}

// add registers lt, or returns errTerminalLimit over a limit or during
// shutdown.
func (g *terminalRegistry) add(user, session string, lt *liveTerminal) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closing || g.total >= maxTerminals || g.byUser[user] >= maxTerminalsPerUser {
		return errTerminalLimit
	}
	g.total++
	g.byUser[user]++
	if g.bySession[session] == nil {
		g.bySession[session] = map[*liveTerminal]bool{}
	}
	g.bySession[session][lt] = true
	g.wg.Add(1)
	return nil
}

func (g *terminalRegistry) remove(user, session string, lt *liveTerminal) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.bySession[session][lt] {
		return
	}
	delete(g.bySession[session], lt)
	if len(g.bySession[session]) == 0 {
		delete(g.bySession, session)
	}
	g.total--
	if g.byUser[user]--; g.byUser[user] == 0 {
		delete(g.byUser, user)
	}
	g.wg.Done()
}

// closeSession ends every terminal of the session named by ref.
func (g *terminalRegistry) closeSession(ref string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for lt := range g.bySession[ref] {
		lt.stop(sshx.EndSessionEnded)
	}
}

// closeAll ends every terminal and refuses new ones.
func (g *terminalRegistry) closeAll() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closing = true
	for _, s := range g.bySession {
		for lt := range s {
			lt.stop(sshx.EndShutdown)
		}
	}
}

// wait returns once every terminal ended and wrote its end event, or when
// ctx ends.
func (g *terminalRegistry) wait(ctx context.Context) {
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
