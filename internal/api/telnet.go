package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/recording"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/telnetx"
)

// Telnet is what the HTTP layer needs from the telnetx service (T9.7). The
// service checks manage_workspace on every target change and connect on
// every open itself, and audits them; Targets and Target leave view to the
// router.
type Telnet interface {
	Policy(ctx context.Context, workspaceID string) (telnetx.Mode, error)
	SetPolicy(ctx context.Context, actorID, workspaceID string, m telnetx.Mode) error
	Targets(ctx context.Context, workspaceID, hostID string) ([]telnetx.Target, error)
	CreateTarget(ctx context.Context, actorID, workspaceID, hostID, address string, port int) (telnetx.Target, error)
	UpdateTarget(ctx context.Context, actorID, workspaceID, hostID, targetID string, u telnetx.TargetUpdate) (telnetx.Target, error)
	DeleteTarget(ctx context.Context, actorID, workspaceID, hostID, targetID string) error
	Open(ctx context.Context, actorID, workspaceID, hostID, targetID string, size telnetx.Size) (*telnetx.Session, error)
	Recheck(ctx context.Context, sess *telnetx.Session) (telnetx.EndReason, error)
}

// telnetHandlers serves the Telnet policy, the targets and the Telnet
// terminal. The terminal shares the SSH terminals' registry (the 16 per
// user and 256 in all), opens limit, recording plan and Origin and CSRF
// checks; it has no window moves, MultiExec or host statistics.
type telnetHandlers struct {
	t      Telnet
	th     *terminalHandlers
	logger *slog.Logger
}

func (h *telnetHandlers) register(rt *router) {
	rt.handle("GET /api/workspaces/{workspace}/telnet-policy", workspace(rbac.PermView), h.policy)
	rt.handle("PUT /api/workspaces/{workspace}/telnet-policy", workspace(rbac.PermManageWorkspace), h.setPolicy)
	rt.handle("GET /api/workspaces/{workspace}/hosts/{host}/telnet", workspace(rbac.PermView).scopedHost("host"), h.list)
	// Only workspace admins change targets (T9.7 Decision 1); the service
	// checks manage_workspace again.
	rt.handle("POST /api/workspaces/{workspace}/hosts/{host}/telnet", workspace(rbac.PermManageWorkspace), h.create)
	rt.handle("PATCH /api/workspaces/{workspace}/hosts/{host}/telnet/{target}", workspace(rbac.PermManageWorkspace), h.update)
	rt.handle("DELETE /api/workspaces/{workspace}/hosts/{host}/telnet/{target}", workspace(rbac.PermManageWorkspace), h.remove)
	rt.websocket("GET /api/workspaces/{workspace}/hosts/{host}/telnet/{target}/terminal",
		workspace(rbac.PermConnect).scopedHost("host"), h.serve)
}

type telnetPolicyJSON struct {
	Mode string `json:"mode"`
}

type telnetTargetJSON struct {
	ID        string `json:"id"`
	HostID    string `json:"hostId"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
	CreatedAt string `json:"createdAt"`
}

func telnetTargetOf(t telnetx.Target) telnetTargetJSON {
	return telnetTargetJSON{ID: t.ID, HostID: t.HostID, Address: t.Address, Port: t.Port, CreatedAt: t.CreatedAt}
}

// targetPath reads the target ID from the path, or answers 404.
func targetPath(w http.ResponseWriter, r *http.Request) (string, bool) {
	v := r.PathValue("target")
	if v == "" || len(v) > maxPathID {
		writeError(w, http.StatusNotFound, msgNoTelnetTarget)
		return "", false
	}
	return v, true
}

func (h *telnetHandlers) ready(w http.ResponseWriter) bool {
	if h.t == nil {
		h.logger.Error("serving telnet", "err", "no telnet service configured")
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
		return false
	}
	return true
}

func (h *telnetHandlers) policy(w http.ResponseWriter, r *http.Request) {
	if !h.ready(w) {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	m, err := h.t.Policy(r.Context(), ws)
	if err != nil {
		h.fail(w, "reading telnet policy", err)
		return
	}
	writeJSON(w, http.StatusOK, telnetPolicyJSON{Mode: string(m)})
}

func (h *telnetHandlers) setPolicy(w http.ResponseWriter, r *http.Request) {
	if !h.ready(w) {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	var in telnetPolicyJSON
	if !decodeJSONMax(w, r, &in, 1<<10) {
		return
	}
	if err := h.t.SetPolicy(r.Context(), actor(r), ws, telnetx.Mode(in.Mode)); err != nil {
		h.fail(w, "setting telnet policy", err)
		return
	}
	writeJSON(w, http.StatusOK, telnetPolicyJSON{Mode: in.Mode})
}

func (h *telnetHandlers) list(w http.ResponseWriter, r *http.Request) {
	if !h.ready(w) {
		return
	}
	ws, hostID, ok := hostPath(w, r)
	if !ok {
		return
	}
	list, err := h.t.Targets(r.Context(), ws, hostID)
	if err != nil {
		h.fail(w, "listing telnet targets", err)
		return
	}
	out := make([]telnetTargetJSON, 0, len(list))
	for _, t := range list {
		out = append(out, telnetTargetOf(t))
	}
	writeJSON(w, http.StatusOK, out)
}

type telnetTargetInput struct {
	Address *string `json:"address"`
	Port    *int    `json:"port"`
}

func (h *telnetHandlers) create(w http.ResponseWriter, r *http.Request) {
	if !h.ready(w) {
		return
	}
	ws, hostID, ok := hostPath(w, r)
	if !ok {
		return
	}
	var in telnetTargetInput
	if !decodeJSONMax(w, r, &in, 1<<10) {
		return
	}
	addr, port := "", 0
	if in.Address != nil {
		addr = *in.Address
	}
	if in.Port != nil {
		if port = *in.Port; port == 0 {
			port = -1 // 0 means the default only when absent
		}
	}
	t, err := h.t.CreateTarget(r.Context(), actor(r), ws, hostID, addr, port)
	if err != nil {
		h.fail(w, "creating telnet target", err)
		return
	}
	writeJSON(w, http.StatusCreated, telnetTargetOf(t))
}

func (h *telnetHandlers) update(w http.ResponseWriter, r *http.Request) {
	if !h.ready(w) {
		return
	}
	ws, hostID, ok := hostPath(w, r)
	if !ok {
		return
	}
	targetID, ok := targetPath(w, r)
	if !ok {
		return
	}
	var in telnetTargetInput
	if !decodeJSONMax(w, r, &in, 1<<10) {
		return
	}
	t, err := h.t.UpdateTarget(r.Context(), actor(r), ws, hostID, targetID,
		telnetx.TargetUpdate{Address: in.Address, Port: in.Port})
	if err != nil {
		h.fail(w, "updating telnet target", err)
		return
	}
	writeJSON(w, http.StatusOK, telnetTargetOf(t))
}

func (h *telnetHandlers) remove(w http.ResponseWriter, r *http.Request) {
	if !h.ready(w) {
		return
	}
	ws, hostID, ok := hostPath(w, r)
	if !ok {
		return
	}
	targetID, ok := targetPath(w, r)
	if !ok {
		return
	}
	if err := h.t.DeleteTarget(r.Context(), actor(r), ws, hostID, targetID); err != nil {
		h.fail(w, "deleting telnet target", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

const (
	msgNoTelnetTarget = "No such host or Telnet target."
	msgTelnetDisabled = "Telnet is turned off for this workspace. A workspace admin can turn it on in Workspace settings."
)

// telnetRefusal maps a telnetx error to a status, its constant code
// (telnetx.Code) and a constant message. Wrapped internal errors can carry
// database text, so only the code ever reaches a client.
func telnetRefusal(err error) (status int, code, msg string) {
	code = telnetx.Code(err)
	switch code {
	case "telnet_disabled":
		return http.StatusConflict, code, msgTelnetDisabled
	case "sealed":
		return http.StatusLocked, code, "The vault is sealed. An admin must unseal it first."
	case "denied_address":
		return http.StatusUnprocessableEntity, code, "The Telnet target's address is not allowed: it is loopback, link-local, multicast, or an address of Lumarack itself."
	case "not_found":
		return http.StatusNotFound, code, msgNoTelnetTarget
	case "too_many_targets":
		return http.StatusConflict, code, "This host already has the maximum number of Telnet targets (4)."
	case "invalid_address":
		return http.StatusBadRequest, code, "The address must be an IP address or DNS name, not loopback, link-local or multicast."
	case "invalid_port":
		return http.StatusBadRequest, code, "The port must be between 1 and 65535."
	case "invalid_policy":
		return http.StatusBadRequest, code, "The Telnet policy must be off or on."
	case "forbidden":
		return http.StatusForbidden, code, "You do not have permission to do this."
	case "unreachable":
		return http.StatusBadGateway, code, "The Telnet target or the jump host cannot be reached."
	case "jump_host_key_unconfirmed":
		return http.StatusConflict, code, "The jump host's key is not confirmed. A workspace admin must confirm it in the jump host's detail panel."
	case "jump_host_key_changed":
		return http.StatusConflict, code, "The jump host's key changed. A workspace admin must check and confirm the new key."
	case "jump_host_key_type":
		return http.StatusBadGateway, code, msgKeyType
	case "jump_chain":
		return http.StatusConflict, code, msgJumpChain
	case "jump_key_locked":
		return http.StatusConflict, code, "The jump host's SSH key is locked. Open a terminal on the jump host and enter the passphrase once."
	case "jump_second_password":
		return http.StatusConflict, code, "The jump host wants a password after the SSH key. Open a terminal on the jump host and enter it once."
	case "jump_no_credential":
		return http.StatusConflict, code, msgNoJumpCred
	case "jump_new_address":
		return http.StatusConflict, code, msgNewAddress
	case "jump_auth_failed":
		return http.StatusBadGateway, code, msgJumpAuth
	case "jump_handshake":
		return http.StatusBadGateway, code, msgHandshake
	case "pin_revoked":
		return http.StatusConflict, code, "A jump host's key pin was reset or removed."
	}
	return http.StatusInternalServerError, "internal", "Something went wrong on the server. Check the server log."
}

func (h *telnetHandlers) fail(w http.ResponseWriter, doing string, err error) {
	if errors.Is(err, telnetx.ErrNotAudited) {
		h.logger.Error(doing, "err", err)
	}
	status, code, msg := telnetRefusal(err)
	if code == "internal" {
		h.logger.Error(doing, "err", err)
	}
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}

// telnetConnected is the first message of an open Telnet terminal: the
// recording indicator and the path taken (T9.7 Decision 4), so the pane
// can say where the cleartext leg starts.
type telnetConnected struct {
	Type      string `json:"type"` // "connected"
	Recording bool   `json:"recording"`
	Path      string `json:"path"`
}

// serve upgrades the request and runs one Telnet terminal until either
// side ends it. It takes the same messages as an SSH terminal except that
// window moves, MultiExec and statistics are refused or ignored. Nothing
// typed is recorded or logged: only the device's output is.
func (h *telnetHandlers) serve(w http.ResponseWriter, r *http.Request, live liveSession) {
	if !h.ready(w) {
		return
	}
	ws, hostID, ok := hostPath(w, r)
	if !ok {
		return
	}
	targetID, ok := targetPath(w, r)
	if !ok {
		return
	}
	size, ok := querySize(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "The terminal size is out of range.")
		return
	}
	th := h.th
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
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	defer cancel()
	lt := &liveTerminal{cancel: cancel}
	if err := th.reg.add(sess.User.ID, live.key, lt); err != nil {
		h.logger.Info("terminal refused", "user_id", sess.User.ID, "reason", "limit")
		th.refuse(ctx, conn, "limit", "Too many open terminals. Close some and try again.")
		return
	}
	defer th.reg.remove(sess.User.ID, live.key, lt)
	if ok, _ := th.opens.take(sess.User.ID); !ok {
		h.logger.Info("terminal refused", "user_id", sess.User.ID, "reason", "rate")
		th.refuse(ctx, conn, "rate", "Too many terminals opened. Wait and try again.")
		return
	}
	if _, err := live.check(ctx, false); err != nil {
		th.refuse(ctx, conn, string(sshx.EndSessionEnded), "Your session ended. Log in again.")
		return
	}
	var plan recording.Plan
	if th.rec != nil {
		if plan, err = th.rec.Plan(ctx, sess.User.ID, sess.User.Username, ws, hostID); err != nil {
			if !errors.Is(err, recording.ErrUnavailable) {
				h.logger.Error("planning recording", "err", err)
			}
			th.refuse(ctx, conn, string(sshx.EndRecordingUnavailable), msgRecordingUnavailable)
			return
		}
	}
	tsess, err := h.t.Open(ctx, sess.User.ID, ws, hostID, targetID, telnetx.Size{Cols: size.Cols, Rows: size.Rows})
	if err != nil {
		_, code, msg := telnetRefusal(err)
		if errors.Is(err, telnetx.ErrNotAudited) || (code == "internal" && ctx.Err() == nil) {
			h.logger.Error("opening telnet terminal", "err", err)
		}
		if reason := lt.stopReason(); reason != "" {
			code, msg = string(reason), "The terminal was closed before it connected."
		}
		th.refuse(ctx, conn, code, msg)
		return
	}
	var rec *recording.Recorder
	if th.rec != nil {
		// Output only: typed input never reaches the recording (T9.7
		// Decision 6).
		rec, err = th.rec.Start(ctx, plan, tsess.TargetID, tsess.ID, recording.Size{Cols: size.Cols, Rows: size.Rows})
		if err != nil {
			h.finish(tsess, nil, telnetx.EndRecordingFailed)
			th.refuse(ctx, conn, string(sshx.EndRecordingUnavailable), msgRecordingUnavailable)
			return
		}
	}
	reason := h.run(ctx, conn, live, tsess, rec, sess.ExpiresAt, lt)
	h.finish(tsess, rec, reason)
	closeEnded(conn, sshx.EndReason(reason))
}

// finish closes the recording and the session, which writes its end event.
func (h *telnetHandlers) finish(s *telnetx.Session, rec *recording.Recorder, reason telnetx.EndReason) {
	if rec != nil {
		if err := rec.Close(string(reason)); err != nil {
			h.logger.Error("closing recording", "recording", rec.ID(), "err", err)
		}
	}
	if err := s.Close(reason); err != nil {
		h.logger.Error("closing telnet session", "session", s, "err", err)
	}
}

// run relays the terminal until it must end and returns why. Output is
// recorded when it is read, before it is sent. The checks run every
// checkIn: the login session, then the service's Recheck (connect, the
// vault, the policy, the target and its path, a jump host's pins).
func (h *telnetHandlers) run(ctx context.Context, conn *websocket.Conn, live liveSession, s *telnetx.Session,
	rec *recording.Recorder, expires time.Time, lt *liveTerminal) telnetx.EndReason {
	th := h.th
	connCtx := context.WithoutCancel(ctx)
	connected, _ := json.Marshal(telnetConnected{Type: "connected", Recording: rec != nil, Path: s.Path})
	wctx, wcancel := context.WithTimeout(connCtx, terminalWriteTimeout)
	err := conn.Write(wctx, websocket.MessageText, connected)
	wcancel()
	if err != nil {
		return telnetx.EndClientClosed
	}
	if r := h.recheck(ctx, s, live, false); r != "" {
		return r
	}
	end := make(chan telnetx.EndReason, 3)
	report := func(r telnetx.EndReason) {
		select {
		case end <- r:
		default:
		}
	}
	var active activeFlag
	go func() { report(h.pump(connCtx, conn, s, rec)) }()
	go func() { report(h.input(connCtx, conn, s, rec, &active)) }()
	pctx, pcancel := context.WithCancel(ctx)
	defer pcancel()
	go func() {
		if r := th.ping(pctx, connCtx, conn); r != "" {
			report(telnetx.EndClientClosed)
		}
	}()
	check := time.NewTicker(th.checkIn)
	defer check.Stop()
	expiry := time.NewTimer(expires.Sub(th.now()))
	defer expiry.Stop()
	for {
		select {
		case r := <-end:
			if sr := lt.stopReason(); sr != "" {
				return telnetx.EndReason(sr)
			}
			return r
		case <-ctx.Done():
			if sr := lt.stopReason(); sr != "" {
				return telnetx.EndReason(sr)
			}
			return telnetx.EndShutdown
		case <-expiry.C:
			return telnetx.EndExpired
		case <-check.C:
			if r := h.recheck(ctx, s, live, active.swap()); r != "" {
				return r
			}
		}
	}
}

// recheck checks the login session and the service's Recheck, and returns
// why the terminal must end, or "".
func (h *telnetHandlers) recheck(ctx context.Context, s *telnetx.Session, live liveSession, active bool) telnetx.EndReason {
	cctx, cancel := context.WithTimeout(ctx, terminalWriteTimeout)
	defer cancel()
	ls, err := live.check(cctx, active)
	switch {
	case ctx.Err() != nil:
		return ""
	case errors.Is(err, auth.ErrSessionInvalid):
		return telnetx.EndSessionEnded
	case err != nil:
		h.logger.Error("checking session", "session", s, "err", err)
		return telnetx.EndError
	case ls.User.PasswordChangeRequired:
		return telnetx.EndSessionEnded
	}
	r, err := h.t.Recheck(cctx, s)
	if ctx.Err() != nil {
		return ""
	}
	if r == telnetx.EndError && err != nil {
		h.logger.Error("checking telnet access", "session", s, "err", err)
	}
	return r
}

// activeFlag is set by the browser's activity reports between checks.
type activeFlag struct{ v atomic.Bool }

func (a *activeFlag) set()       { a.v.Store(true) }
func (a *activeFlag) swap() bool { return a.v.Swap(false) }

// pump reads the device's output, records it and sends it.
func (h *telnetHandlers) pump(ctx context.Context, conn *websocket.Conn, s *telnetx.Session, rec *recording.Recorder) telnetx.EndReason {
	buf := make([]byte, terminalChunk)
	for {
		n, err := s.Read(buf)
		if n > 0 && rec != nil {
			if rerr := rec.Output(buf[:n]); rerr != nil {
				return telnetx.EndRecordingFailed
			}
		}
		if n > 0 {
			wctx, cancel := context.WithTimeout(ctx, terminalWriteTimeout)
			werr := conn.Write(wctx, websocket.MessageBinary, buf[:n])
			cancel()
			if werr != nil {
				return telnetx.EndClientClosed
			}
		}
		if err != nil {
			if r := s.EndReason(); r != "" {
				return r
			}
			return telnetx.EndRemoteClosed
		}
	}
}

// input relays the browser's messages: a binary frame tagged as typed
// input is written to the device; a mirror frame is dropped (Telnet panes
// join no MultiExec group). Text frames are resize, activity and the
// statistics switch, which is ignored. Anything else closes the socket.
func (h *telnetHandlers) input(ctx context.Context, conn *websocket.Conn, s *telnetx.Session, rec *recording.Recorder,
	active *activeFlag) telnetx.EndReason {
	for {
		kind, b, err := conn.Read(ctx)
		if err != nil {
			return telnetx.EndClientClosed
		}
		if kind == websocket.MessageBinary {
			if len(b) == 0 || (b[0] != frameTyped && b[0] != frameMirror) {
				_ = conn.Close(websocket.StatusPolicyViolation, "invalid input frame")
				return telnetx.EndClientClosed
			}
			if b[0] == frameMirror {
				continue
			}
			if _, err := s.Write(b[1:]); err != nil {
				return telnetx.EndError
			}
			continue
		}
		var m controlMessage
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		ok := len(b) <= maxControlMessage && dec.Decode(&m) == nil && !dec.More() && m.Group == nil && m.Confirm == ""
		noSize := m.Cols == 0 && m.Rows == 0
		switch {
		case ok && m.Type == "active" && noSize && m.On == nil:
			active.set()
			continue
		case ok && m.Type == "stats" && noSize && m.On != nil:
			continue
		case ok && m.Type == "resize" && m.On == nil:
			size := sshx.TerminalSize{Cols: m.Cols, Rows: m.Rows}
			if !size.Valid() {
				break
			}
			if err := s.Resize(telnetx.Size{Cols: m.Cols, Rows: m.Rows}); err != nil {
				return telnetx.EndError
			}
			if rec != nil {
				if err := rec.Resize(recording.Size{Cols: m.Cols, Rows: m.Rows}); err != nil {
					return telnetx.EndRecordingFailed
				}
			}
			continue
		}
		_ = conn.Close(websocket.StatusPolicyViolation, "invalid control message")
		return telnetx.EndClientClosed
	}
}
