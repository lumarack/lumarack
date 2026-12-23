//go:build desktop

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/recording"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// registerLocalTerminal adds the local terminal's routes in desktop mode.
func (s *Server) registerLocalTerminal(rt *router, th *terminalHandlers) {
	if s.cfg.Desktop == nil || s.cfg.LocalTerminal == nil {
		return
	}
	h := &localHandlers{t: s.cfg.LocalTerminal, th: th, d: s.cfg.Desktop, authz: s.cfg.RBAC, logger: s.logger}
	rt.handle("GET /api/desktop/local-terminal", instance(rbac.PermManageVault), h.setting)
	rt.handle("PUT /api/desktop/local-terminal", instance(rbac.PermManageVault), h.setSetting)
	rt.handle("GET /api/workspaces/{workspace}/local/shells", workspace(rbac.PermConnect), h.shells)
	rt.websocket("GET /api/workspaces/{workspace}/local/{shell}/terminal", workspace(rbac.PermConnect), h.serve)
}

type localHandlers struct {
	t      LocalTerminal
	th     *terminalHandlers
	d      Desktop
	authz  Authorizer
	logger *slog.Logger
}

type localSettingJSON struct {
	Enabled  bool `json:"enabled"`
	Elevated bool `json:"elevated"`
}

func (h *localHandlers) setting(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, localSettingJSON{Enabled: h.t.Enabled(), Elevated: h.t.Elevated()})
}

// setSetting turns local terminals on or off. Turning them on waits for the
// operating system's dialog (T111).
func (h *localHandlers) setSetting(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Enabled == nil {
		writeError(w, http.StatusBadRequest, "Say whether local terminals are on.")
		return
	}
	if *body.Enabled && !h.unsealed(r.Context()) {
		writeError(w, http.StatusLocked, "Unseal the vault first.")
		return
	}
	// The request's own context: an answer after it gave up is void.
	err := h.t.SetEnabled(r.Context(), actor(r), *body.Enabled)
	if err == nil && *body.Enabled && !h.unsealed(r.Context()) {
		// Locked while the dialog was open.
		if err := h.t.SetEnabled(context.WithoutCancel(r.Context()), actor(r), false); err != nil {
			h.logger.Error("turning the local terminal off again", "err", err)
		}
		writeError(w, http.StatusLocked, "Unseal the vault first.")
		return
	}
	if err != nil {
		status, code, msg := h.refusal(err)
		if code == "internal" {
			h.logger.Error("changing the local terminal setting", "err", err)
		}
		writeJSON(w, status, map[string]string{"error": msg, "code": code})
		return
	}
	h.setting(w, r)
}

func (h *localHandlers) refusal(err error) (status int, code, msg string) {
	switch code = h.t.Code(err); code {
	case "disabled":
		return http.StatusForbidden, code, "Local terminals are turned off. Turn them on in Settings."
	case "unknown_shell":
		return http.StatusNotFound, code, "That shell is not on this computer any more."
	case "declined":
		return http.StatusConflict, code, "Local terminals stay off: the confirmation was cancelled."
	case "busy":
		return http.StatusTooManyRequests, code, "Answer the open confirmation, or wait a minute and try again."
	case "timed_out":
		return http.StatusConflict, code, "Local terminals stay off: the confirmation closed because nobody answered in time."
	case "blocked":
		return http.StatusTooManyRequests, code, "The confirmation was declined or missed too often. Restart Lumarack to be asked again."
	case "closed":
		return http.StatusConflict, code, "The app was locked or is closing."
	case "limit":
		return http.StatusConflict, code, "Too many local terminals are open. Close one first."
	case "unsupported":
		return http.StatusNotImplemented, code, "Local terminals are not supported on this computer."
	}
	return http.StatusInternalServerError, "internal", "Something went wrong. See the app's log."
}

func (h *localHandlers) unsealed(ctx context.Context) bool {
	st, err := h.d.Status(ctx)
	return err == nil && st.Vault == vault.StateUnsealed
}

type localShellsJSON struct {
	Enabled  bool         `json:"enabled"`
	Elevated bool         `json:"elevated"`
	Shells   []LocalShell `json:"shells"`
}

// shells lists this computer's shells; none while local terminals are off.
func (h *localHandlers) shells(w http.ResponseWriter, _ *http.Request) {
	out := localShellsJSON{Enabled: h.t.Enabled(), Elevated: h.t.Elevated(), Shells: []LocalShell{}}
	if out.Enabled {
		list, err := h.t.Shells()
		if err != nil {
			h.logger.Error("listing local shells", "err", err)
			writeError(w, http.StatusInternalServerError, "The shells could not be listed. See the app's log.")
			return
		}
		out.Shells = append(out.Shells, list...)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// localConnected is the first message of an open local terminal.
type localConnected struct {
	Type      string `json:"type"` // "connected"
	Recording bool   `json:"recording"`
	Shell     string `json:"shell"`
	Elevated  bool   `json:"elevated"`
}

// serve upgrades the request and runs one local shell until either side ends
// it. The page sends only the shell's ID and the size.
func (h *localHandlers) serve(w http.ResponseWriter, r *http.Request, live liveSession) {
	ws, _ := workspaceFrom(r.Context())
	shellID := r.PathValue("shell")
	size, ok := querySize(r)
	if shellID == "" || len(shellID) > maxPathID || !ok {
		writeError(w, http.StatusBadRequest, "The shell or the terminal size is not valid.")
		return
	}
	for k := range r.URL.Query() {
		if k != "cols" && k != "rows" && k != "prompt" {
			writeError(w, http.StatusBadRequest, "A local terminal takes a size only.")
			return
		}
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
		th.refuse(ctx, conn, "limit", "Too many open terminals. Close some and try again.")
		return
	}
	defer th.reg.remove(sess.User.ID, live.key, lt)
	if ok, _ := th.opens.take(sess.User.ID); !ok {
		th.refuse(ctx, conn, "rate", "Too many terminals opened. Wait and try again.")
		return
	}
	if _, err := live.check(ctx, false); err != nil {
		th.refuse(ctx, conn, string(sshx.EndSessionEnded), "Your session ended. Log in again.")
		return
	}
	if !h.unsealed(ctx) {
		th.refuse(ctx, conn, "sealed", "The vault is locked. Unlock Lumarack first.")
		return
	}
	// The recording is decided before the shell starts.
	var plan recording.Plan
	label := h.label(shellID)
	if label == "" && h.t.Enabled() {
		// Without the name there is no recording plan, so no shell.
		th.refuse(ctx, conn, "unknown_shell", "That shell is not on this computer any more.")
		return
	}
	if th.rec != nil && label != "" {
		if plan, err = th.rec.PlanLocal(ctx, sess.User.ID, sess.User.Username, ws, label); err != nil {
			if !errors.Is(err, recording.ErrUnavailable) {
				h.logger.Error("planning recording", "err", err)
			}
			th.refuse(ctx, conn, string(sshx.EndRecordingUnavailable), msgRecordingUnavailable)
			return
		}
	}
	local, err := h.t.Open(ctx, sess.User.ID, ws, shellID, size.Cols, size.Rows, r.URL.Query().Get("prompt"))
	if err != nil {
		_, code, msg := h.refusal(err)
		if code == "internal" {
			h.logger.Error("opening local terminal", "err", err)
		}
		th.refuse(ctx, conn, code, msg)
		return
	}
	var rec *recording.Recorder
	if th.rec != nil {
		rec, err = th.rec.Start(ctx, plan, "local", local.SessionID(), recording.Size{Cols: size.Cols, Rows: size.Rows})
		if err != nil {
			h.finish(local, nil, sshx.EndError)
			th.refuse(ctx, conn, string(sshx.EndRecordingUnavailable), msgRecordingUnavailable)
			return
		}
	}
	msg, _ := json.Marshal(localConnected{Type: "connected", Recording: rec != nil, Shell: label, Elevated: h.t.Elevated()})
	reason := h.run(ctx, conn, live, local, rec, msg, ws, sess.ExpiresAt, lt)
	h.finish(local, rec, reason)
	closeEnded(conn, reason)
}

func (h *localHandlers) label(shellID string) string {
	list, err := h.t.Shells()
	if err != nil {
		return ""
	}
	for _, s := range list {
		if s.ID == shellID {
			return s.Label
		}
	}
	return ""
}

func (h *localHandlers) finish(s LocalSession, rec *recording.Recorder, reason sshx.EndReason) {
	// The shell first: closing it is what ends the pending read.
	if err := s.Close(string(reason)); err != nil {
		h.logger.Error("closing local terminal", "err", err)
	}
	if rec != nil {
		if err := rec.Close(string(reason)); err != nil {
			h.logger.Error("closing recording", "recording", rec.ID(), "err", err)
		}
	}
}

// run relays the terminal until it must end and returns why. Every checkIn
// the login session, connect, the vault and the setting are checked again.
func (h *localHandlers) run(ctx context.Context, conn *websocket.Conn, live liveSession, s LocalSession,
	rec *recording.Recorder, connected []byte, ws string, expires time.Time, lt *liveTerminal) sshx.EndReason {
	th := h.th
	connCtx := context.WithoutCancel(ctx)
	wctx, wcancel := context.WithTimeout(connCtx, terminalWriteTimeout)
	err := conn.Write(wctx, websocket.MessageText, connected)
	wcancel()
	if err != nil {
		return sshx.EndClientClosed
	}
	end := make(chan sshx.EndReason, 3)
	report := func(r sshx.EndReason) {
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
			report(r)
		}
	}()
	check := time.NewTicker(th.checkIn)
	defer check.Stop()
	expiry := time.NewTimer(expires.Sub(th.now()))
	defer expiry.Stop()
	stopped := func(def sshx.EndReason) sshx.EndReason {
		if sr := lt.stopReason(); sr != "" {
			return sr
		}
		return def
	}
	for {
		select {
		case r := <-end:
			return stopped(r)
		case <-ctx.Done():
			return stopped(sshx.EndShutdown)
		case <-expiry.C:
			return sshx.EndSessionEnded
		case <-check.C:
			if r := h.recheck(ctx, live, ws, active.swap()); r != "" {
				return r
			}
		}
	}
}

func (h *localHandlers) recheck(ctx context.Context, live liveSession, ws string, active bool) sshx.EndReason {
	cctx, cancel := context.WithTimeout(ctx, terminalWriteTimeout)
	defer cancel()
	ls, err := live.check(cctx, active)
	switch {
	case ctx.Err() != nil:
		return ""
	case errors.Is(err, auth.ErrSessionInvalid):
		return sshx.EndSessionEnded
	case err != nil:
		h.logger.Error("checking session", "err", err)
		return sshx.EndError
	}
	switch err = h.authz.Authorize(cctx, ls.User.ID, rbac.PermConnect, ws); {
	case ctx.Err() != nil:
		return ""
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return sshx.EndAccessRevoked
	case err != nil:
		h.logger.Error("checking local terminal access", "err", err)
		return sshx.EndError
	}
	if !h.t.Enabled() {
		return sshx.EndAccessRevoked
	}
	if !h.unsealed(cctx) {
		return sshx.EndSessionEnded
	}
	return ""
}

// pump reads the shell's output, records it and sends it.
func (h *localHandlers) pump(ctx context.Context, conn *websocket.Conn, s LocalSession, rec *recording.Recorder) sshx.EndReason {
	buf := make([]byte, terminalChunk)
	for {
		n, err := s.Read(buf)
		if n > 0 {
			if rec != nil {
				if rerr := rec.Output(buf[:n]); rerr != nil {
					return sshx.EndError
				}
			}
			wctx, cancel := context.WithTimeout(ctx, terminalWriteTimeout)
			werr := conn.Write(wctx, websocket.MessageBinary, buf[:n])
			cancel()
			if werr != nil {
				return sshx.EndClientClosed
			}
		}
		if err != nil {
			return sshx.EndRemoteExit
		}
	}
}

// input relays typed input, resizes and activity. Mirror frames of a
// MultiExec group are dropped: a local terminal is no server-side member.
// Anything else closes the socket.
func (h *localHandlers) input(ctx context.Context, conn *websocket.Conn, s LocalSession, rec *recording.Recorder,
	active *activeFlag) sshx.EndReason {
	for {
		kind, b, err := conn.Read(ctx)
		if err != nil {
			return sshx.EndClientClosed
		}
		if kind == websocket.MessageBinary {
			if len(b) == 0 || (b[0] != frameTyped && b[0] != frameMirror) {
				_ = conn.Close(websocket.StatusPolicyViolation, "invalid input frame")
				return sshx.EndClientClosed
			}
			if b[0] == frameTyped {
				if _, err := s.Write(b[1:]); err != nil {
					return sshx.EndRemoteExit
				}
			}
			continue
		}
		var m struct {
			Type string `json:"type"`
			Cols int    `json:"cols"`
			Rows int    `json:"rows"`
			On   *bool  `json:"on"`
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		ok := len(b) <= maxControlMessage && dec.Decode(&m) == nil && !dec.More()
		noSize := m.Cols == 0 && m.Rows == 0
		switch {
		case ok && m.Type == "active" && noSize && m.On == nil:
			active.set()
			continue
		case ok && m.Type == "stats" && noSize && m.On != nil:
			continue
		case ok && m.Type == "resize" && m.On == nil:
			if !(sshx.TerminalSize{Cols: m.Cols, Rows: m.Rows}).Valid() {
				break
			}
			if rec != nil {
				if err := rec.Resize(recording.Size{Cols: m.Cols, Rows: m.Rows}); err != nil {
					return sshx.EndError
				}
			}
			if err := s.Resize(m.Cols, m.Rows); err != nil {
				h.logger.Info("resizing local terminal", "err", err)
			}
			continue
		}
		_ = conn.Close(websocket.StatusPolicyViolation, "invalid control message")
		return sshx.EndClientClosed
	}
}
