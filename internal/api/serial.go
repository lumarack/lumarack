package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/prefs"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/recording"
	"github.com/lumarack/lumarack/internal/core/serialx"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// Serial is what the HTTP layer needs from the serialx service (T10.5).
// The service checks connect on every open and audits it. The desktop's
// shell sets it; the server never does, and its routes are then absent
// (T94: the web server never opens a serial port of its own machine).
type Serial interface {
	Ports(ctx context.Context, actorID, workspaceID string) ([]serialx.Port, error)
	// Label is the label of an enumerated port, read before it is opened.
	Label(portID string) (string, bool)
	Open(ctx context.Context, req serialx.OpenRequest) (*serialx.Session, error)
	Refuse(ctx context.Context, actorID, workspaceID, reason string)
	// CloseAll ends every serial session (Lock, logout and quit).
	CloseAll(reason serialx.EndReason) error
}

// serialHosts reads the host a session is tied to, filtered on the
// workspace.
type serialHosts interface {
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
}

// SerialPrefs keeps each user's remembered serial ports in a workspace
// (T10.5 Decision 4). The user comes from the session.
type SerialPrefs interface {
	SerialPrefs(ctx context.Context, userID, workspaceID string) (prefs.SerialPrefs, error)
	SetSerialPrefs(ctx context.Context, userID, workspaceID string, p prefs.SerialPrefs) error
}

// maxSerialPrefsBody bounds a preferences request: the stored value's cap.
const maxSerialPrefsBody = 64 << 10

// serialHandlers serves the port list and the serial terminal (desktop
// only). The terminal shares the SSH terminals' registry (the 16 per user
// and 256 in all), opens limit, recording plan and Origin and CSRF checks;
// it has no window moves, MultiExec or host statistics. Typed input is
// never recorded, audited or logged.
type serialHandlers struct {
	s      Serial
	th     *terminalHandlers
	hosts  serialHosts
	authz  Authorizer
	prefs  SerialPrefs
	logger *slog.Logger
}

func (h *serialHandlers) register(rt *router) {
	// Whole-workspace members only: a port alone has no folder, so the
	// router's workspace check refuses folder-scoped members (ErrScoped).
	rt.handle("GET /api/workspaces/{workspace}/serial/ports", workspace(rbac.PermConnect), h.ports)
	// The caller's remembered settings and host ties: personal view state,
	// not audited (as layouts). A saved target is the port's by-id link target
	// as the page saw it, only ever compared, never opened.
	rt.handle("GET /api/workspaces/{workspace}/serial/prefs", workspace(rbac.PermConnect), h.getPrefs)
	rt.handle("PUT /api/workspaces/{workspace}/serial/prefs", workspace(rbac.PermConnect), h.putPrefs)
	rt.websocket("GET /api/workspaces/{workspace}/serial/{port}/terminal", workspace(rbac.PermConnect), h.serve)
}

const (
	msgSerialMissing = "Serial ports are not available here."
	maxSerialQuery   = 512
)

type serialPortJSON struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Detail string `json:"detail,omitempty"`
}

// serialRefusal maps a serialx error to a status, its constant code and a
// constant message. Only the code ever reaches a client.
func serialRefusal(err error) (status int, code, msg string) {
	code = serialx.Code(err)
	switch code {
	case "unknown_port":
		return http.StatusNotFound, code, "That port is not in the list any more. Refresh the list and choose it again."
	case "busy":
		return http.StatusConflict, code, "The port is in use by another program or another Lumarack terminal."
	case "permission_denied":
		return http.StatusForbidden, code, "This computer's user may not open the port. On Linux, join the group that owns it (usually dialout or uucp), then sign in again."
	case "gone":
		return http.StatusConflict, code, "The port is gone. Check the cable and refresh the list."
	case "unsupported":
		return http.StatusNotImplemented, code, "Serial ports are not supported on this platform yet."
	case "too_many_sessions":
		return http.StatusConflict, code, "At most 4 serial terminals can be open at once. Close one first."
	case "invalid_settings", "invalid_idle":
		return http.StatusBadRequest, code, "The line settings are not allowed."
	case "forbidden":
		return http.StatusForbidden, code, "You do not have permission to do this."
	case "closed":
		return http.StatusConflict, code, "The app is locking or closing."
	}
	return http.StatusInternalServerError, "internal", "Something went wrong on the server. Check the server log."
}

func (h *serialHandlers) ready(w http.ResponseWriter) bool {
	if h.s == nil {
		h.logger.Error("serving serial", "err", "no serial service configured")
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
		return false
	}
	return true
}

func (h *serialHandlers) ports(w http.ResponseWriter, r *http.Request) {
	if !h.ready(w) {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	list, err := h.s.Ports(r.Context(), actor(r), ws)
	if err != nil {
		status, code, msg := serialRefusal(err)
		if code == "internal" {
			h.logger.Error("listing serial ports", "err", err)
		}
		writeJSON(w, status, map[string]string{"error": msg, "code": code})
		return
	}
	out := make([]serialPortJSON, 0, len(list))
	for _, p := range list {
		out = append(out, serialPortJSON{ID: p.ID, Label: p.Label, Detail: p.Detail})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *serialHandlers) getPrefs(w http.ResponseWriter, r *http.Request) {
	if h.prefs == nil {
		writeError(w, http.StatusInternalServerError, "Serial preferences are not available.")
		return
	}
	ws, _ := workspaceFrom(r.Context())
	p, err := h.prefs.SerialPrefs(r.Context(), actor(r), ws)
	if err != nil {
		h.failPrefs(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, p)
}

func (h *serialHandlers) putPrefs(w http.ResponseWriter, r *http.Request) {
	if h.prefs == nil {
		writeError(w, http.StatusInternalServerError, "Serial preferences are not available.")
		return
	}
	var raw json.RawMessage
	if !decodeJSONMax(w, r, &raw, maxSerialPrefsBody) {
		return
	}
	p, err := prefs.ParseSerialPrefs(raw)
	if err != nil {
		h.failPrefs(w, err)
		return
	}
	ws, _ := workspaceFrom(r.Context())
	if err := h.prefs.SetSerialPrefs(r.Context(), actor(r), ws, p); err != nil {
		h.failPrefs(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// failPrefs answers with constant texts; the log line names a field,
// never a value.
func (h *serialHandlers) failPrefs(w http.ResponseWriter, err error) {
	if errors.Is(err, prefs.ErrInvalid) {
		writeError(w, http.StatusBadRequest, "The serial preferences are not valid.")
		return
	}
	h.logger.Error("serving serial preferences", "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}

// serialQuery reads the line settings, the optional host and the prod
// confirmation from the query. Absent settings are the 9600 8N1 default;
// every value is checked against its fixed list by serialx.
type serialQuery struct {
	settings    serialx.Settings
	hostID      string
	prodConfirm bool
}

func parseSerialQuery(raw url.Values) (serialQuery, bool) {
	q := serialQuery{settings: serialx.Default()}
	for k, v := range raw {
		if len(v) != 1 || len(k) > 32 || len(v[0]) > 64 {
			return q, false
		}
		switch k {
		case "cols", "rows":
		case "baud":
			n, ok := atoiBounded(v[0])
			q.settings.Baud = n
			if !ok {
				return q, false
			}
		case "data_bits":
			n, ok := atoiBounded(v[0])
			q.settings.DataBits = n
			if !ok {
				return q, false
			}
		case "stop_bits":
			n, ok := atoiBounded(v[0])
			q.settings.StopBits = n
			if !ok {
				return q, false
			}
		case "parity":
			q.settings.Parity = v[0]
		case "flow":
			q.settings.Flow = v[0]
		case "host":
			q.hostID = v[0]
		case "confirm":
			if v[0] != envProd {
				return q, false
			}
			q.prodConfirm = true
		default:
			return q, false
		}
	}
	return q, q.settings.Validate() == nil
}

func atoiBounded(s string) (int, bool) {
	if len(s) == 0 || len(s) > 7 {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// serialConnected is the first message of an open serial terminal: the
// recording indicator, the port and the settings in effect.
type serialConnected struct {
	Type      string           `json:"type"` // "connected"
	Recording bool             `json:"recording"`
	Port      string           `json:"port"`
	Settings  serialx.Settings `json:"settings"`
}

// serve upgrades the request and runs one serial terminal until either
// side ends it. A refusal before the port opens is an error message and a
// close with closeRefused, as for every terminal.
func (h *serialHandlers) serve(w http.ResponseWriter, r *http.Request, live liveSession) {
	if !h.ready(w) {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	portID := r.PathValue("port")
	if portID == "" || len(portID) > maxPathID || len(r.URL.RawQuery) > maxSerialQuery {
		writeError(w, http.StatusNotFound, msgSerialMissing)
		return
	}
	size, ok := querySize(r)
	q, qok := parseSerialQuery(r.URL.Query())
	if !ok || !qok || len(q.hostID) > maxPathID {
		writeError(w, http.StatusBadRequest, "The terminal size or the line settings are out of range.")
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
	if q.hostID != "" && !h.checkTie(ctx, conn, sess.User.ID, ws, q) {
		return
	}
	// The recording is decided before the port is opened, so that one that
	// cannot start never touches the device (opening asserts DTR and RTS).
	// An id that is not in the list is left to Open, which refuses and audits it.
	var plan recording.Plan
	if th.rec != nil {
		if label, ok := h.s.Label(portID); ok {
			if plan, err = h.plan(ctx, sess, ws, q.hostID, label); err != nil {
				h.s.Refuse(ctx, sess.User.ID, ws, string(sshx.EndRecordingUnavailable))
				th.refuse(ctx, conn, string(sshx.EndRecordingUnavailable), msgRecordingUnavailable)
				return
			}
		}
	}
	sopts := serialx.OpenRequest{ActorID: sess.User.ID, WorkspaceID: ws, HostID: q.hostID, PortID: portID,
		Settings: q.settings}
	ssess, err := h.s.Open(ctx, sopts)
	if err != nil {
		_, code, msg := serialRefusal(err)
		if errors.Is(err, serialx.ErrNotAudited) || (code == "internal" && ctx.Err() == nil) {
			h.logger.Error("opening serial terminal", "err", err)
		}
		if reason := lt.stopReason(); reason != "" {
			code, msg = string(reason), "The terminal was closed before it connected."
		}
		th.refuse(ctx, conn, code, msg)
		return
	}
	// From here the session must close on every path.
	var rec *recording.Recorder
	if th.rec != nil {
		rec, err = th.rec.Start(ctx, plan, "serial", ssess.ID, recording.Size{Cols: size.Cols, Rows: size.Rows})
		if err != nil {
			h.finish(ssess, nil, serialx.EndError)
			th.refuse(ctx, conn, string(sshx.EndRecordingUnavailable), msgRecordingUnavailable)
			return
		}
	}
	reason := h.run(ctx, conn, live, ssess, rec, q, ws, sess.ExpiresAt, lt)
	h.finish(ssess, rec, reason)
	closeEnded(conn, sshx.EndReason(reason))
}

// plan decides whether the session on the port labelled label is recorded. A
// recording that is required but cannot start is an error.
func (h *serialHandlers) plan(ctx context.Context, sess auth.Session, ws, hostID, label string) (recording.Plan, error) {
	plan, err := h.th.rec.PlanSerial(ctx, sess.User.ID, sess.User.Username, ws, hostID, label)
	if err != nil && !errors.Is(err, recording.ErrUnavailable) {
		h.logger.Error("planning recording", "err", err)
	}
	return plan, err
}

// checkTie reads the host a session is tied to through the inventory with
// the workspace filter (rbac.AuthorizeHost does not check that a host
// exists), and for a prod host demands the typed confirmation. It answers
// the refusal itself and returns false.
func (h *serialHandlers) checkTie(ctx context.Context, conn *websocket.Conn, userID, ws string, q serialQuery) bool {
	th := h.th
	if h.hosts == nil {
		th.refuse(ctx, conn, "internal", "Something went wrong on the server. Check the server log.")
		return false
	}
	if err := rbac.CheckHost(ctx, h.authz, userID, rbac.PermConnect, ws, q.hostID); err != nil {
		h.s.Refuse(ctx, userID, ws, "forbidden")
		th.refuse(ctx, conn, "forbidden", "You do not have permission to do this.")
		return false
	}
	hv, _, err := h.hosts.Host(ctx, ws, q.hostID)
	if errors.Is(err, inventory.ErrNotFound) {
		h.s.Refuse(ctx, userID, ws, "not_found")
		th.refuse(ctx, conn, "not_found", msgNoHost)
		return false
	}
	if err != nil {
		h.logger.Error("reading serial host", "err", err)
		th.refuse(ctx, conn, "internal", "Something went wrong on the server. Check the server log.")
		return false
	}
	if hv.Environment.Value != nil && *hv.Environment.Value == envProd && !q.prodConfirm {
		h.s.Refuse(ctx, userID, ws, "prod_unconfirmed")
		th.refuse(ctx, conn, "prod_unconfirmed", "This port is tied to a prod host. Type the host's name to open it.")
		return false
	}
	return true
}

// finish closes the recording and the session, which writes its end event.
func (h *serialHandlers) finish(s *serialx.Session, rec *recording.Recorder, reason serialx.EndReason) {
	if rec != nil {
		if err := rec.Close(string(reason)); err != nil {
			h.logger.Error("closing recording", "recording", rec.ID(), "err", err)
		}
	}
	if err := s.Close(reason); err != nil {
		h.logger.Error("closing serial session", "session", s, "err", err)
	}
}

// serialStop maps the registry's stop (logout or lock, shutdown) to the
// session's end reason.
func serialStop(r sshx.EndReason) serialx.EndReason {
	switch r {
	case sshx.EndSessionEnded:
		return serialx.EndSessionEnded
	case sshx.EndShutdown:
		return serialx.EndQuit
	}
	return serialx.EndClosed
}

// run relays the terminal until it must end and returns why. Output is
// recorded when it is read, before it is sent. Every checkIn the login
// session and connect (on the host, when tied) are checked again.
func (h *serialHandlers) run(ctx context.Context, conn *websocket.Conn, live liveSession, s *serialx.Session,
	rec *recording.Recorder, q serialQuery, ws string, expires time.Time, lt *liveTerminal) serialx.EndReason {
	th := h.th
	connCtx := context.WithoutCancel(ctx)
	connected, _ := json.Marshal(serialConnected{Type: "connected", Recording: rec != nil, Port: s.Label, Settings: s.Settings()})
	wctx, wcancel := context.WithTimeout(connCtx, terminalWriteTimeout)
	err := conn.Write(wctx, websocket.MessageText, connected)
	wcancel()
	if err != nil {
		return serialx.EndClosed
	}
	if r := h.recheck(ctx, s, live, q, ws, false); r != "" {
		return r
	}
	end := make(chan serialx.EndReason, 3)
	report := func(r serialx.EndReason) {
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
			report(serialx.EndClosed)
		}
	}()
	check := time.NewTicker(th.checkIn)
	defer check.Stop()
	expiry := time.NewTimer(expires.Sub(th.now()))
	defer expiry.Stop()
	stopped := func(def serialx.EndReason) serialx.EndReason {
		if sr := lt.stopReason(); sr != "" {
			return serialStop(sr)
		}
		return def
	}
	for {
		select {
		case r := <-end:
			return stopped(r)
		case <-ctx.Done():
			return stopped(serialx.EndQuit)
		case <-expiry.C:
			return serialx.EndSessionEnded
		case <-check.C:
			if r := h.recheck(ctx, s, live, q, ws, active.swap()); r != "" {
				return r
			}
		}
	}
}

// recheck checks the login session and connect, on the tied host when
// there is one (and that it still exists), and returns why the terminal
// must end, or "".
func (h *serialHandlers) recheck(ctx context.Context, s *serialx.Session, live liveSession, q serialQuery, ws string,
	active bool) serialx.EndReason {
	cctx, cancel := context.WithTimeout(ctx, terminalWriteTimeout)
	defer cancel()
	ls, err := live.check(cctx, active)
	switch {
	case ctx.Err() != nil:
		return ""
	case errors.Is(err, auth.ErrSessionInvalid):
		return serialx.EndSessionEnded
	case err != nil:
		h.logger.Error("checking session", "session", s, "err", err)
		return serialx.EndError
	case ls.User.PasswordChangeRequired:
		return serialx.EndSessionEnded
	}
	// Open needs workspace-wide connect (the router), so the recheck does too;
	// a tie then adds the host check.
	err = h.authz.Authorize(cctx, ls.User.ID, rbac.PermConnect, ws)
	if err == nil && q.hostID != "" {
		err = rbac.CheckHost(cctx, h.authz, ls.User.ID, rbac.PermConnect, ws, q.hostID)
	}
	switch {
	case ctx.Err() != nil:
		return ""
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return serialx.EndAccessRevoked
	case err != nil:
		h.logger.Error("checking serial access", "session", s, "err", err)
		return serialx.EndError
	}
	if q.hostID != "" {
		if _, _, err := h.hosts.Host(cctx, ws, q.hostID); err != nil && ctx.Err() == nil {
			if errors.Is(err, inventory.ErrNotFound) {
				return serialx.EndAccessRevoked
			}
			h.logger.Error("checking serial host", "session", s, "err", err)
			return serialx.EndError
		}
	}
	return ""
}

// pump reads the device's output, records it and sends it.
func (h *serialHandlers) pump(ctx context.Context, conn *websocket.Conn, s *serialx.Session, rec *recording.Recorder) serialx.EndReason {
	buf := make([]byte, terminalChunk)
	for {
		n, err := s.Read(buf)
		if n > 0 && rec != nil {
			if rerr := rec.Output(buf[:n]); rerr != nil {
				return serialx.EndError
			}
		}
		if n > 0 {
			wctx, cancel := context.WithTimeout(ctx, terminalWriteTimeout)
			werr := conn.Write(wctx, websocket.MessageBinary, buf[:n])
			cancel()
			if werr != nil {
				return serialx.EndClosed
			}
		}
		if err != nil {
			if r := s.EndReason(); r != "" {
				return r
			}
			return serialx.EndDevice
		}
	}
}

// serialControl is a text message of a serial terminal. Unknown fields
// close the socket.
type serialControl struct {
	Type      string            `json:"type"`
	Cols      int               `json:"cols"`
	Rows      int               `json:"rows"`
	On        *bool             `json:"on"`
	Confirmed *bool             `json:"confirmed"`
	Settings  *serialx.Settings `json:"settings"`
}

// input relays the browser's messages: a binary frame tagged as typed
// input is written to the device (a mirror frame is dropped); text frames
// are resize (recorded only: a serial line has no window), activity, the
// statistics switch (ignored), "break" with confirmed true (BREAK, after
// the user confirmed its dialog) and "settings" (new line settings).
// Anything else closes the socket.
func (h *serialHandlers) input(ctx context.Context, conn *websocket.Conn, s *serialx.Session, rec *recording.Recorder,
	active *activeFlag) serialx.EndReason {
	for {
		kind, b, err := conn.Read(ctx)
		if err != nil {
			return serialx.EndClosed
		}
		if kind == websocket.MessageBinary {
			if len(b) == 0 || (b[0] != frameTyped && b[0] != frameMirror) {
				_ = conn.Close(websocket.StatusPolicyViolation, "invalid input frame")
				return serialx.EndClosed
			}
			if b[0] == frameMirror {
				continue
			}
			if _, err := s.Write(b[1:]); err != nil {
				return serialx.EndDevice
			}
			continue
		}
		var m serialControl
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		ok := len(b) <= maxControlMessage && dec.Decode(&m) == nil && !dec.More()
		noSize := m.Cols == 0 && m.Rows == 0
		bare := noSize && m.On == nil && m.Confirmed == nil && m.Settings == nil
		switch {
		case ok && m.Type == "active" && bare:
			active.set()
			continue
		case ok && m.Type == "stats" && noSize && m.On != nil && m.Confirmed == nil && m.Settings == nil:
			continue
		case ok && m.Type == "resize" && m.On == nil && m.Confirmed == nil && m.Settings == nil:
			size := sshx.TerminalSize{Cols: m.Cols, Rows: m.Rows}
			if !size.Valid() {
				break
			}
			if rec != nil {
				if err := rec.Resize(recording.Size{Cols: m.Cols, Rows: m.Rows}); err != nil {
					return serialx.EndError
				}
			}
			continue
		case ok && m.Type == "break" && noSize && m.On == nil && m.Settings == nil:
			// Unconfirmed is audited and refused by the service; the
			// socket stays open.
			err := s.SendBreak(ctx, m.Confirmed != nil && *m.Confirmed)
			switch {
			case err == nil, errors.Is(err, serialx.ErrBreakUnconfirm):
				continue
			case errors.Is(err, serialx.ErrClosed):
				return serialx.EndClosed
			}
			h.logger.Error("sending BREAK", "session", s, "err", err)
			return serialx.EndDevice
		case ok && m.Type == "settings" && noSize && m.On == nil && m.Confirmed == nil && m.Settings != nil:
			if m.Settings.Validate() != nil {
				break
			}
			if err := s.Apply(*m.Settings); err != nil {
				h.logger.Error("applying serial settings", "session", s, "err", err)
				return serialx.EndDevice
			}
			continue
		}
		_ = conn.Close(websocket.StatusPolicyViolation, "invalid control message")
		return serialx.EndClosed
	}
}
