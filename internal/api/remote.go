package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/remotex"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// Remote opens the connections of VNC and RDP endpoints (R0.11). Every
// call checks connect on the host and the prod confirmation.
type Remote interface {
	Target(ctx context.Context, req remotex.Request) (remotex.Target, error)
	Open(ctx context.Context, req remotex.Request) (*remotex.Session, error)
	Record(ctx context.Context, ev audit.Event) error
	Refuse(ctx context.Context, action string, t remotex.Target, reason string)
	CheckRDP(ctx context.Context, req remotex.Request, timeout time.Duration) (remotex.CertCheck, error)
	ConfirmRDPCert(ctx context.Context, actorID, workspaceID, hostID, endpointID, fingerprint string) error
	ForgetRDPCert(ctx context.Context, actorID, workspaceID, hostID, endpointID string) error
}

// RDPClient starts this computer's own Remote Desktop client (desktop
// only).
type RDPClient interface {
	// Client is the client's name, "" when this computer has none.
	Client() string
	// Launch starts it for t, through a tunnel when t's path needs one.
	Launch(ctx context.Context, t remotex.Target) error
	// CloseAll ends every tunnel (Lock and quit).
	CloseAll()
}

// VNC relay limits.
const (
	// maxVNCClientMessage is the largest message from the viewer: its
	// largest is a clipboard text.
	maxVNCClientMessage = 256 << 10
	// vncHandshakeTimeout bounds the wait for each side's version line.
	vncHandshakeTimeout = 10 * time.Second
	// vncIdleTimeout ends a relay without traffic either way.
	vncIdleTimeout = 30 * time.Minute
	// maxRDPClientMessage is the largest message from the RDP viewer.
	maxRDPClientMessage = 1 << 20
	// rdpHandshakeTimeout bounds the wait for the viewer's first message, and
	// again the server's greeting and TLS handshake.
	rdpHandshakeTimeout = 15 * time.Second
)

// rfbVersion is the first line of each side of an RFB (VNC) connection.
var rfbVersion = regexp.MustCompile(`^RFB 003\.00[0-9]\n$`)

const rfbVersionLen = 12

type remoteHandlers struct {
	s      Remote
	rdp    RDPClient // nil on the server
	th     *terminalHandlers
	logger *slog.Logger
	// refusals bounds how many refusal events one user can cause.
	refusals *refusalGate
}

// remoteRefusalBurst is how many refusals of one kind a user has recorded a
// minute.
const remoteRefusalBurst = 5

// refuse records a refused request, at a bounded rate.
func (h *remoteHandlers) refuse(ctx context.Context, action string, t remotex.Target, reason string) {
	if ok, _ := h.refusals.pass(t.ActorID + "\x00" + action + "\x00" + reason); ok {
		h.s.Refuse(ctx, action, t, reason)
	}
}

func (h *remoteHandlers) register(rt *router, desktopMode bool) {
	h.refusals = newBurstGate(time.Minute, limiterKeys, remoteRefusalBurst, h.th.now)
	connect := workspace(rbac.PermConnect).scopedHost("host")
	const base = "/api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}"
	rt.websocket("GET "+base+"/vnc", connect, h.vnc)
	rt.websocket("GET "+base+"/rdp", connect, h.rdpScreen)
	rt.handle("POST "+base+"/rdp-check", connect, h.rdpCheck)
	trust := workspace(rbac.PermTrustHostKeys)
	rt.handle("POST "+base+"/rdp-cert", trust, h.rdpConfirm)
	rt.handle("DELETE "+base+"/rdp-cert", trust, h.rdpForget)
	rt.handle("GET "+base+"/rdp-file", connect, h.rdpFile)
	if desktopMode && h.rdp != nil {
		rt.handle("POST "+base+"/rdp-launch", connect, h.rdpLaunch)
		rt.handle("GET /api/desktop/rdp-client", authenticated(), h.rdpClient)
	}
}

// remoteRequest reads who asks for which endpoint.
func remoteRequest(w http.ResponseWriter, r *http.Request, kind string, confirmed bool) (remotex.Request, bool) {
	ws, _ := workspaceFrom(r.Context())
	host, endpoint := r.PathValue("host"), r.PathValue("endpoint")
	if host == "" || len(host) > maxPathID || endpoint == "" || len(endpoint) > maxPathID {
		writeError(w, http.StatusNotFound, msgNoHost)
		return remotex.Request{}, false
	}
	return remotex.Request{ActorID: actor(r), WorkspaceID: ws, HostID: host, EndpointID: endpoint, Kind: kind,
		ProdConfirmed: confirmed}, true
}

// queryConfirm reads the only query parameter these routes take.
func queryConfirm(r *http.Request) (confirmed, ok bool) {
	for k, v := range r.URL.Query() {
		if k != "confirm" || len(v) != 1 || v[0] != envProd {
			return false, false
		}
		confirmed = true
	}
	return confirmed, true
}

// queryScreen reads a relay's parameters: confirm=prod, and one more that
// the kind of screen has.
func queryScreen(r *http.Request, key, value string) (more, confirmed, ok bool) {
	for k, v := range r.URL.Query() {
		switch {
		case k == "confirm" && len(v) == 1 && v[0] == envProd:
			confirmed = true
		case k == key && len(v) == 1 && v[0] == value:
			more = true
		default:
			return false, false, false
		}
	}
	return more, confirmed, true
}

// vncRefusals are the constant messages of the stored-password path.
var vncRefusals = map[string]string{ // #nosec G101 -- messages, not secrets
	"no_stored_password":  "This endpoint has no stored password.",
	"unverified_path":     "The stored password is not used here: this path cannot prove who the server is. A workspace admin can allow it for this endpoint, or type the password.",
	"password_rejected":   "The VNC server did not accept the stored password. It reads the first 8 characters only.",
	"auth_unsupported":    "The VNC server asks for a kind of authentication Lumarack does not have.",
	"new_address":         msgNewAddress,
	"credential_unusable": "The stored password could not be read. Check the endpoint's credential profile.",
	"not_vnc":             "The target did not answer as a VNC server.",
}

// rdpRefusals are the constant messages of an RDP target opened inside
// Lumarack.
var rdpRefusals = map[string]string{
	"cert_unconfirmed": "The server's certificate is not confirmed. A workspace admin must confirm it first.",
	"cert_changed":     "The server shows another certificate than the confirmed one. Nothing was sent to it. A workspace admin must check the new one.",
	"cert_stale":       "The certificate waiting for confirmation changed since it was shown. Check it again.",
	"changed":          "This endpoint changed meanwhile. Try again.",
	"cert_key":         "The server's certificate has no accepted key: RSA of 2048 bits or more, ECDSA P-256, P-384 or P-521, or Ed25519.",
	"rdp_plain":        "The server now takes the login without Network Level Authentication, which it did not when it was checked. Nothing was sent to it. Try again to see what that means.",
	"viewer":           "The Remote Desktop viewer sent something Lumarack does not know. Reload the page and try again.",
	"rdp_tls":          "The encrypted connection to the server failed. A server that only knows TLS 1.0 or 1.1 cannot be opened inside Lumarack; use this computer's own Remote Desktop.",
	"rdp_no_tls":       "The server refuses a connection with TLS, so it cannot be opened inside Lumarack.",
	"not_rdp":          "The target did not answer as a Remote Desktop server.",
}

// remoteRefusal maps an error to a status, its constant code and a constant
// message.
func remoteRefusal(err error) (status int, code, msg string) {
	switch code = remotex.Code(err); code {
	case "not_found":
		return http.StatusNotFound, code, "That host or endpoint does not exist."
	case "prod_unconfirmed":
		return http.StatusConflict, code, "This is a prod host. Confirm with its name to connect."
	case "sealed":
		return http.StatusLocked, code, "The vault is sealed. An admin must unseal it first."
	case "denied_address":
		return http.StatusForbidden, code, "That address is not allowed."
	case "unreachable":
		return http.StatusBadGateway, code, "The target cannot be reached."
	case "no_ssh":
		return http.StatusConflict, code, "This target is reached through the host's SSH, and the host has no SSH endpoint."
	case "forbidden":
		return http.StatusForbidden, code, "You do not have permission to do this."
	}
	if m, known := vncRefusals[code]; known {
		return http.StatusConflict, code, m
	}
	if m, known := rdpRefusals[code]; known {
		return http.StatusConflict, code, m
	}
	if c, m := terminalRefusal(err); c != "internal" {
		return http.StatusBadGateway, c, m
	}
	return http.StatusInternalServerError, "internal", "Something went wrong on the server. Check the server log."
}

func (h *remoteHandlers) ready(w http.ResponseWriter) bool {
	if h.s == nil {
		h.logger.Error("serving VNC and RDP", "err", "no service configured")
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
		return false
	}
	return true
}

func (h *remoteHandlers) fail(w http.ResponseWriter, doing string, err error) {
	status, code, msg := remoteRefusal(err)
	if code == "internal" {
		h.logger.Error(doing, "err", err)
	}
	out := map[string]string{"error": msg, "code": code}
	if id, name, at := lockedKeyOf(err); id != "" {
		out["profileId"], out["profile"], out["at"] = id, name, at
	}
	writeJSON(w, status, out)
}

// rdpFile downloads an .rdp file for a target the browser's computer can
// reach itself (T123, T125).
func (h *remoteHandlers) rdpFile(w http.ResponseWriter, r *http.Request) {
	if !h.ready(w) {
		return
	}
	confirmed, ok := queryConfirm(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "Unknown parameter.")
		return
	}
	req, ok := remoteRequest(w, r, inventory.KindRDP, confirmed)
	if !ok {
		return
	}
	t, err := h.s.Target(r.Context(), req)
	if err != nil {
		h.refuse(r.Context(), remotex.ActionRDPDownload, remotex.Target{Request: req}, remotex.Code(err))
		h.fail(w, "preparing an .rdp file", err)
		return
	}
	if t.Path != remotex.PathDirect {
		h.refuse(r.Context(), remotex.ActionRDPDownload, t, "tunnelled")
		writeJSON(w, http.StatusConflict, map[string]string{"code": "tunnelled",
			"error": "This target is reached through SSH or a jump host, which an .rdp file cannot do. Open it from the desktop app."})
		return
	}
	e := t.Endpoint
	file, err := remotex.RDPFile(remotex.RDPSettings{Address: e.Address, Port: e.Port, Username: e.Username,
		Domain: e.Domain, Share: e.Share})
	if err != nil {
		h.refuse(r.Context(), remotex.ActionRDPDownload, t, "bad_value")
		h.fail(w, "writing an .rdp file", err)
		return
	}
	// Recorded before it leaves.
	if err := h.s.Record(r.Context(), remotex.Event(remotex.ActionRDPDownload, t)); err != nil {
		h.fail(w, "recording an .rdp download", err)
		return
	}
	w.Header().Set("Content-Type", "application/x-rdp")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": rdpFileName(t.HostName)}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(file) // #nosec G104 -- a failed write ends the download
}

var unsafeFileChars = regexp.MustCompile(`[^A-Za-z0-9._ -]+`)

// rdpFileName is a plain file name made of a host's name.
func rdpFileName(host string) string {
	name := strings.Trim(unsafeFileChars.ReplaceAllString(host, "_"), " .")
	if name == "" || len(name) > 80 {
		name = "remote-desktop"
	}
	return name + ".rdp"
}

// rdpClient says which client this computer has.
func (h *remoteHandlers) rdpClient(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"client": h.rdp.Client()})
}

// rdpShown is what the page showed the user before the launch.
type rdpShown struct {
	Address  string          `json:"address"`
	Port     int             `json:"port"`
	Username string          `json:"username"`
	Domain   string          `json:"domain"`
	Share    inventory.Share `json:"share"`
	// Via is "network" or "ssh": the same address can mean another computer.
	Via string `json:"via"`
}

// rdpLaunch starts this computer's Remote Desktop client with what the user
// was shown: an endpoint changed meanwhile is not started. The record is
// written first, and says that a client was started, not that a session
// succeeded.
func (h *remoteHandlers) rdpLaunch(w http.ResponseWriter, r *http.Request) {
	if !h.ready(w) {
		return
	}
	var body struct {
		Confirm string    `json:"confirm"`
		Shown   *rdpShown `json:"shown"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Confirm != "" && body.Confirm != envProd || body.Shown == nil {
		writeError(w, http.StatusBadRequest, "Unknown confirmation.")
		return
	}
	req, ok := remoteRequest(w, r, inventory.KindRDP, body.Confirm == envProd)
	if !ok {
		return
	}
	t, err := h.s.Target(r.Context(), req)
	if err != nil {
		h.refuse(r.Context(), remotex.ActionRDPLaunch, remotex.Target{Request: req}, remotex.Code(err))
		h.fail(w, "starting Remote Desktop", err)
		return
	}
	e := t.Endpoint
	if *body.Shown != (rdpShown{Address: e.Address, Port: e.Port, Username: e.Username, Domain: e.Domain, Share: e.Share,
		Via: e.Via}) {
		h.refuse(r.Context(), remotex.ActionRDPLaunch, t, "changed")
		writeJSON(w, http.StatusConflict, map[string]string{"code": "changed",
			"error": "This endpoint changed since you opened it. Look at it again."})
		return
	}
	if h.rdp.Client() == "" {
		h.refuse(r.Context(), remotex.ActionRDPLaunch, t, "no_client")
		writeJSON(w, http.StatusNotImplemented, map[string]string{"code": "no_client",
			"error": "No Remote Desktop client was found on this computer."})
		return
	}
	if err := h.s.Record(r.Context(), remotex.Event(remotex.ActionRDPLaunch, t)); err != nil {
		h.fail(w, "recording a Remote Desktop launch", err)
		return
	}
	if err := h.rdp.Launch(r.Context(), t); err != nil {
		h.s.Refuse(r.Context(), remotex.ActionRDPLaunch, t, "start_failed")
		h.logger.Error("starting Remote Desktop", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"code": "start_failed",
			"error": "The Remote Desktop client could not be started. See the app's log."})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"client": h.rdp.Client(), "tunnelled": t.Path != remotex.PathDirect})
}

// vncConnected is the first message of a relay, before the target's bytes.
type vncConnected struct {
	Type string `json:"type"` // "connected"
	Path string `json:"path"`
	// Encrypted says that the leg to the host or jump host is inside SSH.
	Encrypted bool `json:"encrypted"`
}

// vnc relays a WebSocket to a VNC server. Nothing is relayed to the target
// until it has sent an RFB version line and the viewer answered with one, so
// that an endpoint is no way to speak to another kind of service (T119).
func (h *remoteHandlers) vnc(w http.ResponseWriter, r *http.Request, live liveSession) {
	if !h.ready(w) {
		return
	}
	stored, confirmed, ok := queryScreen(r, "password", "stored")
	if !ok {
		writeError(w, http.StatusBadRequest, "Unknown parameter.")
		return
	}
	req, ok := remoteRequest(w, r, inventory.KindVNC, confirmed)
	if !ok {
		return
	}
	req.Stored = stored
	h.screen(w, r, live, req, maxVNCClientMessage, h.beginVNC)
}

// beginning finishes what comes before the relay of bytes: it checks that
// the target speaks the protocol and tells the viewer it is connected. It
// returns why the session ends instead, or "".
type beginning func(ctx context.Context, conn *websocket.Conn, s *remotex.Session, send sendFunc) sshx.EndReason

type sendFunc func(kind websocket.MessageType, b []byte) error

// screen relays a WebSocket to the VNC or RDP endpoint of req.
func (h *remoteHandlers) screen(w http.ResponseWriter, r *http.Request, live liveSession, req remotex.Request,
	readLimit int64, begin beginning) {
	th := h.th
	sess, _ := sessionFrom(r.Context())
	conn, err := websocket.Accept(w, r, wsAcceptOptions(r, []string{terminalProtocol}))
	if err != nil {
		h.logger.Info("screen upgrade failed", "kind", req.Kind, "user_id", sess.User.ID, "err", err)
		return
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(readLimit)
	if conn.Subprotocol() != terminalProtocol {
		_ = conn.Close(websocket.StatusPolicyViolation, "unsupported protocol")
		return
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	defer cancel()
	lt := &liveTerminal{cancel: cancel}
	if err := th.reg.add(sess.User.ID, live.key, lt); err != nil {
		th.refuse(ctx, conn, "limit", "Too many open terminals and screens. Close some and try again.")
		return
	}
	defer th.reg.remove(sess.User.ID, live.key, lt)
	if ok, _ := th.opens.take(sess.User.ID); !ok {
		th.refuse(ctx, conn, "rate", "Too many connections opened. Wait and try again.")
		return
	}
	if _, err := live.check(ctx, false); err != nil {
		th.refuse(ctx, conn, string(sshx.EndSessionEnded), "Your session ended. Log in again.")
		return
	}
	target, err := h.s.Open(ctx, req)
	if err != nil {
		_, code, msg := remoteRefusal(err)
		if code == "internal" {
			h.logger.Error("opening a screen", "kind", req.Kind, "err", err)
		}
		th.refuseFor(ctx, conn, code, msg, err)
		return
	}
	var fromTarget, toTarget atomic.Int64
	send := func(kind websocket.MessageType, b []byte) error {
		wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), terminalWriteTimeout)
		defer cancel()
		return conn.Write(wctx, kind, b)
	}
	reason := begin(ctx, conn, target, send)
	if reason == "" {
		reason = h.relay(ctx, conn, live, target, sess.ExpiresAt, lt, send, &fromTarget, &toTarget)
	} else if sr := lt.stopReason(); sr != "" {
		reason = sr
	}
	if err := target.Close(string(reason), fromTarget.Load(), toTarget.Load()); err != nil {
		h.logger.Error("closing a screen", "kind", req.Kind, "err", err)
	}
	if reason == sshx.EndError {
		_ = conn.Close(websocket.StatusInternalError, string(reason))
		return
	}
	_ = conn.Close(websocket.StatusNormalClosure, string(reason))
}

// viewerVersion is what the viewer is told when Lumarack did the server's
// handshake itself.
const viewerVersion = "RFB 003.008\n"

// greetViewer finishes the viewer's handshake: one security type, none, its
// choice, and success. What it sends next (ClientInit) is relayed.
func greetViewer(ctx context.Context, conn *websocket.Conn, send sendFunc) bool {
	if send(websocket.MessageBinary, []byte{1, 1}) != nil {
		return false
	}
	rctx, cancel := context.WithTimeout(ctx, vncHandshakeTimeout)
	defer cancel()
	kind, choice, err := conn.Read(rctx)
	if err != nil || kind != websocket.MessageBinary || len(choice) != 1 || choice[0] != 1 {
		return false
	}
	return send(websocket.MessageBinary, []byte{0, 0, 0, 0}) == nil
}

// readVersion reads the target's version line, closing the connection if it
// does not come in time (an SSH channel takes no deadline).
func readVersion(c net.Conn) ([]byte, bool) {
	line := make([]byte, rfbVersionLen)
	t := time.AfterFunc(vncHandshakeTimeout, func() { _ = c.Close() })
	defer t.Stop()
	if _, err := io.ReadFull(c, line); err != nil {
		return nil, false
	}
	return line, rfbVersion.Match(line)
}

// beginVNC exchanges the version lines, and with a stored password the whole
// handshake.
func (h *remoteHandlers) beginVNC(ctx context.Context, conn *websocket.Conn, s *remotex.Session, send sendFunc) sshx.EndReason {
	th := h.th
	connCtx := context.WithoutCancel(ctx)
	version, ok := readVersion(s.Conn)
	if !ok {
		th.refuse(ctx, conn, "not_vnc", "The target did not answer as a VNC server.")
		return "not_vnc"
	}
	// With the stored password the server's handshake ends here, and the
	// viewer gets one of its own that asks for nothing (T139).
	if s.Target.Stored {
		if err := s.Authenticate(ctx, version, vncHandshakeTimeout); err != nil {
			code := remotex.Code(err)
			msg, known := vncRefusals[code]
			if !known {
				h.logger.Error("authenticating to VNC", "err", err)
				code, msg = "internal", "Something went wrong on the server. Check the server log."
			}
			th.refuseFor(ctx, conn, code, msg, err)
			return sshx.EndReason(code)
		}
		version = []byte(viewerVersion)
	}
	connected, _ := json.Marshal(vncConnected{Type: "connected", Path: s.Target.Path, Encrypted: s.Encrypted()})
	if send(websocket.MessageText, connected) != nil || send(websocket.MessageBinary, version) != nil {
		return sshx.EndClientClosed
	}
	hctx, hcancel := context.WithTimeout(connCtx, vncHandshakeTimeout)
	kind, reply, err := conn.Read(hctx)
	hcancel()
	if err != nil || kind != websocket.MessageBinary || len(reply) < rfbVersionLen || !rfbVersion.Match(reply[:rfbVersionLen]) {
		return sshx.EndClientClosed
	}
	if !s.Target.Stored {
		if _, err := s.Conn.Write(reply); err != nil {
			return sshx.EndRemoteExit
		}
	} else if !greetViewer(connCtx, conn, send) {
		return sshx.EndClientClosed
	}
	return ""
}

// relay passes the bytes both ways until one side ends or may not go on.
func (h *remoteHandlers) relay(ctx context.Context, conn *websocket.Conn, live liveSession, s *remotex.Session,
	expires time.Time, lt *liveTerminal, send sendFunc, fromTarget, toTarget *atomic.Int64) sshx.EndReason {
	th := h.th
	connCtx := context.WithoutCancel(ctx)
	end := make(chan sshx.EndReason, 3)
	report := func(r sshx.EndReason) {
		select {
		case end <- r:
		default:
		}
	}
	var active, traffic activeFlag
	go func() {
		buf := make([]byte, terminalChunk)
		for {
			n, err := s.Conn.Read(buf)
			if n > 0 {
				fromTarget.Add(int64(n))
				traffic.set()
				if send(websocket.MessageBinary, buf[:n]) != nil {
					report(sshx.EndClientClosed)
					return
				}
			}
			if err != nil {
				report(sshx.EndRemoteExit)
				return
			}
		}
	}()
	go func() {
		for {
			kind, b, err := conn.Read(connCtx)
			if err != nil {
				report(sshx.EndClientClosed)
				return
			}
			if kind == websocket.MessageText {
				var m struct {
					Type string `json:"type"`
				}
				if len(b) > maxControlMessage || json.Unmarshal(b, &m) != nil || m.Type != "active" {
					report(sshx.EndClientClosed)
					return
				}
				active.set()
				continue
			}
			traffic.set()
			n, err := s.Conn.Write(b)
			toTarget.Add(int64(n))
			if err != nil {
				report(sshx.EndRemoteExit)
				return
			}
		}
	}()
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
	quietSince := th.now()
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
			if traffic.swap() {
				quietSince = th.now()
			} else if th.now().Sub(quietSince) >= vncIdleTimeout {
				return sshx.EndExpired
			}
			if r := h.recheck(ctx, s, live, active.swap()); r != "" {
				return r
			}
		}
	}
}

func (h *remoteHandlers) recheck(ctx context.Context, s *remotex.Session, live liveSession, active bool) sshx.EndReason {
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
	case ls.User.PasswordChangeRequired:
		return sshx.EndSessionEnded
	}
	err = s.Recheck(cctx)
	switch code := remotex.Code(err); {
	case err == nil, ctx.Err() != nil:
		return ""
	case errors.Is(err, sshx.ErrPinRevoked), errors.Is(err, remotex.ErrCertChanged):
		return sshx.EndPinRevoked
	case errors.Is(err, remotex.ErrChanged):
		return sshx.EndAccessRevoked
	case code == "no_stored_password", code == "unverified_path":
		// The assignment or its consent was withdrawn.
		return sshx.EndAccessRevoked
	case code == "forbidden", code == "not_found":
		return sshx.EndAccessRevoked
	case code == "prod_unconfirmed":
		// The host became prod while the screen was open.
		return sshx.EndAccessRevoked
	case code == "sealed":
		return sshx.EndSealed
	}
	h.logger.Error("checking access to a screen", "err", err)
	return sshx.EndError
}
