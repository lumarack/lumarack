package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/remotex"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// Remote Desktop inside Lumarack (R0.20A): the certificate a server shows,
// its confirmation, and the relay of the viewer in the page.

// rdpCertJSON is a certificate as the page shows it. The name is the
// server's own and is shown as text.
type rdpCertJSON struct {
	Fingerprint string     `json:"fingerprint"`
	Name        string     `json:"name"`
	NotAfter    time.Time  `json:"notAfter"`
	ConfirmedAt *time.Time `json:"confirmedAt,omitempty"`
}

func rdpCert(c remotex.Cert) rdpCertJSON {
	out := rdpCertJSON{Fingerprint: c.Fingerprint, Name: c.Name, NotAfter: c.NotAfter}
	if !c.At.IsZero() {
		out.ConfirmedAt = &c.At
	}
	return out
}

// rdpCheck reads the server's certificate, before any login is typed.
func (h *remoteHandlers) rdpCheck(w http.ResponseWriter, r *http.Request) {
	if !h.ready(w) {
		return
	}
	var body struct {
		Confirm string `json:"confirm"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Confirm != "" && body.Confirm != envProd {
		writeError(w, http.StatusBadRequest, "Unknown confirmation.")
		return
	}
	req, ok := remoteRequest(w, r, inventory.KindRDP, body.Confirm == envProd)
	if !ok {
		return
	}
	// It dials, as opening a screen does, and counts with those.
	if ok, _ := h.th.opens.take(req.ActorID); !ok {
		w.Header().Set("Retry-After", "60")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"code": "rate",
			"error": "Too many connections opened. Wait and try again."})
		return
	}
	c, err := h.s.CheckRDP(r.Context(), req, rdpHandshakeTimeout)
	if err != nil {
		h.fail(w, "reading an RDP certificate", err)
		return
	}
	state := "new"
	var confirmed *rdpCertJSON
	if c.Confirmed != nil {
		state = "changed"
		if c.Matches() {
			state = "confirmed"
		}
		cert := rdpCert(*c.Confirmed)
		confirmed = &cert
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": c.Path, "state": state, "nla": c.NLA, "seen": rdpCert(c.Seen), "confirmed": confirmed})
}

// rdpConfirm confirms the certificate the admin was shown (T44, T227).
func (h *remoteHandlers) rdpConfirm(w http.ResponseWriter, r *http.Request) {
	if !h.ready(w) {
		return
	}
	ws, host, ep, ok := keyPath(w, r)
	if !ok {
		return
	}
	var body struct {
		Fingerprint string `json:"fingerprint"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if len(body.Fingerprint) != 64 {
		writeError(w, http.StatusBadRequest, "Give the fingerprint of the certificate you checked.")
		return
	}
	if err := h.s.ConfirmRDPCert(r.Context(), actor(r), ws, host, ep, body.Fingerprint); err != nil {
		h.fail(w, "confirming an RDP certificate", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// rdpForget removes the confirmed certificate.
func (h *remoteHandlers) rdpForget(w http.ResponseWriter, r *http.Request) {
	if !h.ready(w) {
		return
	}
	ws, host, ep, ok := keyPath(w, r)
	if !ok {
		return
	}
	if err := h.s.ForgetRDPCert(r.Context(), actor(r), ws, host, ep); err != nil {
		h.fail(w, "forgetting an RDP certificate", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// rdpScreen relays a WebSocket to an RDP server. The viewer's bytes go only
// into a TLS connection to a server that showed the confirmed certificate
// (T227, T230).
func (h *remoteHandlers) rdpScreen(w http.ResponseWriter, r *http.Request, live liveSession) {
	if !h.ready(w) {
		return
	}
	// plain=ok: the page said that the login passes through this process.
	plain, confirmed, ok := queryScreen(r, "plain", "ok")
	if !ok {
		writeError(w, http.StatusBadRequest, "Unknown parameter.")
		return
	}
	req, ok := remoteRequest(w, r, inventory.KindRDP, confirmed)
	if !ok {
		return
	}
	req.PlainLogin = plain
	h.screen(w, r, live, req, maxRDPClientMessage, h.beginRDP)
}

// beginRDP reads the viewer's first message, prepares the server and answers.
func (h *remoteHandlers) beginRDP(ctx context.Context, conn *websocket.Conn, s *remotex.Session, send sendFunc) sshx.EndReason {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rdpHandshakeTimeout)
	kind, request, err := conn.Read(rctx)
	cancel()
	if err != nil || kind != websocket.MessageBinary {
		return sshx.EndClientClosed
	}
	answer, err := s.Secure(ctx, request, rdpHandshakeTimeout)
	if err != nil {
		_, code, msg := remoteRefusal(err)
		if code == "internal" {
			h.logger.Error("preparing Remote Desktop", "err", err)
		}
		h.th.refuseFor(ctx, conn, code, msg, err)
		return sshx.EndReason(code)
	}
	// Inside TLS all the way to the server, whatever the path.
	connected, _ := json.Marshal(vncConnected{Type: "connected", Path: s.Target.Path, Encrypted: true})
	if send(websocket.MessageText, connected) != nil || send(websocket.MessageBinary, answer) != nil {
		return sshx.EndClientClosed
	}
	return ""
}
