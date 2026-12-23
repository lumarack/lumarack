package api

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/teamclient"
)

// appInfo tells a desktop app what it is talking to, before it has a
// session. It says nothing but the API level.
func appInfo(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"product": "lumarack", "api": teamclient.APILevel})
}

// approveDesktop answers the signed-in user's approval of a desktop app that
// waits on this computer's loopback: where to send the browser, with a code.
func (h *authHandlers) approveDesktop(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Port      int    `json:"port"`
		State     string `json:"state"`
		Challenge string `json:"challenge"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Port < 1024 || req.Port > 65535 || len(req.State) < 16 || len(req.State) > 128 {
		writeError(w, http.StatusBadRequest, "This sign-in request is not complete. Start again from the app.")
		return
	}
	sess, ok := sessionFrom(r.Context())
	live, lok := liveFrom(r.Context())
	if !ok || !lok {
		writeError(w, http.StatusUnauthorized, "Sign in first.")
		return
	}
	code, err := h.auth.IssueDesktopGrant(r.Context(), live.key, sess.User.ID, req.Challenge, clientIP(r))
	switch {
	case errors.Is(err, auth.ErrGrantInvalid):
		writeError(w, http.StatusBadRequest, "This sign-in request is not complete. Start again from the app.")
	case errors.Is(err, auth.ErrGrantBusy):
		writeError(w, http.StatusServiceUnavailable, "Too many sign-ins are waiting. Try again in a minute.")
	case err != nil:
		h.internalError(w, "approving a desktop sign-in", err)
	default:
		// Only ever this computer's loopback, whatever was asked.
		back := url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(req.Port), Path: "/callback",
			RawQuery: url.Values{"code": {code}, "state": {req.State}}.Encode()}
		writeJSON(w, http.StatusOK, map[string]string{"redirect": back.String()})
	}
}

// redeemDesktop gives the app its session for the code and the verifier.
func (h *authHandlers) redeemDesktop(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code     string `json:"code"`
		Verifier string `json:"verifier"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	ip := clientIP(r)
	if ok, wait := h.byIP.take(ip); !ok {
		h.refuse(r.Context(), w, AuthEvent{Action: ActionLogin, IP: ip}, ResultThrottled, wait)
		return
	}
	if len(req.Code) > 128 || len(req.Verifier) < 43 || len(req.Verifier) > 128 {
		writeError(w, http.StatusBadRequest, "The sign-in code is not valid any more.")
		return
	}
	token, sess, err := h.auth.RedeemDesktopGrant(r.Context(), req.Code, req.Verifier, ip)
	switch {
	case errors.Is(err, auth.ErrGrantInvalid):
		writeError(w, http.StatusBadRequest, "The sign-in code is not valid any more.")
	case err != nil:
		h.internalError(w, "signing in a desktop app", err)
	default:
		h.byIP.refund(ip)
		setSessionCookie(w, token)
		writeJSON(w, http.StatusOK, h.sessionBody(r.Context(), sess, csrfToken(token)))
	}
}
