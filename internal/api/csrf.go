package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
)

// CSRFHeader carries the session's CSRF token on state-changing requests
// (T19).
const CSRFHeader = "X-CSRF-Token"

// csrfLabel is the fixed message the CSRF token is derived over. Changing
// it invalidates every token in use.
const csrfLabel = "lumarack/csrf/v1"

const csrfRejectedMsg = "The request is missing a valid CSRF token. Reload the page and try again."

// csrfToken derives the CSRF token of the session with the raw token
// sessionToken: HMAC-SHA256 keyed with the session token over a fixed label,
// base64url (T1.7c). Nothing is stored. Only the session token's hash is in
// the database (T3), so a database reader cannot compute it, and neither can
// a page that cannot read the HttpOnly cookie. A new session (login, setup,
// password change) gets a new token.
func csrfToken(sessionToken string) string {
	m := hmac.New(sha256.New, []byte(sessionToken))
	_, _ = m.Write([]byte(csrfLabel))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// csrfCheck reports why r does not carry exactly one X-CSRF-Token matching
// sessionToken, or "" when it does. The reason is for the log; the token
// never is.
func csrfCheck(r *http.Request, sessionToken string) string {
	got := r.Header.Values(CSRFHeader)
	switch {
	case len(got) == 0:
		return "missing"
	case len(got) > 1:
		return "repeated"
	}
	if subtle.ConstantTimeCompare([]byte(got[0]), []byte(csrfToken(sessionToken))) != 1 {
		return "mismatch"
	}
	return ""
}

// WebSocket subprotocols. A browser cannot set headers on a WebSocket
// upgrade, so the client offers the session's CSRF token as a second
// subprotocol, csrfProtocolPrefix + token, beside the real one. The server
// answers with the real one only and never echoes the token.
const (
	terminalProtocol   = "lumarack.terminal.v1"
	csrfProtocolPrefix = "lumarack.csrf."
)

// csrfProtocolCheck reports why the upgrade r does not offer exactly one
// CSRF subprotocol matching sessionToken, or "" when it does.
func csrfProtocolCheck(r *http.Request, sessionToken string) string {
	var got []string
	for _, v := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			if tok, ok := strings.CutPrefix(strings.TrimSpace(p), csrfProtocolPrefix); ok {
				got = append(got, tok)
			}
		}
	}
	switch {
	case len(got) == 0:
		return "missing"
	case len(got) > 1:
		return "repeated"
	}
	if subtle.ConstantTimeCompare([]byte(got[0]), []byte(csrfToken(sessionToken))) != 1 {
		return "mismatch"
	}
	return ""
}

// refuseCSRF answers a request without the session's token. The code lets the
// page read its session again and repeat the request once (R0.19): nothing of
// it has been done.
func refuseCSRF(w http.ResponseWriter) {
	writeErrorCode(w, http.StatusForbidden, "csrf", csrfRejectedMsg)
}
