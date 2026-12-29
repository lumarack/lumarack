package proxy

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"strings"
)

const (
	// redeemPath redeems a ticket. The /.lumarack/ prefix is reserved on
	// proxy hosts.
	redeemPath = "/.lumarack/open"
	// CookieName is the proxy session cookie: host-only (the __Host-
	// prefix forbids Domain), so it belongs to one endpoint's host and no
	// other host can set or overwrite it (T27).
	CookieName = "__Host-lumarack_bmc"

	// pageCSP is for the proxy's own pages. It has no sandbox: a sandboxed
	// page has an opaque origin, and its meta refresh would reach the
	// panel as a cross-site request.
	pageCSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)

// Constant page texts: none quotes a ticket, a URL or the device.
const (
	msgOpenFromApp  = "Open this BMC panel from Lumarack."
	msgTicketUsed   = "This link expired or was already used. Open the panel again from Lumarack."
	msgNotAllowed   = "You can no longer open this panel. Open it again from Lumarack."
	msgSealed       = "The vault is sealed. Ask an admin to unseal it, then open the panel again from Lumarack."
	msgPin          = "The BMC's certificate is not confirmed or has changed. Check it in Lumarack."
	msgTooMany      = "Too many open BMC panels. Close some and open the panel again from Lumarack."
	msgServerError  = "Something went wrong on the server. Check the server log."
	msgConnected    = "Connected. Opening the panel…"
	msgBadNavigate  = "Open this link from Lumarack, not from another page."
	msgMethod       = "Method not allowed."
	reasonUnknown   = "unknown"
	reasonWrongHost = "wrong_host"
	reasonPurpose   = "purpose"
	reasonLimit     = "limit"
	reasonOtherUser = "other_user"
	msgOtherUser    = "This browser has this panel open for another Lumarack user. Close it there first."
	msgTooManyOpens = "Too many attempts to open a panel. Wait a minute and try again."
)

// ServeHTTP serves a proxy host. The caller routes only hosts that
// EndpointOf accepts here (T22); the check is repeated.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	endpoint, ok := s.EndpointOf(r.Host)
	if !ok {
		s.page(w, http.StatusMisdirectedRequest, msgOpenFromApp, "")
		return
	}
	if r.URL.Path == redeemPath {
		s.redeem(w, r, endpoint)
		return
	}
	if action, ok := strings.CutPrefix(r.URL.Path, actionPrefix); ok && loginActions[action] {
		s.loginAction(w, r, endpoint, action)
		return
	}
	// An upgrade has its own checks, also before any session (T4.2c).
	if len(r.Header.Values("Upgrade")) > 0 {
		s.upgrade(w, r, endpoint)
		return
	}
	// A refused request never touches a session: with SameSite=Strict a
	// sibling BMC host's requests carry this host's cookie too.
	if !s.precheck(w, r, endpoint) {
		return
	}
	ps := s.current(r, endpoint)
	if ps == nil {
		if navigation(r) {
			clearPanel(w)
		}
		s.page(w, http.StatusForbidden, msgOpenFromApp, "")
		return
	}
	if navigation(r) && !s.stillAllowed(w, r, ps) {
		return
	}
	if r.URL.Path == shimPath { // only by GET, says precheck
		s.shim(w, ps)
		return
	}
	s.forward(w, r, ps)
}

// stillAllowed checks the app session behind a page navigation again, and
// answers it when that is over. The navigation counts as activity on the app
// session; polling does not (T4.2 Question 1).
func (s *Service) stillAllowed(w http.ResponseWriter, r *http.Request, ps *session) bool {
	cctx, cancel := context.WithTimeout(r.Context(), checkTimeout)
	// Only a navigation the user started counts as activity; a page
	// that refreshes itself must not keep the app session alive.
	uid, err := ps.check(cctx, oneOf(r.Header, "Sec-Fetch-User", "?1"))
	cancel()
	reason := sessionReason(err)
	if reason == "" && uid != ps.userID {
		reason = endSessionEnded
	}
	switch reason {
	case "":
		return true
	case endError:
		s.cfg.Logger.Error("checking app session of BMC proxy session", "session", ps.id, "err", err)
		s.page(w, http.StatusInternalServerError, msgServerError, "")
		return false
	}
	s.end(r.Context(), ps, reason)
	clearPanel(w)
	s.page(w, http.StatusForbidden, msgNotAllowed, "")
	return false
}

// current returns the request's proxy session if it is bound to endpoint
// and within its limits. A session for another endpoint is never used and
// answers like no session, so endpoint IDs cannot be probed (T12, T27).
func (s *Service) current(r *http.Request, endpoint string) *session {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return nil
	}
	ps := s.sessions.get(c.Value)
	if ps == nil || ps.endpoint != endpoint {
		return nil
	}
	now := s.cfg.Now()
	if reason := ps.expiry(now); reason != "" {
		s.end(r.Context(), ps, reason)
		return nil
	}
	if !ps.touch(now) {
		return nil
	}
	return ps
}

// redeem exchanges a ticket for a proxy session on its endpoint's host.
func (s *Service) redeem(w http.ResponseWriter, r *http.Request, endpoint string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		s.page(w, http.StatusMethodNotAllowed, msgMethod, "")
		return
	}
	// A top-level navigation from the app (same-site) or typed (none);
	// anything else never touches the ticket.
	if !oneOf(r.Header, "Sec-Fetch-Mode", "navigate") || !oneOf(r.Header, "Sec-Fetch-Dest", "document") ||
		(!oneOf(r.Header, "Sec-Fetch-Site", "same-site") && !oneOf(r.Header, "Sec-Fetch-Site", "none")) {
		s.page(w, http.StatusForbidden, msgBadNavigate, "")
		return
	}
	ctx := r.Context()
	ip := s.cfg.ClientIP(r)
	// Redemption needs no login, so it is limited per client address
	// before a ticket is looked up or a refusal is audited (G4).
	if !s.redeems.take(ip) {
		w.Header().Set("Retry-After", "60")
		s.page(w, http.StatusTooManyRequests, msgTooManyOpens, "")
		return
	}
	values := r.URL.Query()["ticket"]
	var t *ticket
	if len(values) == 1 {
		t = s.tickets.take(values[0])
	}
	switch {
	case t == nil:
		s.refuse(ctx, w, nil, endpoint, ip, reasonUnknown)
		return
	case !s.cfg.Now().Before(t.expires):
		s.refuse(ctx, w, t, endpoint, ip, endExpired)
		return
	case t.endpoint != endpoint:
		s.refuse(ctx, w, t, endpoint, ip, reasonWrongHost)
		return
	case t.purpose != purposePanel:
		s.refuse(ctx, w, t, endpoint, ip, reasonPurpose)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	uid, err := t.check(cctx, false)
	reason := sessionReason(err)
	if reason == "" && uid != t.userID {
		reason = endSessionEnded
	}
	if reason == endError {
		s.cfg.Logger.Error("checking app session for BMC ticket", "err", err)
		s.failed(ctx, w, t, endpoint, ip)
		return
	}
	if reason != "" {
		s.refuse(ctx, w, t, endpoint, ip, reason)
		return
	}
	ready, err := s.cfg.Pins.Ready(cctx, t.userID, t.workspaceID, t.hostID, t.endpoint)
	if reason := readyReason(err); reason != "" {
		if reason == endError {
			s.cfg.Logger.Error("checking BMC endpoint for ticket", "err", err)
			s.failed(ctx, w, t, endpoint, ip)
			return
		}
		s.refuse(ctx, w, t, endpoint, ip, reason)
		return
	}

	// A browser's panel for this endpoint belongs to one user: a ticket
	// of another user planted in it (a link from a sibling subdomain or a
	// mail) neither replaces nor ends it (T27).
	var old *session
	if c, err := r.Cookie(CookieName); err == nil {
		if old = s.sessions.get(c.Value); old != nil && old.endpoint != endpoint {
			old = nil
		}
		if old != nil && old.userID != t.userID {
			s.refuse(ctx, w, t, endpoint, ip, reasonOtherUser)
			return
		}
	}

	now := s.cfg.Now()
	ps := &session{userID: t.userID, appRef: t.appRef, workspaceID: t.workspaceID, hostID: t.hostID,
		endpoint: t.endpoint, check: t.check, ready: ready, created: now, lastUsed: now}
	// The session is reserved but hidden from rechecks, logout and lookups
	// until its start event is written (G4).
	value, err := s.sessions.add(ps)
	if errors.Is(err, errTooManySessions) {
		s.refuse(ctx, w, t, endpoint, ip, reasonLimit)
		return
	}
	if err != nil {
		s.cfg.Logger.Error("creating BMC proxy session", "err", err)
		s.failed(ctx, w, t, endpoint, ip)
		return
	}
	if err := s.auditStart(ctx, ps, ip); err != nil {
		s.sessions.remove(ps, endError)
		s.cfg.Logger.Error("writing BMC proxy start event", "err", err)
		s.page(w, http.StatusInternalServerError, msgServerError, "")
		return
	}
	// A logout or shutdown that ran while the session was hidden ends it
	// now, before the browser gets a cookie.
	if reason := s.sessions.publish(ps); reason != "" {
		s.end(ctx, ps, reason)
		s.page(w, http.StatusForbidden, msgNotAllowed, "")
		return
	}
	if old != nil {
		s.end(ctx, old, endReplaced)
	}
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: value, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode})
	// What an earlier panel stored, such as the token of a login by hand.
	clearPanel(w)
	// A meta refresh from this page makes the first panel request
	// same-origin, which a redirect chain from the app would not.
	s.page(w, http.StatusOK, msgConnected, "/")
}

// failed answers a redemption that failed on the server, after using up
// its ticket, and audits it.
func (s *Service) failed(ctx context.Context, w http.ResponseWriter, t *ticket, endpoint, ip string) {
	s.auditRefusal(ctx, t, endpoint, ip, endError)
	s.page(w, http.StatusInternalServerError, msgServerError, "")
}

// refuse answers a refused redemption and audits it.
func (s *Service) refuse(ctx context.Context, w http.ResponseWriter, t *ticket, endpoint, ip, reason string) {
	s.auditRefusal(ctx, t, endpoint, ip, reason)
	status, msg := http.StatusForbidden, msgTicketUsed
	switch reason {
	case endForbidden, endPasswordChange, endSessionEnded, endEndpoint:
		msg = msgNotAllowed
	case endSealed:
		status, msg = http.StatusServiceUnavailable, msgSealed
	case endPin:
		status, msg = http.StatusConflict, msgPin
	case reasonLimit:
		status, msg = http.StatusTooManyRequests, msgTooMany
	case reasonOtherUser:
		status, msg = http.StatusConflict, msgOtherUser
	}
	s.page(w, status, msg, "")
}

// oneOf reports whether h has exactly one name header equal to value.
func oneOf(h http.Header, name, value string) bool {
	v := h.Values(name)
	return len(v) == 1 && v[0] == value
}

var pageTemplate = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
{{if .Refresh}}<meta http-equiv="refresh" content="0;url={{.Refresh}}">{{end}}<title>Lumarack BMC panel</title></head>
<body><p>{{.Message}}</p>{{if .Refresh}}<p><a href="{{.Refresh}}">Continue</a></p>{{end}}</body></html>
`))

// page writes one of the proxy's own pages with its security headers
// (T23, G6). refresh, when set, is a same-origin path to move on to.
func (s *Service) page(w http.ResponseWriter, status int, msg, refresh string) {
	ownHeaders(w.Header())
	w.WriteHeader(status)
	_ = pageTemplate.Execute(w, struct{ Message, Refresh string }{msg, refresh})
}

// ownHeaders are the security headers of the proxy's own pages.
func ownHeaders(h http.Header) {
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", pageCSP)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
}
