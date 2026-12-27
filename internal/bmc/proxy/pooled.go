package proxy

import (
	"context"
	"errors"
	"net/http"

	"github.com/coder/websocket"
)

// Errors an Upstreams or Upstream returns that the proxy answers with its
// own constant page (T4.3). None carries text from the BMC.
var (
	// ErrUpstreamEnded: the shared BMC session behind the upstream ended
	// (logged out, dropped by the BMC, or its credential changed). The
	// proxy session stays; its next request opens a new upstream.
	ErrUpstreamEnded = errors.New("the BMC session ended")
	// ErrBMCLogin: Lumarack could not log in to the BMC, or is waiting
	// before it tries again.
	ErrBMCLogin = errors.New("could not log in to the BMC")
	// ErrBMCFull: the BMC has no free web session.
	ErrBMCFull = errors.New("the BMC has no free session")
	// ErrBMCSessions: the pool holds as many BMC sessions, or logins, as
	// it may.
	ErrBMCSessions = errors.New("too many BMC sessions are open")
)

// Constant texts of the pool's refusals.
const (
	msgBMCEnded    = "The BMC session ended. Reload the page."
	msgBMCReopen   = "The BMC session ended. Opening the panel again…"
	msgBMCSessions = "Too many BMC sessions are open. Try again shortly."
	msgPanelLogout = "You left this BMC panel. Close this tab."
)

// endPanelLogout ends a proxy session whose panel asked to log out.
const endPanelLogout = "panel_logout"

// endBMCSession closes an upstream whose shared BMC session ended.
const endBMCSession = "bmc_session"

// LogoutMatcher is an Upstream that recognises its panel's own logout
// request. The proxy answers such a request itself and ends only that
// user's proxy session, never the BMC session others share (T4.3).
type LogoutMatcher interface {
	LogoutRequest(r *http.Request) bool
}

// SessionRef is an Upstream on a shared BMC session. BMCSession returns
// the session's ID in the pool's audit events, never a BMC cookie.
type SessionRef interface {
	BMCSession() string
}

// WebSocketReleaser is an Upstream that tracks the WebSockets it dialed;
// the relay hands each back when it ends.
type WebSocketReleaser interface {
	ReleaseWebSocket(c *websocket.Conn)
}

// maxBMCSessionRefs bounds the BMC session IDs a proxy session's end
// event lists.
const maxBMCSessionRefs = 8

// noteUpstream records the BMC session an upstream belongs to, for the
// session's end event.
func (ps *session) noteUpstream(up Upstream) {
	ref, ok := up.(SessionRef)
	if !ok {
		return
	}
	id := ref.BMCSession()
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, have := range ps.bmcSessions {
		if have == id {
			return
		}
	}
	if len(ps.bmcSessions) < maxBMCSessionRefs {
		ps.bmcSessions = append(ps.bmcSessions, id)
	}
}

// dropUpstream closes up and forgets it, if it is still the session's
// upstream, after its BMC session ended; the next request opens another.
func (ps *session) dropUpstream(up Upstream) {
	ps.upMu.Lock()
	if ps.up != up {
		ps.upMu.Unlock()
		return
	}
	ps.up = nil
	ps.upMu.Unlock()
	up.Close(endBMCSession)
}

// poolFailed answers a refusal of the session pool and reports whether
// err was one.
func (s *Service) poolFailed(w http.ResponseWriter, r *http.Request, ps *session, err error) bool {
	var f *LoginFailure
	switch {
	case errors.As(err, &f):
		s.loginFailed(w, ps, f)
	case errors.Is(err, ErrUpstreamEnded):
		s.page(w, http.StatusServiceUnavailable, msgBMCEnded, "")
	case errors.Is(err, ErrBMCLogin):
		s.loginFailed(w, ps, &LoginFailure{})
	case errors.Is(err, ErrBMCFull):
		s.loginFailed(w, ps, &LoginFailure{Reason: ReasonFull})
	case errors.Is(err, ErrBMCSessions):
		w.Header().Set("Retry-After", "5")
		s.page(w, http.StatusServiceUnavailable, msgBMCSessions, "")
	default:
		return false
	}
	return true
}

// panelLogout answers the panel's own logout request: it ends only this
// proxy session and never reaches the BMC. It reports whether r was one.
func (s *Service) panelLogout(ctx context.Context, w http.ResponseWriter, r *http.Request, ps *session, up Upstream) bool {
	m, ok := up.(LogoutMatcher)
	if !ok || !m.LogoutRequest(r) {
		return false
	}
	s.end(ctx, ps, endPanelLogout)
	w.Header().Set("Clear-Site-Data", clearStorage)
	s.page(w, http.StatusOK, msgPanelLogout, "")
	return true
}

// lifecycle is an Upstreams with its own background work and shutdown,
// such as the session pool's checks and logouts.
type lifecycle interface {
	Run(ctx context.Context)
	Close(ctx context.Context)
}
