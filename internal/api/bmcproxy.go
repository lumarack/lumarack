package api

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/proxy"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// BMCProxy is what the HTTP layer needs from the BMC proxy (T4.2).
type BMCProxy interface {
	http.Handler
	// EndpointOf reports whether host is a proxy host.
	EndpointOf(host string) (string, bool)
	// Covers reports whether a TLS server name gets the BMC certificate.
	Covers(serverName string) bool
	Issue(ctx context.Context, req proxy.TicketRequest) (string, error)
	EndAppSession(ctx context.Context, appRef string)
	Run(ctx context.Context)
	Close(ctx context.Context)
	// Wait waits, until ctx ends, for the WebSocket relays to write their
	// end events; Shutdown does not wait for hijacked connections.
	Wait(ctx context.Context)
}

const (
	ticketsPerUser = 30
	ticketWindow   = time.Minute

	msgProxyOff       = "The BMC proxy is not configured. Set bmc.domain on the server."
	msgTicketLimit    = "Too many BMC panels opened. Wait and try again."
	msgPinUnconfirmed = "The BMC's certificate is not confirmed yet. Fetch it and ask an admin to confirm it."
	msgPinChanged     = "The BMC's certificate changed. An admin must check and confirm the new certificate."
)

// bmcTicketHandlers issues BMC proxy tickets.
type bmcTicketHandlers struct {
	proxy   BMCProxy // nil: the proxy is off
	auth    Auth
	logger  *slog.Logger
	perUser *limiter
}

func newBMCTicketHandlers(p BMCProxy, a Auth, logger *slog.Logger, now func() time.Time) *bmcTicketHandlers {
	return &bmcTicketHandlers{proxy: p, auth: a, logger: logger,
		perUser: newLimiter(ticketsPerUser, ticketWindow, limiterKeys, now)}
}

func (h *bmcTicketHandlers) register(rt *router) {
	rt.handle("POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/bmc-ticket",
		workspace(rbac.PermConnect), h.issue)
}

type ticketJSON struct {
	URL string `json:"url"`
}

// issue answers the URL that opens the endpoint's panel on its own host.
// The proxy checks connect, the vault and the pin again (T4.2).
func (h *bmcTicketHandlers) issue(w http.ResponseWriter, r *http.Request) {
	if h.proxy == nil {
		writeError(w, http.StatusServiceUnavailable, msgProxyOff)
		return
	}
	ws, hostID, endpointID, ok := keyPath(w, r)
	if !ok {
		return
	}
	sess, _ := sessionFrom(r.Context())
	live, _ := liveFrom(r.Context())
	if ok, wait := h.perUser.take(sess.User.ID); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		writeError(w, http.StatusTooManyRequests, msgTicketLimit)
		return
	}
	url, err := h.proxy.Issue(r.Context(), proxy.TicketRequest{UserID: sess.User.ID, AppRef: live.key,
		WorkspaceID: ws, HostID: hostID, EndpointID: endpointID, Check: sessionCheck(live)})
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, ticketJSON{URL: url})
	case errors.Is(err, tlslegacy.ErrNotFound), errors.Is(err, rbac.ErrNotMember):
		writeError(w, http.StatusNotFound, msgNoHost)
	case errors.Is(err, rbac.ErrForbidden):
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
	case errors.Is(err, vault.ErrSealed):
		writeError(w, http.StatusServiceUnavailable, "The vault is sealed.")
	case errors.Is(err, tlslegacy.ErrPinUnconfirmed):
		writeError(w, http.StatusConflict, msgPinUnconfirmed)
	case errors.Is(err, tlslegacy.ErrPinChanged):
		writeError(w, http.StatusConflict, msgPinChanged)
	case errors.Is(err, proxy.ErrTooManyTickets):
		w.Header().Set("Retry-After", strconv.Itoa(int(proxy.TicketTTL.Seconds())))
		writeError(w, http.StatusTooManyRequests, msgTicketLimit)
	default:
		h.logger.Error("issuing BMC ticket", "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
	}
}

// sessionCheck checks the app session behind a ticket. Only panel
// navigations mark it active: proxied pages poll on their own and must not
// keep it alive.
func sessionCheck(live liveSession) proxy.SessionCheck {
	return func(ctx context.Context, active bool) (string, error) {
		s, err := live.check(ctx, active)
		switch {
		case errors.Is(err, auth.ErrSessionInvalid):
			return "", proxy.ErrSessionEnded
		case err != nil:
			return "", err
		case s.User.PasswordChangeRequired:
			return "", proxy.ErrPasswordChange
		}
		return s.User.ID, nil
	}
}

// hostDispatch routes by Host before anything else (T22, T25): the app's
// allowed hosts go to app, the BMC proxy hosts to bmc, and any other Host
// gets 421. The two sides share no handler, so BMC content is never served
// on the app's origin and the app never on a BMC origin.
func hostDispatch(o origins, p BMCProxy, app, bmc http.Handler) http.Handler {
	misdirected := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusMisdirectedRequest, "This server does not answer for that host name. Add it to --allowed-hosts.")
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case o.allowedHost(r.Host):
			app.ServeHTTP(w, r)
		case p != nil && isProxyHost(p, r.Host):
			bmc.ServeHTTP(w, r)
		default:
			misdirected.ServeHTTP(w, r)
		}
	})
}

func isProxyHost(p BMCProxy, host string) bool {
	_, ok := p.EndpointOf(host)
	return ok
}

// fetchSiteGuard refuses /api/ requests that a browser marks as coming
// from another site or a sibling subdomain, before the session is touched
// (T25, G6). A BMC panel's origin is same-site with the app, so its
// requests would carry the SameSite=Strict session cookie. Requests
// without the header (non-browser clients) pass.
func fetchSiteGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Path) >= 5 && r.URL.Path[:5] == "/api/" {
			for _, v := range r.Header.Values("Sec-Fetch-Site") {
				if v != "same-origin" && v != "none" {
					writeError(w, http.StatusForbidden, "The request did not come from this site.")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}
