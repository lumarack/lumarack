package api

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/proxy"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/inventory"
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
	// ConsoleHolder and ReleaseConsole show and end an endpoint's console
	// lock (T4.3b2).
	ConsoleHolder(workspaceID, hostID, endpointID string) (proxy.ConsoleHold, bool)
	ReleaseConsole(ctx context.Context, actorID, workspaceID, hostID, endpointID string) error
	// LoginState is how the last automatic login to an endpoint went.
	LoginState(workspaceID, hostID, endpointID string) (proxy.LoginState, bool)
}

const (
	ticketsPerUser = 30
	ticketWindow   = time.Minute

	msgProxyOff       = "The BMC proxy is not configured. Set bmc.domain on the server."
	msgTicketLimit    = "Too many BMC panels opened. Wait and try again."
	msgPinUnconfirmed = "The BMC's certificate is not confirmed yet. Fetch it and ask an admin to confirm it."
	msgPinChanged     = "The BMC's certificate changed. An admin must check and confirm the new certificate."
	msgConsoleFree    = "The console is not in use."
)

// bmcTicketHandlers issues BMC proxy tickets and shows and releases the
// console lock.
type bmcTicketHandlers struct {
	proxy   BMCProxy // nil: the proxy is off
	auth    Auth
	inv     Inventory // nil answers 500 on the console routes (tests)
	members Members   // nil: no usernames
	logger  *slog.Logger
	perUser *limiter
	// open, in desktop mode, opens the redeem URL in the default browser
	// instead of answering it to the page (T8.D2 Decision 3).
	open func(url string) error
	// audit receives bmc.direct events. openBMC, in desktop mode, opens a
	// card's own address in the default browser (T218).
	audit   AuditLog
	desktop bool
	openBMC func(url string) error
}

func newBMCTicketHandlers(p BMCProxy, a Auth, inv Inventory, members Members, logger *slog.Logger,
	now func() time.Time) *bmcTicketHandlers {
	return &bmcTicketHandlers{proxy: p, auth: a, inv: inv, members: members, logger: logger,
		perUser: newLimiter(ticketsPerUser, ticketWindow, limiterKeys, now)}
}

func (h *bmcTicketHandlers) register(rt *router) {
	rt.handle("POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/bmc-ticket",
		workspace(rbac.PermConnect).scopedHost("host"), h.issue)
	rt.handle("POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/bmc-direct",
		workspace(rbac.PermConnect).scopedHost("host"), h.direct)
	rt.handle("GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/bmc-login",
		workspace(rbac.PermConnect).scopedHost("host"), h.loginState)
	// Members with connect see who holds the console; admins release it,
	// which ends a colleague's console (T4.3b2, Decision 10).
	rt.handle("GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/console",
		workspace(rbac.PermConnect).scopedHost("host"), h.console)
	rt.handle("DELETE /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/console",
		workspace(rbac.PermManageWorkspace), h.releaseConsole)
}

// consoleJSON is an endpoint's console lock. Holder is the holder's
// username, or null for a former member; Since is when they took it.
type consoleJSON struct {
	InUse  bool       `json:"inUse"`
	ByYou  bool       `json:"byYou"`
	Holder *string    `json:"holder"`
	Since  *time.Time `json:"since"`
}

// consoleEndpoint reads the path and checks that the endpoint is one of
// the host's in the workspace, answering 404 otherwise (T12). The proxy
// checks the hold names the same workspace and host.
func (h *bmcTicketHandlers) consoleEndpoint(w http.ResponseWriter, r *http.Request) (ws, hostID, endpointID string, ok bool) {
	if h.proxy == nil {
		writeError(w, http.StatusServiceUnavailable, msgProxyOff)
		return "", "", "", false
	}
	ws, hostID, e, ok := h.endpoint(w, r)
	return ws, hostID, e.ID, ok
}

// endpoint is the endpoint the path names, one of the host's in the
// workspace, or a 404 (T12).
func (h *bmcTicketHandlers) endpoint(w http.ResponseWriter, r *http.Request) (ws, hostID string, e inventory.Endpoint, ok bool) {
	ws, hostID, endpointID, ok := keyPath(w, r)
	if !ok {
		return "", "", e, false
	}
	if h.inv == nil {
		h.internalError(w, "reading endpoints", errors.New("no inventory"))
		return "", "", e, false
	}
	eps, err := h.inv.Endpoints(r.Context(), ws, hostID)
	switch {
	case errors.Is(err, inventory.ErrNotFound):
		writeError(w, http.StatusNotFound, msgNoHost)
		return "", "", e, false
	case err != nil:
		h.internalError(w, "reading endpoints", err)
		return "", "", e, false
	}
	for _, e := range eps {
		if e.ID == endpointID {
			return ws, hostID, e, true
		}
	}
	writeError(w, http.StatusNotFound, msgNoHost)
	return "", "", e, false
}

// direct opens the card's own address, past Lumarack: in desktop mode in the
// default browser, else by answering the address to the page. It is built
// from the stored endpoint only, and written down before it is given (T218).
func (h *bmcTicketHandlers) direct(w http.ResponseWriter, r *http.Request) {
	ws, hostID, e, ok := h.endpoint(w, r)
	if !ok {
		return
	}
	if e.Kind != "bmc" && e.Kind != "https" {
		writeError(w, http.StatusNotFound, msgNoHost)
		return
	}
	if h.desktop && h.openBMC == nil {
		writeError(w, http.StatusServiceUnavailable, "No web browser can be opened from here.")
		return
	}
	sess, _ := sessionFrom(r.Context())
	if ok, wait := h.perUser.take(sess.User.ID); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		writeError(w, http.StatusTooManyRequests, msgTicketLimit)
		return
	}
	u, err := proxy.DirectURL(r.Context(), h.audit, sess.User.ID, ws, hostID, e.ID, e.Address, e.Port)
	if err != nil {
		h.internalError(w, "opening a BMC directly", err)
		return
	}
	if !h.desktop {
		writeJSON(w, http.StatusOK, ticketJSON{URL: u})
		return
	}
	if err := h.openBMC(u); err != nil {
		h.logger.Error("opening a BMC in the browser", "err", err)
		writeError(w, http.StatusBadGateway, "The address could not be opened in your web browser.")
		return
	}
	writeJSON(w, http.StatusOK, openedJSON{Opened: true})
}

// loginStateJSON is how the last automatic login went. Reason is a constant
// code, "" after one that worked; Known is false when there was none.
type loginStateJSON struct {
	Known  bool       `json:"known"`
	Reason string     `json:"reason"`
	At     *time.Time `json:"at"`
	Until  *time.Time `json:"until"`
}

func (h *bmcTicketHandlers) loginState(w http.ResponseWriter, r *http.Request) {
	ws, hostID, endpointID, ok := h.consoleEndpoint(w, r)
	if !ok {
		return
	}
	st, known := h.proxy.LoginState(ws, hostID, endpointID)
	writeJSON(w, http.StatusOK, loginStateJSON{Known: known, Reason: st.Reason, At: timeOrNil(st.At), Until: timeOrNil(st.Until)})
}

// console answers who holds the endpoint's console. Every caller has
// connect, so the holder's username is shown; the proxy's own pages never
// name anyone (T4.3b, Question 1).
func (h *bmcTicketHandlers) console(w http.ResponseWriter, r *http.Request) {
	ws, hostID, endpointID, ok := h.consoleEndpoint(w, r)
	if !ok {
		return
	}
	hold, held := h.proxy.ConsoleHolder(ws, hostID, endpointID)
	if !held {
		writeJSON(w, http.StatusOK, consoleJSON{})
		return
	}
	out := consoleJSON{InUse: true, ByYou: hold.UserID == actor(r), Since: &hold.Since}
	if h.members != nil {
		ms, err := h.members.Members(r.Context(), ws)
		if err != nil {
			h.internalError(w, "reading member names", err)
			return
		}
		for _, m := range ms {
			if m.UserID == hold.UserID {
				name := m.Username
				out.Holder = &name
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// releaseConsole ends the endpoint's console hold for an admin; the proxy
// audits it as bmc.console.release.
func (h *bmcTicketHandlers) releaseConsole(w http.ResponseWriter, r *http.Request) {
	ws, hostID, endpointID, ok := h.consoleEndpoint(w, r)
	if !ok {
		return
	}
	err := h.proxy.ReleaseConsole(r.Context(), actor(r), ws, hostID, endpointID)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, proxy.ErrConsoleNotHeld):
		writeError(w, http.StatusConflict, msgConsoleFree)
	default:
		h.internalError(w, "releasing BMC console", err)
	}
}

func (h *bmcTicketHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}

type ticketJSON struct {
	URL string `json:"url"`
}

// openedJSON answers a desktop panel request: the panel opened in the
// default browser, and page script never holds the ticket.
type openedJSON struct {
	Opened bool `json:"opened"`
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
	case err == nil && h.open != nil:
		h.openPanel(w, url)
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

// openPanel opens the redeem URL proxy.Issue built in the default
// browser. It opens only a URL on a proxy host, so nothing the page sends
// can make the shell open another address.
func (h *bmcTicketHandlers) openPanel(w http.ResponseWriter, raw string) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || !isProxyHost(h.proxy, u.Host) {
		h.logger.Error("opening BMC panel", "err", "the proxy built an unexpected URL")
		writeError(w, http.StatusInternalServerError, "Something went wrong. Try again.")
		return
	}
	if err := h.open(raw); err != nil {
		h.logger.Error("opening BMC panel in the browser", "err", err)
		writeError(w, http.StatusBadGateway, "The panel could not be opened in your web browser.")
		return
	}
	writeJSON(w, http.StatusOK, openedJSON{Opened: true})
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
		// A cross-site upgrade is the desktop's terminal socket on
		// ws://127.0.0.1, let in only after its ticket was redeemed.
		if len(r.URL.Path) >= 5 && r.URL.Path[:5] == "/api/" && !ticketedUpgrade(r) {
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
