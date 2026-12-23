package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// The desktop's loopback listener (T8.D2 Decision 1). The WebView reaches
// it only for WebSocket upgrades to ws://wails.localhost/, which a
// host-resolver rule maps to 127.0.0.1:<port>; HTTP requests to
// wails.localhost stay in process. The default browser reaches it for the
// BMC proxy hosts (Decision 3).
const (
	// socketTicketProtocol prefixes the socket ticket in
	// Sec-WebSocket-Protocol. A browser cannot set headers on an upgrade,
	// and a subprotocol never lands in a URL, a log or a Referer.
	socketTicketProtocol = "lumarack.desktop."
	// socketTicketTTL is how long a socket ticket can be redeemed.
	socketTicketTTL = 30 * time.Second
	// maxSocketTickets bounds the outstanding tickets.
	maxSocketTickets = 32
	// socketTicketBytes is a ticket's random length.
	socketTicketBytes = 32
)

// socketBinding is what a socket ticket is bound to when it is issued: the
// app session, the exact upgrade path and the exact Origin of the page that
// asked (T91). A ticket used for anything else is refused.
type socketBinding struct {
	ref, path, origin string
}

type pendingTicket struct {
	socketBinding
	exp time.Time
}

// socketTickets are single-use tickets for WebSocket upgrades on the
// loopback listener. Only each ticket's SHA-256 is kept; the first
// redemption uses it up, refused or not.
type socketTickets struct {
	mu      sync.Mutex
	now     func() time.Time
	pending map[[sha256.Size]byte]pendingTicket
}

func newSocketTickets(now func() time.Time) *socketTickets {
	return &socketTickets{now: now, pending: map[[sha256.Size]byte]pendingTicket{}}
}

// clear drops every outstanding ticket (lock and logout).
func (t *socketTickets) clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	clear(t.pending)
}

// issue returns a new ticket bound to b, or "" when maxSocketTickets are
// outstanding.
func (t *socketTickets) issue(b socketBinding) string {
	var raw [socketTicketBytes]byte
	_, _ = rand.Read(raw[:]) // never fails (crypto/rand)
	v := base64.RawURLEncoding.EncodeToString(raw[:])
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	for k, p := range t.pending {
		if !now.Before(p.exp) {
			delete(t.pending, k)
		}
	}
	if len(t.pending) >= maxSocketTickets {
		return ""
	}
	t.pending[sha256.Sum256([]byte(v))] = pendingTicket{socketBinding: b, exp: now.Add(socketTicketTTL)}
	return v
}

// redeem uses up the ticket v. It reports the session ref the ticket was
// issued to, and whether the ticket was valid and bound to this path and
// Origin. The caller checks the ref against the session that upgrades.
func (t *socketTickets) redeem(v, path, origin string) (ref string, ok bool) {
	if len(v) != base64.RawURLEncoding.EncodedLen(socketTicketBytes) {
		return "", false
	}
	k := sha256.Sum256([]byte(v))
	t.mu.Lock()
	defer t.mu.Unlock()
	p, found := t.pending[k]
	delete(t.pending, k)
	if !found || !t.now().Before(p.exp) || p.path != path || p.origin != origin || origin == "" {
		return "", false
	}
	return p.ref, true
}

// takeSocketTicket removes the ticket subprotocol from r and returns it.
// It reports false unless exactly one is offered.
func takeSocketTicket(r *http.Request) (string, bool) {
	var ticket string
	var keep []string
	n := 0
	for _, v := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			p = strings.TrimSpace(p)
			if t, ok := strings.CutPrefix(p, socketTicketProtocol); ok {
				ticket = t
				n++
				continue
			}
			if p != "" {
				keep = append(keep, p)
			}
		}
	}
	r.Header.Del("Sec-WebSocket-Protocol")
	if len(keep) > 0 {
		r.Header.Set("Sec-WebSocket-Protocol", strings.Join(keep, ", "))
	}
	return ticket, n == 1
}

type socketTicketJSON struct {
	Ticket string `json:"ticket"`
	// Base is where to open the socket on macOS and Linux
	// ("ws://127.0.0.1:<port>"); empty on Windows, where the page's own
	// host is mapped to the listener.
	Base string `json:"base,omitempty"`
}

// socketTicketBody asks for a ticket for one upgrade path.
type socketTicketBody struct {
	Path string `json:"path"`
}

// socketTicket issues a ticket for one WebSocket upgrade on the loopback
// listener, bound to this session, the path in the body (a declared
// WebSocket route) and the Origin of this request, which the Origin guard
// has already checked. The route is in process only, behind the session,
// the exact Origin and the CSRF token.
func (h *desktopHandlers) socketTicket(w http.ResponseWriter, r *http.Request) {
	var body socketTicketBody
	if !decodeJSON(w, r, &body) {
		return
	}
	// A team window opens sockets on its own server only.
	if id := teamWindowFrom(r.Context()); id != "" && !strings.HasPrefix(body.Path, "/api/desktop/team/"+id+"/socket/") {
		writeError(w, http.StatusForbidden, "This window works with a team server only.")
		return
	}
	probe := r.Clone(r.Context())
	probe.Method, probe.URL = http.MethodGet, &url.URL{Path: body.Path}
	if !strings.HasPrefix(body.Path, "/api/") || h.isWebSocketRoute == nil || !h.isWebSocketRoute(probe) {
		writeError(w, http.StatusBadRequest, "That is not a WebSocket route.")
		return
	}
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Log in to continue.")
		return
	}
	v := h.tickets.issue(socketBinding{ref: sessionRef(c.Value), path: body.Path, origin: r.Header.Get("Origin")})
	if v == "" {
		w.Header().Set("Retry-After", "30")
		writeError(w, http.StatusTooManyRequests, "Too many connections are being opened. Wait and try again.")
		return
	}
	out := socketTicketJSON{Ticket: v}
	if h.direct != nil {
		// Empty only before Serve has run: there is nowhere to connect yet.
		if out.Base = h.direct(); out.Base == "" {
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "Lumarack is starting. Try again.")
			return
		}
	}
	writeJSON(w, http.StatusOK, out)
}

type ticketRefKey struct{}
type ticketedKey struct{}

// ticketedUpgrade reports whether the loopback listener accepted this
// request's socket ticket, which is what lets a cross-site upgrade past
// fetchSiteGuard.
func ticketedUpgrade(r *http.Request) bool {
	_, ok := r.Context().Value(ticketedKey{}).(struct{})
	return ok
}

// ticketRefFrom is the session ref the redeemed ticket was issued to.
func ticketRefFrom(r *http.Request) (string, bool) {
	ref, ok := r.Context().Value(ticketRefKey{}).(string)
	return ref, ok
}

// loopbackAppHost reports whether host is the loopback listener addressed
// as 127.0.0.1:<its port>, the macOS and Linux app side (WebKit cannot map
// a name to it). Any other name, including one that resolves to 127.0.0.1
// (DNS rebinding), is not.
func loopbackAppHost(r *http.Request) bool {
	la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return false
	}
	ta, ok := la.(*net.TCPAddr)
	return ok && ta.IP.Equal(net.IPv4(127, 0, 0, 1)) && r.Host == ta.String()
}

// loopbackHandler is the loopback listener's handler (T8.D2 Decision 1).
// Host decides first, exactly (T22): the app side (DesktopHost on Windows,
// 127.0.0.1:<port> with direct sockets) answers only a WebSocket upgrade
// on a declared WebSocket route carrying a valid socket ticket bound to
// this path and the exact app Origin, and then runs the same chain as in
// process (local session, which must be the ticket's, Origin, CSRF,
// rbac.Authorize, audit); a BMC proxy host goes to the proxy; anything
// else answers 421. The default browser of the same user passes the peer
// check, so the ticket and Origin are what keep it out (T91).
func loopbackHandler(app http.Handler, isWebSocketRoute func(*http.Request) bool, tickets *socketTickets, p BMCProxy,
	bmc http.Handler, direct bool) http.Handler {
	answer := func(w http.ResponseWriter, r *http.Request, code int, msg string) {
		securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeError(w, code, msg)
		})).ServeHTTP(w, r)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		appSide := r.Host == DesktopHost
		if direct {
			appSide = loopbackAppHost(r)
		}
		switch {
		case appSide:
			if !isWebSocketUpgrade(r) || !isWebSocketRoute(r) {
				answer(w, r, http.StatusNotFound, "Not found.")
				return
			}
			v, ok := takeSocketTicket(r)
			origins := r.Header.Values("Origin")
			if !ok || len(origins) != 1 {
				answer(w, r, http.StatusForbidden, "The connection was not authorized. Try again.")
				return
			}
			ref, ok := tickets.redeem(v, r.URL.Path, origins[0])
			if !ok {
				answer(w, r, http.StatusForbidden, "The connection was not authorized. Try again.")
				return
			}
			ctx := context.WithValue(r.Context(), ticketRefKey{}, ref)
			ctx = context.WithValue(ctx, ticketedKey{}, struct{}{})
			app.ServeHTTP(w, r.WithContext(ctx))
		case p != nil && isProxyHost(p, r.Host):
			bmc.ServeHTTP(w, r)
		default:
			answer(w, r, http.StatusMisdirectedRequest, "This listener does not answer for that host name.")
		}
	})
}

// wsAcceptOptions are the options of every terminal upgrade: compression
// off, and the given subprotocols. The library refuses an Origin whose host
// differs from the request's Host, which is every upgrade a ticket let in
// on ws://127.0.0.1 from the app's origin; the route has already compared
// the Origin with the one allowed origin, so for a ticketed upgrade that
// exact Origin host is allowed here and nothing else.
func wsAcceptOptions(r *http.Request, subprotocols []string) *websocket.AcceptOptions {
	o := &websocket.AcceptOptions{Subprotocols: subprotocols, CompressionMode: websocket.CompressionDisabled}
	if ticketedUpgrade(r) {
		if u, err := url.Parse(r.Header.Get("Origin")); err == nil && u.Host != "" && !strings.ContainsAny(u.Host, "*?[\\") {
			o.OriginPatterns = []string{u.Host}
		}
	}
	return o
}
