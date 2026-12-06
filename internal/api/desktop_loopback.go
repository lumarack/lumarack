package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
	"time"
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

// socketTickets are single-use tickets for WebSocket upgrades on the
// loopback listener. Only each ticket's SHA-256 is kept; the first
// redemption uses it up, refused or not.
type socketTickets struct {
	mu      sync.Mutex
	now     func() time.Time
	pending map[[sha256.Size]byte]time.Time
}

func newSocketTickets(now func() time.Time) *socketTickets {
	return &socketTickets{now: now, pending: map[[sha256.Size]byte]time.Time{}}
}

// clear drops every outstanding ticket (lock and logout).
func (t *socketTickets) clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	clear(t.pending)
}

// issue returns a new ticket, or "" when maxSocketTickets are outstanding.
func (t *socketTickets) issue() string {
	var raw [socketTicketBytes]byte
	_, _ = rand.Read(raw[:]) // never fails (crypto/rand)
	v := base64.RawURLEncoding.EncodeToString(raw[:])
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	for k, exp := range t.pending {
		if !now.Before(exp) {
			delete(t.pending, k)
		}
	}
	if len(t.pending) >= maxSocketTickets {
		return ""
	}
	t.pending[sha256.Sum256([]byte(v))] = now.Add(socketTicketTTL)
	return v
}

// redeem uses up the ticket v and reports whether it was valid.
func (t *socketTickets) redeem(v string) bool {
	if len(v) != base64.RawURLEncoding.EncodedLen(socketTicketBytes) {
		return false
	}
	k := sha256.Sum256([]byte(v))
	t.mu.Lock()
	defer t.mu.Unlock()
	exp, ok := t.pending[k]
	delete(t.pending, k)
	return ok && t.now().Before(exp)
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
}

// socketTicket issues a ticket for one WebSocket upgrade on the loopback
// listener. The route is in process only, behind the session, the exact
// Origin and the CSRF token.
func (h *desktopHandlers) socketTicket(w http.ResponseWriter, _ *http.Request) {
	v := h.tickets.issue()
	if v == "" {
		w.Header().Set("Retry-After", "30")
		writeError(w, http.StatusTooManyRequests, "Too many connections are being opened. Wait and try again.")
		return
	}
	writeJSON(w, http.StatusOK, socketTicketJSON{Ticket: v})
}

// loopbackHandler is the loopback listener's handler (T8.D2 Decision 1).
// Host decides first, exactly (T22): wails.localhost is the app side,
// which answers only a WebSocket upgrade on a declared WebSocket route
// carrying a valid socket ticket, and then runs the same chain as in
// process (local session, Origin, CSRF, rbac.Authorize, audit); a BMC
// proxy host goes to the proxy; anything else answers 421.
func loopbackHandler(app http.Handler, isWebSocketRoute func(*http.Request) bool, tickets *socketTickets, p BMCProxy,
	bmc http.Handler) http.Handler {
	answer := func(w http.ResponseWriter, r *http.Request, code int, msg string) {
		securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeError(w, code, msg)
		})).ServeHTTP(w, r)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host == DesktopHost:
			if !isWebSocketUpgrade(r) || !isWebSocketRoute(r) {
				answer(w, r, http.StatusNotFound, "Not found.")
				return
			}
			if v, ok := takeSocketTicket(r); !ok || !tickets.redeem(v) {
				answer(w, r, http.StatusForbidden, "The connection was not authorized. Try again.")
				return
			}
			app.ServeHTTP(w, r)
		case p != nil && isProxyHost(p, r.Host):
			bmc.ServeHTTP(w, r)
		default:
			answer(w, r, http.StatusMisdirectedRequest, "This listener does not answer for that host name.")
		}
	})
}
