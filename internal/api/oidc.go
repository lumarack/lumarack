package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/oidc"
)

// OIDC is what the HTTP layer needs from the OpenID Connect sign-in (T10.3b).
type OIDC interface {
	Providers() []oidc.Public
	Start(ctx context.Context, provider, heldRef string) (authURL, handle string, err error)
	StartConfirm(ctx context.Context, provider, userID, sessionRef, purpose string) (authURL, handle string, err error)
	StartLink(ctx context.Context, provider, userID, sessionRef string, password []byte) (authURL, handle string, err error)
	Callback(ctx context.Context, provider, handle, state, code, idpError, ip string) (oidc.Outcome, error)
	// CallbackThrottled audits a callback refused by the per-client limit.
	CallbackThrottled(ctx context.Context, provider, ip string, suppressed int)
	PendingLink(handle, sessionRef string) (oidc.Pending, error)
	ConfirmLink(ctx context.Context, handle, sessionRef, userID string) error
}

const (
	// OIDCCookie holds the browser's handle on its pending sign-in. It is
	// Lax, not Strict, so that it comes back on the provider's redirect, a
	// cross-site top-level navigation; it authorizes nothing by itself.
	OIDCCookie = "__Host-lumarack_oidc"
	// ActionOIDCLink is the auth event action of a link-mode start, whose
	// password check is throttled like a login.
	ActionOIDCLink = "oidc_link"

	oidcStartPerIP = 5
	oidcStartEvery = time.Minute
	// A start needs no session and parks server-side state, so it is also
	// limited per IPv6 /48 and overall (review M1).
	oidcStartPerNet = 30
	oidcStartTotal  = 600
	oidcCookieAge   = 600
)

// oidcHandlers serves the OIDC navigation routes and link mode.
type oidcHandlers struct {
	svc      OIDC
	auth     *authHandlers
	logger   *slog.Logger
	startIP  *limiter // sign-in starts per client
	startNet *limiter // per IPv6 /48
	startAll *limiter // overall
	callback *limiter // callbacks per client, refunded on success
	// totp checks the second factor of an enrolled user who links.
	totp *totpHandlers
	// throttled bounds the events of refused callbacks: one per client and
	// window, and one shared by all clients past failureEventKeys.
	throttled *refusalGate
	// confirmed keeps the sessions whose user proved again who they are.
	confirmed *confirmations
}

func newOIDCHandlers(svc OIDC, ah *authHandlers, logger *slog.Logger, now func() time.Time) *oidcHandlers {
	return &oidcHandlers{svc: svc, auth: ah, logger: logger,
		startIP:   newLimiter(oidcStartPerIP, oidcStartEvery, limiterKeys, now),
		startNet:  newLimiter(oidcStartPerNet, oidcStartEvery, limiterKeys, now),
		startAll:  newLimiter(oidcStartTotal, oidcStartEvery, 1, now),
		callback:  newLimiter(loginPerIP, loginWindow, limiterKeys, now),
		throttled: newRefusalGate(refusalEventWindow, failureEventKeys, now)}
}

func (h *oidcHandlers) register(rt *router) {
	rt.handle("GET /auth/oidc/{provider}/start", navigation(), h.start)
	rt.handle("GET /auth/oidc/{provider}/callback", navigation(), h.callbackHandler)
	rt.handle("GET /api/auth/oidc/providers", public(), h.providers)
	rt.handle("POST /api/auth/oidc/{provider}/link", authenticated(), h.link)
	rt.handle("GET /api/auth/oidc/link/pending", authenticated(), h.pending)
	rt.handle("POST /api/auth/oidc/link/confirm", authenticated(), h.confirm)
}

// SSO is the list of configured providers for the login screen.
type providerJSON struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// issuer is never sent.
	issuer string
}

func (h *oidcHandlers) providers(w http.ResponseWriter, _ *http.Request) {
	list := []providerJSON{}
	for _, p := range h.svc.Providers() {
		list = append(list, providerJSON{ID: p.ID, Name: p.Name})
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": list})
}

func setOIDCCookie(w http.ResponseWriter, handle string) {
	http.SetCookie(w, &http.Cookie{Name: OIDCCookie, Value: handle, Path: "/", MaxAge: oidcCookieAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func clearOIDCCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: OIDCCookie, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

// navError answers a navigation with a fixed plain-text message: nothing
// from the request or the provider is echoed.
func navError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, message+"\n")
}

// start begins a sign-in: it parks the attempt server-side, sets the attempt
// cookie and redirects to the provider.
func (h *oidcHandlers) start(w http.ResponseWriter, r *http.Request) {
	// Another site cannot replace the attempt cookie of a sign-in or a pending
	// link in progress in this browser (review L1).
	// Only a same-origin or typed navigation may replace it: a same-site one
	// (a BMC panel served from a proxy host) is not trusted either.
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		if _, err := r.Cookie(OIDCCookie); err == nil {
			navError(w, http.StatusConflict, "A sign-in is already in progress in this browser. Finish it, or wait a few minutes, and try again.")
			return
		}
	}
	// Per client first, so that a refused client does not use up the
	// shared buckets.
	buckets := []struct {
		l   *limiter
		key string
	}{{h.startIP, clientIP(r)}}
	if net48 := clientNet(r); net48 != "" {
		buckets = append(buckets, struct {
			l   *limiter
			key string
		}{h.startNet, net48})
	}
	buckets = append(buckets, struct {
		l   *limiter
		key string
	}{h.startAll, "all"})
	for _, t := range buckets {
		if ok, wait := t.l.take(t.key); !ok {
			w.Header().Set("Retry-After", fmt.Sprint(int(wait.Seconds())+1))
			navError(w, http.StatusTooManyRequests, "Too many sign-in attempts. Wait a minute and try again.")
			return
		}
	}
	// The session this browser holds, by reference: the callback is
	// cross-site and will not carry the Strict cookie. Read only when the
	// navigation is same-origin (the login page's button). "none" (a link
	// opened from a mail or chat) and a missing header (no fetch metadata)
	// are not trusted: a crafted link must not end a live session.
	heldRef := ""
	if site := r.Header.Get("Sec-Fetch-Site"); site == "same-origin" {
		if c, err := r.Cookie(SessionCookie); err == nil && c.Value != "" {
			heldRef = sessionRef(c.Value)
		}
	}
	authURL, handle, err := h.svc.Start(r.Context(), r.PathValue("provider"), heldRef)
	switch {
	case err == nil:
		setOIDCCookie(w, handle)
		http.Redirect(w, r, authURL, http.StatusSeeOther)
	case errors.Is(err, oidc.ErrUnknownProvider):
		navError(w, http.StatusNotFound, "No such sign-in provider.")
	case errors.Is(err, oidc.ErrBusy):
		w.Header().Set("Retry-After", "30")
		navError(w, http.StatusServiceUnavailable, "Too many sign-ins are pending. Try again in a minute.")
	case oidc.IsUnavailable(err):
		navError(w, http.StatusBadGateway, "The sign-in provider cannot be reached.")
	default:
		h.logger.Error("starting oidc sign-in", "err", err)
		navError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
	}
}

// signedInPage hands the browser to the app with a meta refresh, so that the
// next page load is a same-site navigation that carries the Strict session
// cookie; the page has no script (the CSP forbids it).
const signedInPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=%s"><title>Lumarack</title></head>
<body><p>Continue to <a href="%s">Lumarack</a>.</p></body></html>
`

// refusedPage is the answer to a refused sign-in: the constant reason only.
const refusedPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign-in refused</title></head>
<body><h1>Sign-in refused</h1><p>Reason: %s.</p><p><a href="/">Back to Lumarack</a></p></body></html>
`

// pageCSPNoSandbox replaces the strict CSP's sandbox on the callback pages: a
// sandboxed document ignores a meta refresh and has an opaque origin, so the
// hand-off could not carry the Strict session cookie. The content is constant.
const callbackCSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

func writePage(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Security-Policy", callbackCSP)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// callbackHandler completes a sign-in or, in link mode, parks the verified
// identity for the user's confirmation. It sets the session cookie only for a
// login.
func (h *oidcHandlers) callbackHandler(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if ok, wait := h.callback.take(ip); !ok {
		if report, suppressed := h.throttled.pass(ip); report {
			h.svc.CallbackThrottled(r.Context(), r.PathValue("provider"), ip, suppressed)
		}
		w.Header().Set("Retry-After", fmt.Sprint(int(wait.Seconds())+1))
		navError(w, http.StatusTooManyRequests, "Too many sign-in attempts. Wait and try again.")
		return
	}
	handle := ""
	if c, err := r.Cookie(OIDCCookie); err == nil {
		handle = c.Value
	}
	q := r.URL.Query()
	out, err := h.svc.Callback(r.Context(), r.PathValue("provider"), handle, q.Get("state"), q.Get("code"), q.Get("error"), ip)
	var refusal *oidc.Refusal
	switch {
	case errors.As(err, &refusal):
		// Only a refusal that used up the attempt clears the cookie: a
		// cross-site navigation with a bogus state must not end a sign-in
		// or a pending link in progress.
		if refusal.Consumed {
			clearOIDCCookie(w)
		}
		status := http.StatusForbidden
		if refusal.Reason == oidc.ReasonThrottled {
			status = http.StatusTooManyRequests
		}
		writePage(w, status, fmt.Sprintf(refusedPage, refusal.Reason))
	case err != nil:
		clearOIDCCookie(w)
		h.logger.Error("completing oidc sign-in", "err", err)
		navError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
	case out.Link:
		// The attempt cookie stays: it names the pending link.
		writePage(w, http.StatusOK, fmt.Sprintf(signedInPage, "/?oidc=link", "/?oidc=link"))
	case out.ConfirmedSession != "":
		h.callback.refund(ip)
		clearOIDCCookie(w)
		if h.confirmed != nil {
			h.confirmed.grant(out.ConfirmedSession)
		}
		page, ok := confirmPages[out.ConfirmedFor]
		if !ok {
			page = confirmPages[""]
		}
		writePage(w, http.StatusOK, fmt.Sprintf(signedInPage, page, page))
	default:
		h.callback.refund(ip)
		clearOIDCCookie(w)
		h.auth.endHeldSession(r, out.Token)
		h.auth.endHeldRef(r, out.HeldSession, out.Token)
		setSessionCookie(w, out.Token)
		writePage(w, http.StatusOK, fmt.Sprintf(signedInPage, "/", "/"))
	}
}

// linkBody is the POST /api/auth/oidc/{provider}/link request. It formats and
// logs redacted.
type linkBody struct {
	Password string `json:"password"`
	// Code is a current TOTP or recovery code, required of an account with
	// two-factor login (T1.8).
	Code string `json:"code"`
}

func (b linkBody) String() string   { return "api.linkBody{Password:" + redacted + "}" }
func (b linkBody) GoString() string { return b.String() }
func (b linkBody) LogValue() slog.Value {
	return slog.GroupValue(slog.String("password", redacted))
}
func (b linkBody) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, b.String()) }
func (b linkBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

// link starts link mode for the signed-in user after their password. Wrong
// passwords count against the same backoffs and lockout as failed logins.
// The answer carries the provider's URL, which the page navigates to.
func (h *oidcHandlers) link(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	live, _ := liveFrom(r.Context())
	var req linkBody
	if !decodeJSON(w, r, &req) {
		return
	}
	ah, ctx, ip := h.auth, r.Context(), clientIP(r)
	uh := ah.users.hash(sess.User.Username)
	ev := AuthEvent{Action: ActionOIDCLink, IP: ip, UserHash: uh, UserID: sess.User.ID}
	pairTry, userTry, ok := ah.admit(ctx, w, ev, ip+"\x00"+uh)
	if !ok {
		return
	}
	defer ah.leave()

	authURL, handle, err := h.svc.StartLink(ctx, r.PathValue("provider"), sess.User.ID, live.key, []byte(req.Password))
	switch {
	case err == nil:
		// A linked identity signs in without the second factor, so an
		// enrolled user proves it first (T99). Asked only once the attempt
		// exists, so that a provider failure costs no code; on refusal the
		// attempt is dropped unused, as its handle never leaves the server.
		if sess.User.TOTPEnabled && !h.totp.verifyForLink(w, r, ev, pairTry, userTry, req) {
			return
		}
		ah.byIP.refund(ip)
		ah.byPair.reset(ip + "\x00" + uh)
		ah.byUser.refund(userTry)
		ev.Result = ResultSuccess
		if err := ah.events.AuthEvent(ctx, ev); err != nil {
			// A link start nobody can see must not begin: nothing was created
			// that the user could use, so the attempt is simply abandoned.
			ah.internalError(w, "recording oidc link start", err)
			return
		}
		setOIDCCookie(w, handle)
		writeJSON(w, http.StatusOK, map[string]string{"url": authURL})
	case errors.Is(err, auth.ErrInvalidCredentials):
		ah.reportFailure(ctx, ev)
		if userTry.lockedNow || pairTry.lockedNow {
			ev.Result = ResultLockout
			ah.emit(ctx, ev)
		}
		writeError(w, http.StatusForbidden, "The password is wrong.")
	case errors.Is(err, oidc.ErrUnknownProvider):
		ah.giveBack(pairTry, userTry)
		ah.byIP.refund(ip)
		writeError(w, http.StatusNotFound, "No such sign-in provider.")
	case errors.Is(err, oidc.ErrBusy):
		ah.giveBack(pairTry, userTry)
		ah.byIP.refund(ip)
		ev.Result = ResultBusy
		ah.emit(ctx, ev)
		writeError(w, http.StatusServiceUnavailable, "Too many sign-ins are pending. Try again in a minute.")
	case oidc.IsUnavailable(err):
		ah.giveBack(pairTry, userTry)
		ah.byIP.refund(ip)
		ev.Result = ResultError
		ah.emit(ctx, ev)
		writeError(w, http.StatusBadGateway, "The sign-in provider cannot be reached.")
	default:
		ah.giveBack(pairTry, userTry)
		ev.Result = ResultError
		ah.emit(ctx, ev)
		ah.internalError(w, "starting oidc link", err)
	}
}

// pendingJSON is the identity waiting for the user's confirmation.
type pendingJSON struct {
	Provider     string `json:"provider"`
	ProviderName string `json:"providerName"`
	Subject      string `json:"subject"`
	Name         string `json:"name"`
}

// pending shows what the callback verified, to the session that began link
// mode and only to it.
func (h *oidcHandlers) pending(w http.ResponseWriter, r *http.Request) {
	live, _ := liveFrom(r.Context())
	c, err := r.Cookie(OIDCCookie)
	if err != nil {
		writeError(w, http.StatusNotFound, "No sign-in identity is waiting to be linked.")
		return
	}
	p, err := h.svc.PendingLink(c.Value, live.key)
	if err != nil {
		writeError(w, http.StatusNotFound, "No sign-in identity is waiting to be linked.")
		return
	}
	writeJSON(w, http.StatusOK, pendingJSON{Provider: p.Provider, ProviderName: p.ProviderName, Subject: p.Subject, Name: p.Name})
}

// confirm writes the link the user confirmed, once. It is a same-origin POST
// with the session and its CSRF token, which the provider's cross-site
// callback never had (T10.3 review M4).
func (h *oidcHandlers) confirm(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	live, _ := liveFrom(r.Context())
	c, err := r.Cookie(OIDCCookie)
	if err != nil {
		writeError(w, http.StatusNotFound, "No sign-in identity is waiting to be linked.")
		return
	}
	err = h.svc.ConfirmLink(r.Context(), c.Value, live.key, sess.User.ID)
	switch {
	case err == nil:
		clearOIDCCookie(w)
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, oidc.ErrNoPendingLink):
		writeError(w, http.StatusNotFound, "No sign-in identity is waiting to be linked.")
	case errors.Is(err, auth.ErrIdentityTaken):
		writeError(w, http.StatusConflict, "That identity is linked to another user.")
	case errors.Is(err, auth.ErrAlreadyLinked):
		writeError(w, http.StatusConflict, "Your account is linked already. Ask an admin to change it.")
	case errors.Is(err, auth.ErrSessionInvalid):
		writeError(w, http.StatusUnauthorized, "Log in to continue.")
	case errors.Is(err, auth.ErrDisabled):
		writeError(w, http.StatusForbidden, "Your account is disabled.")
	default:
		h.logger.Error("linking oidc identity", "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
	}
}
