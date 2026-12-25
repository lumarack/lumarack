package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Auth is what the HTTP layer needs from the auth service.
type Auth interface {
	SetupComplete(ctx context.Context) (bool, error)
	CheckSetupToken(token string) bool
	CompleteSetup(ctx context.Context, req auth.SetupRequest) (string, auth.Session, error)
	// LoginStep checks the password: a session, or for an account with a
	// second factor a challenge and no session (T1.8).
	LoginStep(ctx context.Context, username string, password []byte, ip string) (auth.LoginResult, error)
	Authenticate(ctx context.Context, token string) (auth.Session, error)
	// Check is Authenticate without marking the session active.
	Check(ctx context.Context, token string) (auth.Session, error)
	Logout(ctx context.Context, token, ip string) error
	// Revoke ends a session without an audit event. It undoes a login or
	// setup whose audit event could not be written.
	Revoke(ctx context.Context, token string) error
	// LogoutReplaced and LogoutReplacedRef end the session a browser held
	// when it signed in again, audited with reason replaced_by_login; the
	// ref form is the session reference an OIDC sign-in captured at its start.
	LogoutReplaced(ctx context.Context, token, ip string) error
	LogoutReplacedRef(ctx context.Context, ref, ip string) error
	// ChangePassword checks current and sets next for userID, ends the
	// user's sessions and returns a new one.
	ChangePassword(ctx context.Context, userID, sessionRef string, current, next []byte, ip string) (string, auth.Session, error)
	SessionPolicy(ctx context.Context) (auth.SessionPolicy, error)
	SetSessionPolicy(ctx context.Context, actorID string, p auth.SessionPolicy) error
	// IssueDesktopGrant and RedeemDesktopGrant sign a desktop app in
	// through the user's browser (T145).
	IssueDesktopGrant(ctx context.Context, sessionRef, userID, challenge, ip string) (string, error)
	RedeemDesktopGrant(ctx context.Context, code, verifier, ip string) (string, auth.Session, error)
}

const (
	// SessionCookie is host-only (the __Host- prefix forbids Domain and
	// requires Secure and Path=/).
	SessionCookie = "__Host-lumarack_session"

	maxBodyBytes = 8 << 10

	loginWindow = 15 * time.Minute
	loginPerIP  = 20
	setupPerIP  = 5
	limiterKeys = 10000
	// maxInFlight caps login and setup requests being processed at once
	// (each runs Argon2id). Over the cap the server answers 503 at once
	// instead of queueing, so a flood cannot hold every slot.
	maxInFlight = 8
	// refusalEventWindow: at most one throttled, locked or busy event per
	// client, username and result in this time.
	refusalEventWindow = time.Minute
	// failureEventKeys caps the clients and usernames whose failures are
	// reported one by one each window; beyond it, all failures share one
	// overflow key. Unauthenticated failures therefore add at most about
	// failureEventKeys * pairPolicy.lockAfter audit rows per window.
	failureEventKeys = 64
)

var (
	// pairPolicy slows failed logins for one username from one IP: three
	// free failures, then 1 s, and a 15-minute lock after the fifth.
	pairPolicy = backoffPolicy{free: 3, base: time.Second, maxDelay: 5 * time.Minute,
		lockAfter: 5, lockFor: loginWindow, window: loginWindow}
	// userPolicy slows failed logins for one username from all IPs together:
	// five free failures, then 1 s doubling, and a 15-minute lock after the
	// tenth. Unknown usernames are counted the same way, so a lockout does not
	// reveal whether an account exists.
	userPolicy = backoffPolicy{free: 5, base: time.Second, maxDelay: 5 * time.Minute,
		lockAfter: 10, lockFor: loginWindow, window: loginWindow}
	// Wrong setup tokens are slowed per IP like one username from one IP,
	// and across all clients like one username from every IP.
	setupPairPolicy = pairPolicy
	setupAllPolicy  = userPolicy
)

// setupAllKey is the single key that counts wrong setup tokens from every
// client together.
const setupAllKey = "all"

// authHandlers serves the setup, login, logout and session endpoints.
type authHandlers struct {
	auth Auth
	// onLogout, when set, ends what belongs to the session named by its
	// token's hash (its terminals).
	onLogout func(sessionRef string)
	// onRenew, when set, forgets what waits for a session that a password change
	// replaced.
	onRenew func(sessionRef string)
	// secondFactor answers a login that needs its second step.
	secondFactor func(ctx context.Context, w http.ResponseWriter, c *auth.Challenge)
	// authz tells the page whether to show administration.
	authz    Authorizer
	logger   authLogger
	events   AuthEvents
	gate     *refusalGate // limits refusal events per client and username
	failGate *refusalGate // limits failure events per client and username
	users    userHasher
	byPair   *backoff // failed logins per IP and username
	byUser   *backoff // failed logins per username, all IPs
	byIP     *limiter // login attempts per IP
	setupIP  *limiter // wrong setup tokens per IP
	setupTry *limiter // setup attempts with a valid token, per IP
	setupBad *backoff // wrong setup tokens per IP
	setupAll *backoff // wrong setup tokens from all IPs
	inFlight chan struct{}
}

// authLogger is the log the auth handlers write to.
type authLogger interface {
	Error(msg string, args ...any)
	Info(msg string, args ...any)
}

func newAuthHandlers(a Auth, logger authLogger, events AuthEvents, userKey []byte, now func() time.Time) *authHandlers {
	return &authHandlers{
		auth:     a,
		logger:   logger,
		events:   events,
		gate:     newRefusalGate(refusalEventWindow, limiterKeys, now),
		failGate: newBurstGate(refusalEventWindow, failureEventKeys, pairPolicy.lockAfter, now),
		users:    newUserHasher(userKey),
		byPair:   newBackoff(pairPolicy, limiterKeys, now),
		byUser:   newBackoff(userPolicy, limiterKeys, now),
		byIP:     newLimiter(loginPerIP, loginWindow, limiterKeys, now),
		setupIP:  newLimiter(setupPerIP, loginWindow, limiterKeys, now),
		setupTry: newLimiter(setupPerIP, loginWindow, limiterKeys, now),
		setupBad: newBackoff(setupPairPolicy, limiterKeys, now),
		setupAll: newBackoff(setupAllPolicy, 1, now),
		inFlight: make(chan struct{}, maxInFlight),
	}
}

// enter claims an in-flight slot, or reports the busy attempt, answers 503
// and returns false.
func (h *authHandlers) enter(ctx context.Context, w http.ResponseWriter, ev AuthEvent) bool {
	select {
	case h.inFlight <- struct{}{}:
		return true
	default:
		h.report(ctx, ev, ResultBusy)
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "The server is busy. Try again in a few seconds.")
		return false
	}
}

func (h *authHandlers) leave() { <-h.inFlight }

func (h *authHandlers) register(rt *router) {
	rt.handle("GET /api/setup", public(), h.setupStatus)
	rt.handle("POST /api/setup", public(), h.setup)
	rt.handle("POST /api/login", public(), h.login)
	rt.handle("POST /api/logout", public(), h.logout)
	rt.handle("GET /api/session", authenticated(), h.session)
	rt.handle("POST /api/password", authenticated(), h.changePassword)
	rt.handle("GET /api/client-info", public(), appInfo)
	rt.handle("POST /api/desktop-grant", authenticated(), h.approveDesktop)
	rt.handle("POST /api/desktop-grant/redeem", public(), h.redeemDesktop)
}

type userJSON struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	InstanceAdmin bool   `json:"instanceAdmin"`
}

type sessionJSON struct {
	User      userJSON  `json:"user"`
	ExpiresAt time.Time `json:"expiresAt"`
	// PasswordChangeRequired: only POST /api/password and GET /api/session
	// work until the password is changed.
	PasswordChangeRequired bool `json:"passwordChangeRequired"`
	// CSRFToken goes in the X-CSRF-Token header of every write (T19).
	CSRFToken string `json:"csrfToken"`
}

// sessionBody is toSessionJSON with an instance admin through a group shown
// as one. It decides only what the page offers; every route checks again.
func (h *authHandlers) sessionBody(ctx context.Context, s auth.Session, csrf string) sessionJSON {
	out := toSessionJSON(s, csrf)
	if h.authz != nil && !out.User.InstanceAdmin {
		out.User.InstanceAdmin = h.authz.Authorize(ctx, s.User.ID, rbac.PermManageSettings, "") == nil
	}
	return out
}

// toSessionJSON is the session body; csrf is the session's CSRF token.
func toSessionJSON(s auth.Session, csrf string) sessionJSON {
	return sessionJSON{
		CSRFToken:              csrf,
		User:                   userJSON{ID: s.User.ID, Username: s.User.Username, InstanceAdmin: s.User.InstanceAdmin},
		ExpiresAt:              s.ExpiresAt,
		PasswordChangeRequired: s.User.PasswordChangeRequired,
	}
}

// setupDone answers 404 and returns true once setup is complete, so the
// setup endpoints disappear (T5). The frontend reads 404 as "complete".
func (h *authHandlers) setupDone(w http.ResponseWriter, r *http.Request) bool {
	done, err := h.auth.SetupComplete(r.Context())
	if err != nil {
		h.internalError(w, "checking setup state", err)
		return true
	}
	if done {
		http.NotFound(w, r)
		return true
	}
	return false
}

func (h *authHandlers) setupStatus(w http.ResponseWriter, r *http.Request) {
	if h.setupDone(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"setupRequired": true})
}

// setupBody is the POST /api/setup request. It formats and logs redacted.
type setupBody struct {
	Token           string `json:"token"`
	Username        string `json:"username"`
	Password        string `json:"password"`
	VaultPassphrase string `json:"vaultPassphrase"`
}

func (b setupBody) String() string {
	return fmt.Sprintf("api.setupBody{Token:%s Username:%q Password:%s VaultPassphrase:%s}", redacted, b.Username, redacted, redacted)
}

// GoString implements fmt.GoStringer for %#v.
func (b setupBody) GoString() string { return b.String() }

// LogValue implements slog.LogValuer.
func (b setupBody) LogValue() slog.Value {
	return slog.GroupValue(slog.String("token", redacted), slog.String("username", b.Username),
		slog.String("password", redacted), slog.String("vault_passphrase", redacted))
}

// Format writes the redacted form for every verb (%d, %x and the rest).
func (b setupBody) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// MarshalJSON encodes the redacted form.
func (b setupBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

// loginBody is the POST /api/login request. It formats and logs redacted.
type loginBody struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (b loginBody) String() string {
	return fmt.Sprintf("api.loginBody{Username:%q Password:%s}", b.Username, redacted)
}

// GoString implements fmt.GoStringer for %#v.
func (b loginBody) GoString() string { return b.String() }

// LogValue implements slog.LogValuer.
func (b loginBody) LogValue() slog.Value {
	return slog.GroupValue(slog.String("username", b.Username), slog.String("password", redacted))
}

// Format writes the redacted form for every verb (%d, %x and the rest).
func (b loginBody) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// MarshalJSON encodes the redacted form.
func (b loginBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

const redacted = "[REDACTED]"

func (h *authHandlers) setup(w http.ResponseWriter, r *http.Request) {
	if h.setupDone(w, r) {
		return
	}
	var req setupBody
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	ip := clientIP(r)
	ev := AuthEvent{Action: ActionSetup, IP: ip, UserHash: h.users.hash(req.Username)}

	// The token is checked first and cheaply. Only wrong tokens meet the
	// backoffs, so whoever floods setup with guesses cannot lock out the
	// operator holding the real token.
	if !h.auth.CheckSetupToken(req.Token) {
		h.wrongSetupToken(ctx, w, ev)
		return
	}
	// A valid token still runs Argon2id and the vault KDF; bound that too
	// (it also bounds guessing the passphrase of a vault left initialized by
	// an aborted setup).
	if ok, wait := h.setupTry.take(ip); !ok {
		h.refuse(ctx, w, ev, ResultThrottled, wait)
		return
	}
	if !h.enter(ctx, w, ev) {
		h.setupTry.refund(ip)
		return
	}
	defer h.leave()

	token, sess, err := h.auth.CompleteSetup(ctx, auth.SetupRequest{
		Token: req.Token,
		SetupInput: auth.SetupInput{
			Username:        req.Username,
			Password:        []byte(req.Password),
			VaultPassphrase: []byte(req.VaultPassphrase),
		},
		IP: ip,
	})
	switch {
	case err == nil:
		ev.Result, ev.UserID = ResultSuccess, sess.User.ID
	case errors.Is(err, auth.ErrInvalidSetupCode) || isSetupInputError(err):
		// ErrInvalidSetupCode here: the token expired since the check.
		ev.Result = ResultFailure
	default:
		ev.Result = ResultError
	}
	if aerr := h.events.AuthEvent(ctx, ev); aerr != nil && err == nil {
		// Setup itself has committed; only the session is undone, so
		// the admin logs in once auditing works again.
		h.revoke(ctx, w, token, "completing setup", aerr)
		return
	}

	switch {
	case err == nil:
		h.setupTry.reset(ip)
		setSessionCookie(w, token)
		writeJSON(w, http.StatusOK, h.sessionBody(ctx, sess, csrfToken(token)))
	case errors.Is(err, auth.ErrSetupDone):
		http.NotFound(w, r)
	case errors.Is(err, auth.ErrInvalidSetupCode):
		writeError(w, http.StatusForbidden, invalidSetupTokenMsg)
	case errors.Is(err, auth.ErrInvalidUsername):
		writeError(w, http.StatusBadRequest, "Use 1 to 64 letters, digits, '.', '_' or '-' for the username.")
	case errors.Is(err, auth.ErrWeakPassword), errors.Is(err, auth.ErrPasswordTooLong):
		writeError(w, http.StatusBadRequest, "The password must be 12 to 1024 bytes long.")
	case errors.Is(err, vault.ErrEmptyPassphrase), errors.Is(err, vault.ErrWeakPassphrase), errors.Is(err, vault.ErrPassphraseTooLong):
		writeError(w, http.StatusBadRequest, "The vault passphrase must be 12 to 1024 bytes long.")
	case errors.Is(err, vault.ErrUnsealFailed):
		writeError(w, http.StatusBadRequest, "The vault was already initialized with a different passphrase. Enter that passphrase.")
	default:
		h.internalError(w, "completing setup", err)
	}
}

const invalidSetupTokenMsg = "The setup token is not valid or has expired. Copy it from the server's console output, or restart the server for a new one."

// wrongSetupToken counts a wrong token against the per-IP limit and the
// per-IP and global backoffs, reports it, and answers 403 or 429.
func (h *authHandlers) wrongSetupToken(ctx context.Context, w http.ResponseWriter, ev AuthEvent) {
	if ok, wait := h.setupIP.take(ev.IP); !ok {
		h.refuse(ctx, w, ev, ResultThrottled, wait)
		return
	}
	ipTry := h.setupBad.take(ev.IP)
	if ipTry.verdict != allowed {
		h.refuse(ctx, w, ev, verdictResult(ipTry.verdict), ipTry.wait)
		return
	}
	allTry := h.setupAll.take(setupAllKey)
	if allTry.verdict != allowed {
		h.setupBad.refund(ipTry)
		h.refuse(ctx, w, ev, verdictResult(allTry.verdict), allTry.wait)
		return
	}
	h.reportFailure(ctx, ev)
	if ipTry.lockedNow || allTry.lockedNow {
		ev.Result = ResultLockout
		h.emit(ctx, ev)
	}
	writeError(w, http.StatusForbidden, invalidSetupTokenMsg)
}

// isSetupInputError reports errors caused by the submitted input rather
// than the server.
func isSetupInputError(err error) bool {
	for _, e := range []error{auth.ErrSetupDone, auth.ErrInvalidUsername, auth.ErrWeakPassword, auth.ErrPasswordTooLong,
		vault.ErrEmptyPassphrase, vault.ErrWeakPassphrase, vault.ErrPassphraseTooLong, vault.ErrUnsealFailed} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

func (h *authHandlers) login(w http.ResponseWriter, r *http.Request) {
	var req loginBody
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	ip := clientIP(r)
	// Fixed-size keys, however long the submitted username is.
	uh := h.users.hash(req.Username)
	pair := ip + "\x00" + uh
	ev := AuthEvent{Action: ActionLogin, IP: ip, UserHash: uh}

	pairTry, userTry, ok := h.admit(ctx, w, ev, pair)
	if !ok {
		return
	}
	defer h.leave()
	giveBack := func() { h.giveBack(pairTry, userTry) }

	res, err := h.auth.LoginStep(ctx, req.Username, []byte(req.Password), ip)
	token, sess := res.Token, res.Session
	switch {
	case err == nil && res.Challenge != nil:
		// The password was right: the username's counters are given back,
		// the per-IP attempt is not until the code succeeds (T1.8).
		h.byPair.reset(pair)
		h.byUser.refund(userTry)
		ev.Result, ev.UserID = ResultSecondFactor, res.Challenge.UserID
		if err := h.events.AuthEvent(ctx, ev); err != nil {
			h.internalError(w, "logging in: audit event not written", err)
			return
		}
		h.secondFactor(ctx, w, res.Challenge)
	case errors.Is(err, auth.ErrTooManyPending):
		giveBack()
		h.report(ctx, ev, ResultBusy)
		w.Header().Set("Retry-After", "30")
		writeError(w, http.StatusServiceUnavailable, "Too many sign-ins are pending. Try again in a minute.")
	case err == nil:
		h.byIP.refund(ip)
		// A success clears this IP's failures for the username, but not the
		// username's failures from other IPs or its lockout.
		h.byPair.reset(pair)
		h.byUser.refund(userTry)
		ev.Result, ev.UserID = ResultSuccess, sess.User.ID
		if err := h.events.AuthEvent(ctx, ev); err != nil {
			h.revoke(ctx, w, token, "logging in", err)
			return
		}
		h.endHeldSession(r, token)
		setSessionCookie(w, token)
		writeJSON(w, http.StatusOK, h.sessionBody(ctx, sess, csrfToken(token)))
	case errors.Is(err, auth.ErrInvalidCredentials):
		h.reportFailure(ctx, ev)
		// Exactly the attempt that reached the threshold reports the lockout.
		if userTry.lockedNow || pairTry.lockedNow {
			ev.Result = ResultLockout
			h.emit(ctx, ev)
		}
		writeError(w, http.StatusUnauthorized, "The username or password is wrong.")
	default:
		giveBack()
		ev.Result = ResultError
		h.emit(ctx, ev)
		h.internalError(w, "logging in", err)
	}
}

// admit runs a password attempt through the per-IP limit, the pair and
// username backoffs and an in-flight slot. Otherwise it reports the refusal,
// answers 429 or 503 and returns false. On true the caller must call leave.
func (h *authHandlers) admit(ctx context.Context, w http.ResponseWriter, ev AuthEvent, pair string) (pairTry, userTry attempt, ok bool) {
	if ok, wait := h.byIP.take(ev.IP); !ok {
		h.refuse(ctx, w, ev, ResultThrottled, wait)
		return attempt{}, attempt{}, false
	}
	// The pair is checked first, so a client whose own key is locked never
	// touches the username's shared state.
	pairTry = h.byPair.take(pair)
	if pairTry.verdict != allowed {
		h.refuse(ctx, w, ev, verdictResult(pairTry.verdict), pairTry.wait)
		return attempt{}, attempt{}, false
	}
	userTry = h.byUser.take(ev.UserHash)
	if userTry.verdict != allowed {
		h.byPair.refund(pairTry)
		h.refuse(ctx, w, ev, verdictResult(userTry.verdict), userTry.wait)
		return attempt{}, attempt{}, false
	}
	if !h.enter(ctx, w, ev) {
		h.giveBack(pairTry, userTry)
		return attempt{}, attempt{}, false
	}
	return pairTry, userTry, true
}

// giveBack returns an attempt to both backoffs when it did not run or did
// not fail.
func (h *authHandlers) giveBack(pairTry, userTry attempt) {
	h.byUser.refund(userTry)
	h.byPair.refund(pairTry)
}

// refuse reports a throttled or locked attempt and answers 429. Locked and
// throttled attempts get the same body.
func (h *authHandlers) refuse(ctx context.Context, w http.ResponseWriter, ev AuthEvent, result string, wait time.Duration) {
	h.report(ctx, ev, result)
	tooMany(w, wait)
}

// report emits a refusal event, at most one per client, username, action
// and result each refusalEventWindow; the next one carries the count of
// those suppressed in between.
func (h *authHandlers) report(ctx context.Context, ev AuthEvent, result string) {
	ev.Result = result
	ok, suppressed := h.gate.pass(ev.Action + "\x00" + result + "\x00" + ev.IP + "\x00" + ev.UserHash)
	if !ok {
		return
	}
	ev.Suppressed = suppressed
	h.emit(ctx, ev)
}

// reportFailure emits a failed attempt through the failure gate: up to
// pairPolicy.lockAfter per client and username each window (one client
// cannot fail more often before it is locked), and a bounded number
// overall, so an unauthenticated flood cannot grow the audit log without
// bound. The next event after a suppressed run carries the count.
func (h *authHandlers) reportFailure(ctx context.Context, ev AuthEvent) {
	ev.Result = ResultFailure
	ok, suppressed := h.failGate.pass(ev.Action + "\x00" + ev.IP + "\x00" + ev.UserHash)
	if !ok {
		return
	}
	ev.Suppressed = suppressed
	h.emit(ctx, ev)
}

// emit reports a refusal or failure. Recording it is best-effort: the
// event sink logs a failed audit write, and the response does not change.
func (h *authHandlers) emit(ctx context.Context, ev AuthEvent) {
	_ = h.events.AuthEvent(ctx, ev)
}

// revoke ends a new session whose success event could not be recorded and
// answers 500: an unrecorded login must not be usable (G4).
func (h *authHandlers) revoke(ctx context.Context, w http.ResponseWriter, token, doing string, err error) {
	rctx, cancel := detach(ctx)
	defer cancel()
	if rerr := h.auth.Revoke(rctx, token); rerr != nil {
		err = errors.Join(err, fmt.Errorf("revoking unaudited session: %w", rerr))
	}
	h.internalError(w, doing+": audit event not written", err)
}

func verdictResult(v verdict) string {
	if v == locked {
		return ResultLocked
	}
	return ResultThrottled
}

// logout ends the cookie's session. When the cookie names a valid session,
// the request must carry its CSRF token (T19), so another page cannot log
// the user out; an unknown or expired session is only cleared.
func (h *authHandlers) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookie); err == nil {
		sess, err := h.auth.Authenticate(r.Context(), c.Value)
		switch {
		case err == nil:
			if reason := csrfCheck(r, c.Value); reason != "" {
				h.logger.Info("csrf token rejected", "user_id", sess.User.ID, "route", r.Pattern, "reason", reason)
				writeError(w, http.StatusForbidden, csrfRejectedMsg)
				return
			}
		case !errors.Is(err, auth.ErrSessionInvalid):
			h.internalError(w, "checking session", err)
			return
		}
		err = h.auth.Logout(r.Context(), c.Value, clientIP(r))
		if h.onLogout != nil {
			h.onLogout(sessionRef(c.Value))
		}
		switch {
		case errors.Is(err, auth.ErrNotAudited):
			// The session has ended; only its event is missing.
			h.logger.Error("logging out", "err", err)
		case err != nil:
			h.internalError(w, "logging out", err)
			return
		}
	}
	clearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (h *authHandlers) session(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	writeJSON(w, http.StatusOK, h.sessionBody(r.Context(), sess, csrfFrom(r.Context())))
}

// internalError logs err (which never carries secrets) and answers 500.
func (h *authHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}

func setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookie,
		Value:    token,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func tooMany(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
	writeError(w, http.StatusTooManyRequests, "Too many attempts. Wait and try again.")
}

// clientIP is the throttling key and audit address of the request's
// client: the remote address, or the address a trusted proxy forwarded
// (forwardedClient). It is the IPv4 address, or the /64 prefix of an IPv6
// address (one host usually owns a whole /64).
func clientIP(r *http.Request) string {
	host := requestClient(r).addr
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return (&net.IPNet{IP: ip.Mask(net.CIDRMask(64, 128)), Mask: net.CIDRMask(64, 128)}).String()
}

// clientNet is the coarser throttling key of an IPv6 client, its /48 (a site's
// allocation, so many /64s), or "" for an IPv4 client, whose address is the
// key already.
func clientNet(r *http.Request) string {
	ip := net.ParseIP(requestClient(r).addr)
	if ip == nil || ip.To4() != nil {
		return ""
	}
	return (&net.IPNet{IP: ip.Mask(net.CIDRMask(48, 128)), Mask: net.CIDRMask(48, 128)}).String()
}

// endHeldSession ends the session the browser already holds when a new one
// starts, so that signing in as someone else leaves no live session of the
// previous one behind. It is audited as a logout replaced by the login. A
// session that is the new one is kept.
func (h *authHandlers) endHeldSession(r *http.Request, newToken string) {
	c, err := r.Cookie(SessionCookie)
	if err != nil || c.Value == newToken {
		return
	}
	ctx, cancel := detach(r.Context())
	defer cancel()
	h.heldEnded(sessionRef(c.Value), h.auth.LogoutReplaced(ctx, c.Value, clientIP(r)))
}

// endHeldRef ends the session whose reference an OIDC sign-in captured at its
// start (the callback cannot read the Strict session cookie). A reference
// equal to the new session's is kept.
func (h *authHandlers) endHeldRef(r *http.Request, ref, newToken string) {
	if ref == "" || ref == sessionRef(newToken) {
		return
	}
	ctx, cancel := detach(r.Context())
	defer cancel()
	h.heldEnded(ref, h.auth.LogoutReplacedRef(ctx, ref, clientIP(r)))
}

// heldEnded ends what belonged to a replaced session. Only its event missing
// (ErrNotAudited) means the session has ended.
func (h *authHandlers) heldEnded(ref string, err error) {
	if err != nil {
		h.logger.Error("ending the session held at sign-in", "err", err)
		if !errors.Is(err, auth.ErrNotAudited) {
			return
		}
	}
	if h.onLogout != nil {
		h.onLogout(ref)
	}
}

// decodeJSON reads one JSON object of at most maxBodyBytes into dst. It
// answers the error itself and returns false when the request is not valid.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	return decodeJSONMax(w, r, dst, maxBodyBytes)
}

// decodeJSONMax is decodeJSON with a body limit of limit bytes.
func decodeJSONMax(w http.ResponseWriter, r *http.Request, dst any, limit int64) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Send the request as application/json.")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "The request is too large.")
			return false
		}
		writeError(w, http.StatusBadRequest, "The request is not valid JSON for this endpoint.")
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "The request must contain exactly one JSON object.")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
