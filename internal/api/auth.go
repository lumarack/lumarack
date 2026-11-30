package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Auth is what the HTTP layer needs from the auth service.
type Auth interface {
	HasUsers(ctx context.Context) (bool, error)
	CompleteSetup(ctx context.Context, req auth.SetupRequest) (string, auth.Session, error)
	Login(ctx context.Context, username string, password []byte, ip string) (string, auth.Session, error)
	Authenticate(ctx context.Context, token string) (auth.Session, error)
	Logout(ctx context.Context, token string) error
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
)

// authHandlers serves the setup, login, logout and session endpoints.
type authHandlers struct {
	auth     Auth
	logger   interface{ Error(string, ...any) }
	events   AuthEvents
	gate     *refusalGate // limits refusal events per client and username
	users    userHasher
	byPair   *backoff // failed logins per IP and username
	byUser   *backoff // failed logins per username, all IPs
	byIP     *limiter // login attempts per IP
	setupIP  *limiter // setup attempts per IP
	inFlight chan struct{}
}

func newAuthHandlers(a Auth, logger interface{ Error(string, ...any) }, events AuthEvents, now func() time.Time) *authHandlers {
	return &authHandlers{
		auth:     a,
		logger:   logger,
		events:   events,
		gate:     newRefusalGate(refusalEventWindow, limiterKeys, now),
		users:    newUserHasher(),
		byPair:   newBackoff(pairPolicy, limiterKeys, now),
		byUser:   newBackoff(userPolicy, limiterKeys, now),
		byIP:     newLimiter(loginPerIP, loginWindow, limiterKeys, now),
		setupIP:  newLimiter(setupPerIP, loginWindow, limiterKeys, now),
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

func (h *authHandlers) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/setup", h.setupStatus)
	mux.HandleFunc("POST /api/setup", h.setup)
	mux.HandleFunc("POST /api/login", h.login)
	mux.HandleFunc("POST /api/logout", h.logout)
	mux.HandleFunc("GET /api/session", h.session)
}

type userJSON struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	InstanceAdmin bool   `json:"instanceAdmin"`
}

type sessionJSON struct {
	User      userJSON  `json:"user"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func toSessionJSON(s auth.Session) sessionJSON {
	return sessionJSON{
		User:      userJSON{ID: s.User.ID, Username: s.User.Username, InstanceAdmin: s.User.InstanceAdmin},
		ExpiresAt: s.ExpiresAt,
	}
}

func (h *authHandlers) setupStatus(w http.ResponseWriter, r *http.Request) {
	has, err := h.auth.HasUsers(r.Context())
	if err != nil {
		h.internalError(w, "checking setup state", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"setupRequired": !has})
}

func (h *authHandlers) setup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token           string `json:"token"`
		Username        string `json:"username"`
		Password        string `json:"password"`
		VaultPassphrase string `json:"vaultPassphrase"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	ip := clientIP(r)
	ev := AuthEvent{Action: ActionSetup, IP: ip, UserHash: h.users.hash(req.Username)}
	if ok, wait := h.setupIP.take(ip); !ok {
		h.refuse(r.Context(), w, ev, ResultThrottled, wait)
		return
	}
	if !h.enter(r.Context(), w, ev) {
		return
	}
	defer h.leave()

	token, sess, err := h.auth.CompleteSetup(r.Context(), auth.SetupRequest{
		Token:           req.Token,
		Username:        req.Username,
		Password:        []byte(req.Password),
		VaultPassphrase: []byte(req.VaultPassphrase),
		IP:              ip,
	})
	ev.Result = ResultFailure
	if err == nil {
		ev.Result, ev.UserID = ResultSuccess, sess.User.ID
	}
	h.events.AuthEvent(r.Context(), ev)
	switch {
	case err == nil:
		h.setupIP.reset(ip)
		setSessionCookie(w, token)
		writeJSON(w, http.StatusOK, toSessionJSON(sess))
	case errors.Is(err, auth.ErrSetupDone):
		writeError(w, http.StatusConflict, "Setup is already complete. Log in instead.")
	case errors.Is(err, auth.ErrInvalidSetupCode):
		writeError(w, http.StatusForbidden, "The setup token is not valid. Copy it from the setup-token file in the data directory.")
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

func (h *authHandlers) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	ip := clientIP(r)
	// Fixed-size keys, however long the submitted username is.
	uh := h.users.hash(req.Username)
	pair := ip + "\x00" + uh
	ev := AuthEvent{Action: ActionLogin, IP: ip, UserHash: uh}

	if ok, wait := h.byIP.take(ip); !ok {
		h.refuse(ctx, w, ev, ResultThrottled, wait)
		return
	}
	// The pair is checked first, so a client whose own key is locked never
	// touches the username's shared state.
	pairTry := h.byPair.take(pair)
	if pairTry.verdict != allowed {
		h.refuse(ctx, w, ev, verdictResult(pairTry.verdict), pairTry.wait)
		return
	}
	userTry := h.byUser.take(uh)
	if userTry.verdict != allowed {
		h.byPair.refund(pairTry)
		h.refuse(ctx, w, ev, verdictResult(userTry.verdict), userTry.wait)
		return
	}
	// giveBack returns the attempt to both backoffs when it did not run or
	// did not fail.
	giveBack := func() {
		h.byUser.refund(userTry)
		h.byPair.refund(pairTry)
	}
	if !h.enter(ctx, w, ev) {
		giveBack()
		return
	}
	defer h.leave()

	token, sess, err := h.auth.Login(ctx, req.Username, []byte(req.Password), ip)
	switch {
	case err == nil:
		h.byIP.refund(ip)
		// A success clears this IP's failures for the username, but not the
		// username's failures from other IPs or its lockout.
		h.byPair.reset(pair)
		h.byUser.refund(userTry)
		ev.Result, ev.UserID = ResultSuccess, sess.User.ID
		h.events.AuthEvent(ctx, ev)
		setSessionCookie(w, token)
		writeJSON(w, http.StatusOK, toSessionJSON(sess))
	case errors.Is(err, auth.ErrInvalidCredentials):
		ev.Result = ResultFailure
		h.events.AuthEvent(ctx, ev)
		// Exactly the attempt that reached the threshold reports the lockout.
		if userTry.lockedNow || pairTry.lockedNow {
			ev.Result = ResultLockout
			h.events.AuthEvent(ctx, ev)
		}
		writeError(w, http.StatusUnauthorized, "The username or password is wrong.")
	default:
		giveBack()
		ev.Result = ResultError
		h.events.AuthEvent(ctx, ev)
		h.internalError(w, "logging in", err)
	}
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
	h.events.AuthEvent(ctx, ev)
}

func verdictResult(v verdict) string {
	if v == locked {
		return ResultLocked
	}
	return ResultThrottled
}

func (h *authHandlers) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookie); err == nil {
		if err := h.auth.Logout(r.Context(), c.Value); err != nil {
			h.internalError(w, "logging out", err)
			return
		}
	}
	clearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (h *authHandlers) session(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Log in to continue.")
		return
	}
	sess, err := h.auth.Authenticate(r.Context(), c.Value)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, toSessionJSON(sess))
	case errors.Is(err, auth.ErrSessionInvalid):
		clearSessionCookie(w)
		writeError(w, http.StatusUnauthorized, "Log in to continue.")
	default:
		h.internalError(w, "checking session", err)
	}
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

// clientIP is the throttling key for the connection's remote address: the
// IPv4 address, or the /64 prefix of an IPv6 address (one host usually owns
// a whole /64). Forwarded headers are not trusted (reverse proxies come with
// T6.2).
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return (&net.IPNet{IP: ip.Mask(net.CIDRMask(64, 128)), Mask: net.CIDRMask(64, 128)}).String()
}

// decodeJSON reads one JSON object of at most maxBodyBytes into dst. It
// answers the error itself and returns false when the request is not valid.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Send the request as application/json.")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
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
