package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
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

	loginWindow       = 15 * time.Minute
	loginPerUserAndIP = 5
	loginPerIP        = 20
	setupPerIP        = 5
	limiterKeys       = 10000
	// maxInFlight caps login and setup requests being processed at once
	// (each runs Argon2id). Over the cap the server answers 503 at once
	// instead of queueing, so a flood cannot hold every slot.
	maxInFlight = 8
)

// authHandlers serves the setup, login, logout and session endpoints.
type authHandlers struct {
	auth     Auth
	logger   interface{ Error(string, ...any) }
	byUser   *limiter // login attempts per IP and username
	byIP     *limiter // login attempts per IP
	setupIP  *limiter // setup attempts per IP
	inFlight chan struct{}
}

func newAuthHandlers(a Auth, logger interface{ Error(string, ...any) }, now func() time.Time) *authHandlers {
	return &authHandlers{
		auth:     a,
		logger:   logger,
		byUser:   newLimiter(loginPerUserAndIP, loginWindow, limiterKeys, now),
		byIP:     newLimiter(loginPerIP, loginWindow, limiterKeys, now),
		setupIP:  newLimiter(setupPerIP, loginWindow, limiterKeys, now),
		inFlight: make(chan struct{}, maxInFlight),
	}
}

// enter claims an in-flight slot, or answers 503 and returns false.
func (h *authHandlers) enter(w http.ResponseWriter) bool {
	select {
	case h.inFlight <- struct{}{}:
		return true
	default:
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
	if ok, wait := h.setupIP.take(ip); !ok {
		tooMany(w, wait)
		return
	}
	if !h.enter(w) {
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
	ip := clientIP(r)
	// A fixed-size key, however long the submitted username is.
	sum := sha256.Sum256([]byte(strings.ToLower(req.Username)))
	userKey := ip + "\x00" + hex.EncodeToString(sum[:16])
	if ok, wait := h.byIP.take(ip); !ok {
		tooMany(w, wait)
		return
	}
	if ok, wait := h.byUser.take(userKey); !ok {
		tooMany(w, wait)
		return
	}
	if !h.enter(w) {
		return
	}
	defer h.leave()

	token, sess, err := h.auth.Login(r.Context(), req.Username, []byte(req.Password), ip)
	switch {
	case err == nil:
		h.byIP.refund(ip)
		h.byUser.reset(userKey)
		setSessionCookie(w, token)
		writeJSON(w, http.StatusOK, toSessionJSON(sess))
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "The username or password is wrong.")
	default:
		h.internalError(w, "logging in", err)
	}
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
