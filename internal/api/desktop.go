package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/desktop"
)

// DesktopHost is the only host the desktop shell's WebView requests: Wails
// answers http://wails.localhost/ in process, with no socket (T8.D1
// Decision 2).
const DesktopHost = "wails.localhost"

// Desktop is the desktop shell's local mode (internal/desktop). Setting it
// in Config turns on desktop mode: the server answers only DesktopHost
// over http, adds the local user's session to every API request and
// strips cookies both ways, serves the /api/desktop routes, and refuses
// the routes of user management and password login (T60).
type Desktop interface {
	Status(ctx context.Context) (desktop.Status, error)
	Setup(ctx context.Context, passphrase []byte, keychain bool) error
	Lock(ctx context.Context, userID string) error
	SetKeychain(ctx context.Context, userID string, enabled bool, passphrase []byte) error
	SessionToken(ctx context.Context) (string, error)
}

// refusedOnDesktop reports whether pattern is left out in desktop mode:
// password login and web setup (the Windows logon and desktop setup
// replace them), user, membership, session-policy and password-login
// management (one local user, no RBAC UI), and two-factor login. The router
// then answers 404 for them.
func refusedOnDesktop(pattern string) bool {
	switch pattern {
	case "GET /api/setup", "POST /api/setup", "POST /api/login", "POST /api/logout", "POST /api/password",
		"GET /api/admin/session-policy", "PUT /api/admin/session-policy",
		"GET /api/admin/password-login", "PUT /api/admin/password-login":
		return true
	}
	_, path, _ := strings.Cut(pattern, " ")
	return strings.HasPrefix(path, "/api/admin/users") || strings.HasPrefix(path, navigationPrefix) ||
		strings.HasPrefix(path, "/api/auth/") || strings.HasPrefix(path, "/api/admin/directory") ||
		strings.HasPrefix(path, "/api/admin/group-mappings") || strings.HasSuffix(path, "/members") ||
		strings.Contains(path, "/members/") ||
		// The desktop's user has no password, so no second factor (T1.8).
		strings.HasPrefix(path, "/api/totp") || strings.HasPrefix(path, "/api/login/") ||
		strings.HasSuffix(path, "/require-totp") ||
		// Another app signs in to a server, not to this one.
		strings.HasPrefix(path, "/api/desktop-grant") || path == "/api/client-info"
}

// desktopSession adds the desktop's local session to every API request
// and keeps cookies out of the WebView: any Cookie the WebView sends is
// dropped, the session cookie is added from the token in Go memory, and
// Set-Cookie never reaches the WebView. Before desktop setup there is no
// session, and the request goes on without one.
func desktopSession(d Desktop, logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("Cookie")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			token, err := d.SessionToken(r.Context())
			switch {
			case err == nil:
				r.AddCookie(&http.Cookie{Name: SessionCookie, Value: token}) // #nosec G124 -- request side; never sent to the WebView
			case errors.Is(err, desktop.ErrNotSetUp):
			default:
				logger.Error("starting the local session", "err", err)
			}
		}
		nw := &noCookieWriter{ResponseWriter: w}
		// Deferred, so that a panicking handler's Set-Cookie is stripped
		// too before desktopRecover answers.
		defer nw.finish()
		next.ServeHTTP(nw, r)
	})
}

// noCookieWriter drops Set-Cookie before the header is written, however
// that happens: WriteHeader, the first Write, a Flush through
// http.ResponseController, or the end of the handler (see finish).
type noCookieWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *noCookieWriter) strip() {
	if !w.wrote {
		w.wrote = true
		w.Header().Del("Set-Cookie")
	}
}

func (w *noCookieWriter) WriteHeader(code int) {
	w.strip()
	w.ResponseWriter.WriteHeader(code)
}

func (w *noCookieWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// FlushError is what http.ResponseController calls first, before Unwrap.
func (w *noCookieWriter) FlushError() error {
	w.strip()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// finish strips Set-Cookie when the handler returns or panics: from a
// handler that wrote nothing, before the server or Wails sends the header
// on its own, and from one added after the first write, which Wails'
// Windows writer would still send since it applies the header only then.
func (w *noCookieWriter) finish() {
	w.wrote = true
	w.Header().Del("Set-Cookie")
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *noCookieWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// desktopRecover ends a panic in the in-process handler before it reaches
// Wails, whose asset server has no recover: a panic there ends the whole
// desktop process, where net/http would only drop the connection. The
// loopback listener is served by net/http and is not wrapped.
//
// http.ErrAbortHandler (a download failing after its header) is expected
// and only ends the response; any other panic is logged with the request's
// method and path, the panic's type (its value only when it is a runtime
// error, which carries no request data) and the stack, which has no
// argument values beyond raw words.
//
// The response is held until the handler returns (heldWriter), so a
// panic, even midway through a download, is answered with a 500 and none
// of the body: the WebView sees a failed request, not a short file. (A
// handler that returns normally after a failed write still sends what it
// wrote; ending with panic(http.ErrAbortHandler), as the SFTP download
// does, is what marks a response failed.)
// Holding costs no streaming: Wails' Windows writer
// (webview/responsewriter_windows.go) buffers the whole response anyway
// and hands it to WebView2 only when the handler returns.
func desktopRecover(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hw := &heldWriter{ResponseWriter: w}
		defer func() {
			v := recover()
			if v == nil {
				hw.send()
				return
			}
			if v != http.ErrAbortHandler { //nolint:errorlint // net/http compares the same way
				what := fmt.Sprintf("%T", v)
				if re, ok := v.(runtime.Error); ok {
					what = re.Error()
				}
				logger.Error("panic serving request", "method", r.Method, "path", r.URL.Path, "panic", what,
					"stack", string(debug.Stack()))
			}
			hw.abort()
		}()
		next.ServeHTTP(hw, r)
	})
}

// heldWriter keeps the status and body until send or abort. The body is
// kept in the handler's chunks and each is released once handed on, so
// that the response is in memory about once beside Wails' own buffer.
type heldWriter struct {
	http.ResponseWriter
	code   int
	chunks [][]byte
}

// WriteHeader keeps the first final status; Wails cannot send 1xx.
func (w *heldWriter) WriteHeader(code int) {
	if w.code == 0 && code >= 200 {
		w.code = code
	}
}

func (w *heldWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	if len(b) > 0 {
		w.chunks = append(w.chunks, bytes.Clone(b))
	}
	return len(b), nil
}

// FlushError is what http.ResponseController calls first, before Unwrap.
// Nothing can be flushed early: Wails' Windows writer does not flush
// either.
func (w *heldWriter) FlushError() error {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return nil
}

// Unwrap lets http.ResponseController reach the underlying writer, for
// deadlines.
func (w *heldWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// send hands on a response whose handler returned. A handler that wrote
// nothing hands on nothing, and Wails answers as it did before.
func (w *heldWriter) send() {
	if w.code == 0 {
		return
	}
	w.ResponseWriter.WriteHeader(w.code)
	for i, c := range w.chunks {
		w.chunks[i] = nil
		if _, err := w.ResponseWriter.Write(c); err != nil {
			break
		}
	}
	w.chunks = nil
}

// abort answers a request whose handler panicked with a 500, dropping
// what it wrote and the headers that described that body.
func (w *heldWriter) abort() {
	w.chunks = nil
	for _, k := range []string{"Content-Length", "Content-Disposition", "Content-Encoding", "Content-Range"} {
		w.Header().Del(k)
	}
	writeError(w.ResponseWriter, http.StatusInternalServerError, "Something went wrong. Try again.")
}

type desktopHandlers struct {
	d       Desktop
	logger  *slog.Logger
	tickets *socketTickets
	// isWebSocketRoute says whether a request matches a declared WebSocket
	// route: tickets are issued for those only.
	isWebSocketRoute func(*http.Request) bool
	// direct returns the ws://127.0.0.1:<port> base the page opens sockets
	// on (macOS and Linux), or nil on Windows.
	direct func() string
	// onLock ends what the locking session holds open.
	onLock func(ref string)
	// vault holds the limits every check of the passphrase shares (T6).
	vault *vaultHandlers
}

func (h *desktopHandlers) register(rt *router) {
	rt.handle("GET /api/desktop", public(), h.status)
	rt.handle("POST /api/desktop/setup", public(), h.setup)
	rt.handle("POST /api/desktop/lock", instance(rbac.PermManageVault), h.lock)
	rt.handle("PUT /api/desktop/keychain", instance(rbac.PermManageVault), h.keychain)
	rt.handle("POST /api/desktop/socket-ticket", authenticated(), h.socketTicket)
}

type desktopStatusJSON struct {
	SetupRequired     bool   `json:"setupRequired"`
	KeychainAvailable bool   `json:"keychainAvailable"`
	KeychainEnabled   bool   `json:"keychainEnabled"`
	Vault             string `json:"vault"`
}

// status says whether desktop setup is needed and the keychain's state.
// It is public: before setup there is no session, and only the WebView
// reaches the desktop's handler.
func (h *desktopHandlers) status(w http.ResponseWriter, r *http.Request) {
	st, err := h.d.Status(r.Context())
	if err != nil {
		h.internalError(w, "reading desktop status", err)
		return
	}
	writeJSON(w, http.StatusOK, desktopStatusJSON{SetupRequired: st.SetupRequired, KeychainAvailable: st.KeychainAvailable,
		KeychainEnabled: st.KeychainEnabled, Vault: st.Vault.String()})
}

// desktopSetupBody is the POST /api/desktop/setup request. It formats and
// logs redacted.
type desktopSetupBody struct {
	Passphrase string `json:"passphrase"`
	Keychain   bool   `json:"keychain"`
}

func (b desktopSetupBody) String() string {
	return fmt.Sprintf("api.desktopSetupBody{Passphrase:%s Keychain:%t}", redacted, b.Keychain)
}

// GoString implements fmt.GoStringer for %#v.
func (b desktopSetupBody) GoString() string { return b.String() }

// LogValue implements slog.LogValuer.
func (b desktopSetupBody) LogValue() slog.Value {
	return slog.GroupValue(slog.String("passphrase", redacted), slog.Bool("keychain", b.Keychain))
}

// Format writes the redacted form for every verb.
func (b desktopSetupBody) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// MarshalJSON encodes the redacted form.
func (b desktopSetupBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

type desktopSetupJSON struct {
	KeychainEnabled bool   `json:"keychainEnabled"`
	Warning         string `json:"warning,omitempty"`
}

// setup runs desktop first-run setup. It needs no session or setup token:
// it works only while no user exists, and only the WebView reaches the
// desktop's handler, which has no socket (T8.D1 Decision 2, T61). The
// Origin and JSON checks still apply.
func (h *desktopHandlers) setup(w http.ResponseWriter, r *http.Request) {
	var body desktopSetupBody
	if !decodeJSON(w, r, &body) {
		return
	}
	// Wiping the passphrase is not attempted: the request body buffer and
	// the decoded string keep their own copies (as with login, T1.2b).
	err := h.d.Setup(r.Context(), []byte(body.Passphrase), body.Keychain)
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, desktopSetupJSON{KeychainEnabled: body.Keychain})
	case errors.Is(err, desktop.ErrKeychainFailed):
		h.logger.Error("turning on the keychain at setup", "err", err)
		writeJSON(w, http.StatusCreated, desktopSetupJSON{Warning: "The vault is set up, but the system keychain could not store " +
			"the unseal key. Unseal with your passphrase, and try turning the keychain on again under Administration."})
	case errors.Is(err, desktop.ErrSetupDone):
		writeError(w, http.StatusConflict, "Setup is already complete.")
	case errors.Is(err, desktop.ErrKeychainUnavailable):
		writeError(w, http.StatusConflict, "The system keychain (Windows Credential Manager or Linux Secret Service) is not available. Set up without it.")
	case errors.Is(err, vault.ErrEmptyPassphrase), errors.Is(err, vault.ErrWeakPassphrase):
		writeError(w, http.StatusBadRequest, fmt.Sprintf("The unseal passphrase must be at least %d bytes long.", vault.MinPassphraseLen))
	case errors.Is(err, vault.ErrPassphraseTooLong):
		writeError(w, http.StatusBadRequest, fmt.Sprintf("The unseal passphrase must be at most %d bytes long.", vault.MaxPassphraseLen))
	default:
		h.internalError(w, "desktop setup", err)
	}
}

// lock seals the vault.
func (h *desktopHandlers) lock(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	err := h.d.Lock(r.Context(), sess.User.ID)
	if live, ok := liveFrom(r.Context()); ok && h.onLock != nil {
		h.onLock(live.key)
	}
	if err != nil {
		// Sealed either way; only the event is missing.
		h.internalError(w, "locking", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// desktopKeychainBody is the PUT /api/desktop/keychain request. It formats
// and logs redacted.
type desktopKeychainBody struct {
	Enabled    bool   `json:"enabled"`
	Passphrase string `json:"passphrase"`
}

func (b desktopKeychainBody) String() string {
	return fmt.Sprintf("api.desktopKeychainBody{Enabled:%t Passphrase:%s}", b.Enabled, redacted)
}

// GoString implements fmt.GoStringer for %#v.
func (b desktopKeychainBody) GoString() string { return b.String() }

// LogValue implements slog.LogValuer.
func (b desktopKeychainBody) LogValue() slog.Value {
	return slog.GroupValue(slog.Bool("enabled", b.Enabled), slog.String("passphrase", redacted))
}

// Format writes the redacted form for every verb.
func (b desktopKeychainBody) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// MarshalJSON encodes the redacted form.
func (b desktopKeychainBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

// keychain turns the keychain on (with the passphrase) or off.
func (h *desktopHandlers) keychain(w http.ResponseWriter, r *http.Request) {
	var body desktopKeychainBody
	if !decodeJSON(w, r, &body) {
		return
	}
	sess, _ := sessionFrom(r.Context())
	settle := func(error) {}
	if body.Enabled && h.vault != nil {
		// It proves the passphrase, so it counts as every such attempt does.
		at := unsealAttempt{userID: sess.User.ID, ip: clientIP(r), action: desktop.ActionKeychain}
		ipTry, allTry, giveBack, ok := h.vault.admit(r.Context(), w, at)
		if !ok {
			return
		}
		defer func() { <-h.vault.inFlight }()
		settle = func(err error) {
			if errors.Is(err, desktop.ErrWrongPassphrase) {
				h.vault.failed(r.Context(), at, ipTry, allTry)
				return
			}
			giveBack()
		}
	}
	err := h.d.SetKeychain(r.Context(), sess.User.ID, body.Enabled, []byte(body.Passphrase))
	settle(err)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, desktop.ErrWrongPassphrase):
		writeError(w, http.StatusBadRequest, "The unseal passphrase is wrong.")
	case errors.Is(err, desktop.ErrTooSoon):
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusTooManyRequests, "Wait a moment before trying again.")
	case errors.Is(err, vault.ErrSealed):
		writeError(w, http.StatusLocked, "Unseal the vault first.")
	case errors.Is(err, vault.ErrSlotExists):
		writeError(w, http.StatusConflict, "The keychain is already on.")
	case errors.Is(err, desktop.ErrKeychainUnavailable):
		writeError(w, http.StatusConflict, "The system keychain (Windows Credential Manager or Linux Secret Service) is not available.")
	case errors.Is(err, desktop.ErrNotSetUp):
		writeError(w, http.StatusConflict, "Complete setup first.")
	default:
		h.internalError(w, "changing the keychain", err)
	}
}

func (h *desktopHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong. Try again.")
}
