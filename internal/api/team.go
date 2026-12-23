package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/desktop"
	"github.com/lumarack/lumarack/internal/teamclient"
)

// The desktop as a client of a team server (R0.12, T141–T146). The app's own
// pages ask here, and this passes the requests on with a session the page
// never sees. What a server answers is data: it gets no header of its own
// into the webview, nothing but JSON as itself, and no route of this app.

// Team is the desktop's team client (teamclient.Service).
type Team interface {
	List() []teamclient.State
	Add(ctx context.Context, actorID, name, url, pin string) (teamclient.Server, error)
	Remove(ctx context.Context, actorID, serverID string) error
	URL(serverID string) (string, error)
	Do(ctx context.Context, serverID string, r teamclient.Request) (*http.Response, error)
	Dial(ctx context.Context, serverID, path, query string, protocols []string) (*websocket.Conn, <-chan struct{}, error)
	SignIn(ctx context.Context, actorID, serverID, username string, password []byte, directory bool) (bool, error)
	SecondStep(ctx context.Context, actorID, serverID, code string) error
	SignInWithBrowser(ctx context.Context, actorID, serverID string) error
	SignOut(ctx context.Context, actorID, serverID string) error
	CloseAll()
}

// teamView is the desktop view of a team server's window.
const teamView = desktop.ViewTeam

const (
	teamPrefix = "/api/desktop/team/{server}/"
	// maxTeamJSON bounds a JSON request passed on: the largest a server
	// takes (imports).
	maxTeamJSON = 32 << 20
	// maxTeamQuery bounds a query string passed on.
	maxTeamQuery = 4 << 10
	// The largest messages of a relayed socket, from the page and from the
	// server.
	maxTeamUp   = 4 << 20
	maxTeamDown = 16 << 20
	// The largest answers passed on. The desktop holds an answer in memory
	// until it is whole (T146).
	maxTeamAnswer   = 32 << 20
	maxTeamDownload = 256 << 20
)

type teamHandlers struct {
	team    Team
	windows DesktopWindows
	open    func(url string) error
	logger  *slog.Logger
	// The answer's limits, lower in tests.
	maxAnswer, maxDownload int64
	stall                  time.Duration
}

// teamList matches a request against a list of patterns, "{name}" standing
// for one segment. It registers no handler: it only answers yes or no.
type teamList []string

func (l teamList) has(method, path string) bool {
	got := strings.Split(path, "/")
	return slices.ContainsFunc(l, func(pattern string) bool {
		m, at, _ := strings.Cut(pattern, " ")
		if m != method {
			return false
		}
		return slices.EqualFunc(strings.Split(at, "/"), got, func(want, is string) bool {
			return want == is || is != "" && strings.HasPrefix(want, "{")
		})
	})
}

func (h *teamHandlers) register(rt *router) {
	if h.maxAnswer == 0 {
		h.maxAnswer, h.maxDownload, h.stall = maxTeamAnswer, maxTeamDownload, streamIdle
	}
	manage := instance(rbac.PermManageVault)
	rt.handle("GET /api/desktop/servers", manage, h.list)
	rt.handle("POST /api/desktop/servers", manage, h.add)
	rt.handle("DELETE /api/desktop/servers/{server}", manage, h.remove)
	rt.handle("POST /api/desktop/servers/{server}/sign-in", manage, h.signIn)
	rt.handle("POST /api/desktop/servers/{server}/sign-in/code", manage, h.secondStep)
	rt.handle("POST /api/desktop/servers/{server}/sign-in/browser", manage, h.browser)
	rt.handle("DELETE /api/desktop/servers/{server}/session", manage, h.signOut)
	rt.handle("POST /api/desktop/servers/{server}/window", manage, h.window)
	rt.handle("POST /api/desktop/servers/{server}/web", manage, h.web)
	rt.relaySocket("GET "+teamPrefix+"socket/{rest...}", manage, h.socket)
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
		rt.relay(m+" "+teamPrefix+"{rest...}", manage, h.proxy)
	}
}

// teamError answers with a message of this app and a code the page branches
// on; a server's own text never comes this way.
func (h *teamHandlers) fail(w http.ResponseWriter, what string, err error) {
	status, code := http.StatusBadGateway, ""
	switch {
	case errors.Is(err, teamclient.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, teamclient.ErrURL), errors.Is(err, teamclient.ErrName):
		status = http.StatusBadRequest
	case errors.Is(err, teamclient.ErrLimit), errors.Is(err, teamclient.ErrDuplicate):
		status = http.StatusConflict
	case errors.Is(err, teamclient.ErrSignedOut):
		// Not 401: that is this app's own session.
		status, code = http.StatusConflict, "team_signed_out"
	case errors.Is(err, teamclient.ErrDirectory):
		status = http.StatusBadGateway
	case errors.Is(err, teamclient.ErrRefused):
		status, code = http.StatusForbidden, "team_refused"
	case errors.Is(err, teamclient.ErrBusy):
		status = http.StatusTooManyRequests
	case errors.Is(err, teamclient.ErrPasswordChange):
		status, code = http.StatusConflict, "team_password_change"
	case errors.Is(err, teamclient.ErrPinChanged):
		code = "team_pin_changed"
	case errors.Is(err, teamclient.ErrCertificate):
		code = "team_certificate"
	case errors.Is(err, teamclient.ErrUnreachable), errors.Is(err, teamclient.ErrNotLumarack),
		errors.Is(err, teamclient.ErrServerTooOld), errors.Is(err, teamclient.ErrServerTooNew):
		code = "team_server"
	default:
		h.logger.Error(what, "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong. See the log for details.")
		return
	}
	msg := err.Error()
	writeJSON(w, status, map[string]string{"error": strings.ToUpper(msg[:1]) + msg[1:] + ".", "code": code})
}

func actorOf(r *http.Request) string {
	sess, _ := sessionFrom(r.Context())
	return sess.User.ID
}

func (h *teamHandlers) list(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"servers": h.team.List()})
}

func (h *teamHandlers) add(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
		URL  string `json:"url"`
		Pin  string `json:"pin"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if len(body.Pin) > 200 {
		writeError(w, http.StatusBadRequest, "That fingerprint is not valid.")
		return
	}
	v, err := h.team.Add(r.Context(), actorOf(r), body.Name, body.URL, body.Pin)
	var cert *teamclient.CertificateError
	switch {
	case errors.As(err, &cert):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "The server's certificate is not trusted.",
			"code": "team_certificate", "fingerprint": cert.Fingerprint, "subject": cert.Subject,
			"issuer": cert.Issuer, "notAfter": cert.NotAfter.UTC().Format(time.RFC3339)})
	case err != nil:
		h.fail(w, "adding a team server", err)
	default:
		writeJSON(w, http.StatusCreated, v)
	}
}

func (h *teamHandlers) remove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("server")
	if err := h.team.Remove(r.Context(), actorOf(r), id); err != nil {
		h.fail(w, "removing a team server", err)
		return
	}
	if h.windows != nil {
		h.windows.Close(id)
	}
	w.WriteHeader(http.StatusNoContent)
}

// teamSignInBody is the sign-in request. It formats and logs redacted.
type teamSignInBody struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// Directory: the password is that of the server's LDAP directory.
	Directory bool `json:"directory"`
}

func (b teamSignInBody) String() string {
	return fmt.Sprintf("api.teamSignInBody{Username:%q Password:%s}", b.Username, redacted)
}

// GoString implements fmt.GoStringer for %#v.
func (b teamSignInBody) GoString() string { return b.String() }

// LogValue implements slog.LogValuer.
func (b teamSignInBody) LogValue() slog.Value { return slog.StringValue(b.String()) }

// Format writes the redacted form for every verb.
func (b teamSignInBody) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// MarshalJSON encodes the redacted form.
func (b teamSignInBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

func (h *teamHandlers) signIn(w http.ResponseWriter, r *http.Request) {
	var body teamSignInBody
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Username == "" || len(body.Username) > 256 || body.Password == "" || len(body.Password) > 1024 {
		writeError(w, http.StatusBadRequest, "Enter the username and the password.")
		return
	}
	password := []byte(body.Password)
	defer clear(password)
	second, err := h.team.SignIn(r.Context(), actorOf(r), r.PathValue("server"), body.Username, password, body.Directory)
	if err != nil {
		h.fail(w, "signing in to a team server", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"secondStep": second})
}

func (h *teamHandlers) secondStep(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Code == "" || len(body.Code) > 64 {
		writeError(w, http.StatusBadRequest, "Enter the code.")
		return
	}
	if err := h.team.SecondStep(r.Context(), actorOf(r), r.PathValue("server"), body.Code); err != nil {
		h.fail(w, "signing in to a team server", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *teamHandlers) browser(w http.ResponseWriter, r *http.Request) {
	if err := h.team.SignInWithBrowser(r.Context(), actorOf(r), r.PathValue("server")); err != nil {
		h.fail(w, "signing in to a team server", err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h *teamHandlers) signOut(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("server")
	if err := h.team.SignOut(r.Context(), actorOf(r), id); err != nil {
		h.fail(w, "signing out of a team server", err)
		return
	}
	if h.windows != nil {
		h.windows.Close(id)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *teamHandlers) window(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("server")
	if _, err := h.team.URL(id); err != nil {
		h.fail(w, "opening a team window", err)
		return
	}
	if h.windows == nil {
		writeError(w, http.StatusNotFound, "This app cannot open another window.")
		return
	}
	switch err := h.windows.Open(teamView, id, nil); {
	case errors.Is(err, desktop.ErrWindowExists):
		writeError(w, http.StatusConflict, "That server's window is open already.")
	case errors.Is(err, desktop.ErrTooManyWindows):
		writeError(w, http.StatusConflict, "Too many windows are open. Close one first.")
	case err != nil:
		h.logger.Error("opening a team window", "err", err)
		writeError(w, http.StatusInternalServerError, "The window could not be opened.")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// web opens the server's own web app in the default browser, for what this
// app leaves to it (BMC panels, Remote Desktop).
func (h *teamHandlers) web(w http.ResponseWriter, r *http.Request) {
	u, err := h.team.URL(r.PathValue("server"))
	if err != nil {
		h.fail(w, "opening a team server", err)
		return
	}
	if h.open == nil || h.open(u+"/") != nil {
		writeError(w, http.StatusInternalServerError, "The browser could not be opened.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// teamPath checks the form of the path asked of a server and returns it with
// its leading slash. Which routes are passed on is in team_routes.go.
func teamPath(rest string) (string, bool) {
	seg := strings.Split(rest, "/")
	if len(seg) < 2 || seg[0] != "api" || len(rest) > 2048 || strings.ContainsAny(rest, "\\%?#") ||
		strings.ContainsFunc(rest, unicode.IsControl) {
		return "", false
	}
	for _, s := range seg {
		if s == "" || s == "." || s == ".." {
			return "", false
		}
	}
	return "/" + rest, true
}

// teamTarget is teamPath with the one path value that holds a slash: the
// range of "DELETE …/discovery/ranges/{cidr}", which is checked and returned
// escaped as well.
func teamTarget(method, rest string) (path, escaped string, ok bool) {
	seg := strings.Split(rest, "/")
	if method == http.MethodDelete && len(seg) == 7 && seg[3] == "discovery" && seg[4] == "ranges" {
		cidr := seg[len(seg)-2] + "/" + seg[len(seg)-1]
		base, ok := teamPath(strings.Join(seg[:len(seg)-2], "/"))
		if _, err := netip.ParsePrefix(cidr); err != nil || !ok || !strings.HasSuffix(base, "/discovery/ranges") {
			path, ok = teamPath(rest)
			return path, "", ok
		}
		return base + "/" + cidr, base + "/" + url.PathEscape(cidr), true
	}
	path, ok = teamPath(rest)
	return path, "", ok
}

const teamWithheldMsg = "Do this in the server’s own web app."

func (h *teamHandlers) proxy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("server")
	path, escaped, ok := teamTarget(r.Method, r.PathValue("rest"))
	if !ok || len(r.URL.RawQuery) > maxTeamQuery {
		writeError(w, http.StatusNotFound, "No such API endpoint.")
		return
	}
	if path == "/api/logout" && r.Method == http.MethodPost {
		h.signOut(w, r)
		return
	}
	listed := path
	if escaped != "" {
		listed = escaped
	}
	if !teamList(teamForwarded).has(r.Method, listed) {
		writeError(w, http.StatusForbidden, teamWithheldMsg)
		return
	}
	in := teamclient.Request{Method: r.Method, Path: path, RawPath: escaped, Query: r.URL.RawQuery}
	if !safeMethod(r.Method) {
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		limit, length := int64(maxTeamJSON), r.ContentLength
		switch {
		case err == nil && media == "application/json":
		case err == nil && media == "application/octet-stream" &&
			(r.Method == http.MethodPut || rawBodyPath(r.Method, path)):
			if r.Method == http.MethodPut {
				limit = maxStreamUpload
			}
			// The Windows webview sends bytes without a length.
			if n, err := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64); length < 0 && err == nil && n >= 0 {
				length = n
			}
		default:
			writeError(w, http.StatusUnsupportedMediaType, "Send the request as application/json.")
			return
		}
		if length > limit {
			writeError(w, http.StatusRequestEntityTooLarge, "The request is too large.")
			return
		}
		in.ContentType, in.Body, in.Length = media, &extending{r: http.MaxBytesReader(w, r.Body, limit), w: w}, length
		if length == 0 {
			in.Body = http.NoBody
		}
	}
	// A server that stops answering, or trickles, is given up.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	slow := time.AfterFunc(h.stall, cancel)
	defer slow.Stop()
	if in.Body != nil && in.Body != http.NoBody {
		in.Body = &moving{r: in.Body, slow: slow, stall: h.stall}
	}
	res, err := h.team.Do(ctx, id, in)
	if err != nil {
		h.fail(w, "asking a team server", err)
		return
	}
	defer func() { _ = res.Body.Close() }()
	res.Body = struct {
		io.Reader
		io.Closer
	}{&moving{r: res.Body, slow: slow, stall: h.stall}, res.Body}
	h.answer(w, r, path, res)
}

// moving puts off giving a server up while bytes move.
type moving struct {
	r     io.Reader
	slow  *time.Timer
	stall time.Duration
}

func (m *moving) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	// A slow trickle is no movement: only a real piece puts it off.
	if n >= 512 || n == len(p) {
		m.slow.Reset(m.stall)
	}
	return n, err
}

// answer passes a server's answer to the page: its status and body, and of
// its headers only what a download needs.
func (h *teamHandlers) answer(w http.ResponseWriter, r *http.Request, path string, res *http.Response) {
	switch {
	case res.StatusCode == http.StatusUnauthorized:
		h.fail(w, "asking a team server", teamclient.ErrSignedOut)
		return
	case res.StatusCode < 200 || res.StatusCode >= 300 && res.StatusCode < 400:
		h.fail(w, "asking a team server", teamclient.ErrNotLumarack)
		return
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	isJSON := err == nil && media == "application/json"
	out := w.Header()
	out.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	if v := res.Header.Get("Retry-After"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 86400 {
			out.Set("Retry-After", strconv.Itoa(n))
		}
	}
	disposition, params, err := mime.ParseMediaType(res.Header.Get("Content-Disposition"))
	if !isJSON || err == nil && disposition == "attachment" {
		name := strings.Map(func(c rune) rune {
			if unicode.IsControl(c) || unicode.In(c, unicode.Cf) || strings.ContainsRune(`/\:*?"<>|`, c) {
				return '_'
			}
			return c
		}, params["filename"])
		if name = strings.TrimLeft(name, ". "); name == "" || len(name) > 200 {
			name = "download"
		}
		out.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	}
	if path == "/api/session" && r.Method == http.MethodGet && res.StatusCode == http.StatusOK {
		// The page's own token takes the place of the server's (T143).
		var body map[string]any
		if !isJSON || json.NewDecoder(io.LimitReader(res.Body, maxBodyBytes)).Decode(&body) != nil {
			h.fail(w, "asking a team server", teamclient.ErrNotLumarack)
			return
		}
		body["csrfToken"] = csrfFrom(r.Context())
		writeJSON(w, http.StatusOK, body)
		return
	}
	if isJSON {
		out.Set("Content-Type", "application/json")
	} else {
		out.Set("Content-Type", "application/octet-stream")
	}
	limit := h.maxDownload
	if isJSON {
		limit = h.maxAnswer
	}
	if res.ContentLength > limit {
		h.logger.Warn("a team server's answer is too large", "path", path)
		writeError(w, http.StatusBadGateway, "The server’s answer is too large for the desktop app. Use its web app.")
		return
	}
	if res.ContentLength >= 0 {
		out.Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
	}
	w.WriteHeader(res.StatusCode)
	n, err := io.Copy(w, &extending{r: io.LimitReader(res.Body, limit+1), w: w})
	if err != nil || n > limit {
		// Never a short answer that looks whole.
		panic(http.ErrAbortHandler)
	}
}

// extending moves the connection's deadlines on while bytes move, as every
// streaming route does.
type extending struct {
	r io.Reader
	w http.ResponseWriter
}

func (e *extending) Read(p []byte) (int, error) {
	rc := http.NewResponseController(e.w)
	_ = rc.SetReadDeadline(time.Now().Add(streamIdle))
	_ = rc.SetWriteDeadline(time.Now().Add(streamIdle))
	return e.r.Read(p)
}

// socket joins the page's WebSocket to one on the server, until either side
// ends or the session here does.
func (h *teamHandlers) socket(w http.ResponseWriter, r *http.Request) {
	path, ok := teamPath(r.PathValue("rest"))
	if !ok || len(r.URL.RawQuery) > maxTeamQuery {
		writeError(w, http.StatusNotFound, "No such API endpoint.")
		return
	}
	if !teamList(teamSockets).has(http.MethodGet, path) {
		writeError(w, http.StatusForbidden, teamWithheldMsg)
		return
	}
	live, _ := liveFrom(r.Context())
	var offered []string
	for _, v := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" && len(offered) < 8 {
				offered = append(offered, p)
			}
		}
	}
	// The upgraded connection lives as long as the context it was dialed
	// with, so the handshake's time limit is a timer that is stopped.
	dctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	defer cancel()
	slow := time.AfterFunc(upgradeTimeout, cancel)
	up, done, err := h.team.Dial(dctx, r.PathValue("server"), path, r.URL.RawQuery, offered)
	slow.Stop()
	if err != nil {
		h.fail(w, "opening a connection on a team server", err)
		return
	}
	defer func() { _ = up.CloseNow() }()
	accept := []string{terminalProtocol}
	if p := up.Subprotocol(); p != "" && slices.Contains(offered, p) {
		accept = []string{p}
	}
	page, err := websocket.Accept(w, r, wsAcceptOptions(r, accept))
	if err != nil {
		return
	}
	defer func() { _ = page.CloseNow() }()
	page.SetReadLimit(maxTeamUp)
	up.SetReadLimit(maxTeamDown)

	ctx, stop := context.WithCancel(context.WithoutCancel(r.Context()))
	defer stop()
	go func() {
		t := time.NewTicker(terminalCheckInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				// Signed out here: the server is told, the sockets end.
				stop()
			case <-t.C:
				if _, err := live.check(ctx, false); err != nil {
					stop()
				}
			}
		}
	}()
	pumped := make(chan struct{})
	go func() {
		defer close(pumped)
		defer stop()
		pump(ctx, up, page)
	}()
	pump(ctx, page, up)
	stop()
	<-pumped
}

// pump copies messages from src to dst until either fails, and passes src's
// close on.
func pump(ctx context.Context, src, dst *websocket.Conn) {
	for {
		kind, b, err := src.Read(ctx)
		if err != nil {
			var closed websocket.CloseError
			if errors.As(err, &closed) && closed.Code != websocket.StatusNoStatusRcvd {
				_ = dst.Close(closed.Code, closed.Reason)
			}
			return
		}
		if dst.Write(ctx, kind, b) != nil {
			return
		}
	}
}
