package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Authorizer is what the HTTP layer needs from the rbac service.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

type accessKind int

const (
	accessUndeclared accessKind = iota
	accessPublic
	accessAuthenticated
	accessInstance
	accessWorkspace
	// accessNavigation is a browser navigation outside /api/ (T10.3b): the
	// OIDC start and callback. See navigation.
	accessNavigation
)

// access declares who may call a route. Every route has one (T13).
type access struct {
	kind accessKind
	perm rbac.Permission
	// scoped marks a workspace route reviewed to serve folder-scoped
	// members (T10.1): its handler lists through rbac.Visible or checks
	// the object named by object with rbac.AuthorizeHost or
	// AuthorizeFolder. On every other route rbac.Authorize refuses them.
	scoped bool
	object scopedObject
}

// scopedObject is what a scoped route's handler authorizes for a
// folder-scoped member: a listing through a visible set, or the host or
// folder named by a path value.
type scopedObject struct {
	kind      string // "list", "query", "create", "host" or "folder"
	pathValue string
}

// scopedList: the handler lists through the request's visible set only;
// the route is a GET and carries no {host} or {folder}.
func (a access) scopedList() access {
	a.scoped, a.object = true, scopedObject{kind: "list"}
	return a
}

// scopedQuery: a POST that only reads, with its query in the body (a host
// filter), and lists through the request's visible set only. Its body names
// no object the handler acts on: anything it names (a folder in a filter)
// only narrows the visible set's listing, so a hidden one matches nothing.
// It carries no {host} or {folder}.
func (a access) scopedQuery() access {
	a.scoped, a.object = true, scopedObject{kind: "query"}
	return a
}

// scopedCreate: a POST that creates a host or folder in the folder its body
// names (T10.1b1b). The router checks no object; the core service checks
// edit on the named folder (org.AuthorizeFolderEdit) before it reads
// anything, so a hidden folder answers as a missing one and the top level
// refuses scoped members. It carries no {host} or {folder}.
func (a access) scopedCreate() access {
	a.scoped, a.object = true, scopedObject{kind: "create"}
	return a
}

// scopedOwn (T10.1b2c): the handler serves the caller's own objects (their
// runs, recordings, personal macros and layouts, and the workspace's shared
// macros, which name no host), or checks each host it touches with
// rbac.CheckHost (a run's or a preview's hosts, a MultiExec member's host).
// The router checks no permission for it, and the core service refuses
// anything else as a missing object. Its path may carry {host} or {run}:
// the handler checks the caller's object, not the host, so a host an own
// run once used stays readable to its owner (Decision 6, residual L4).
func (a access) scopedOwn() access {
	a.scoped, a.object = true, scopedObject{kind: "own"}
	return a
}

// scopedHost: the handler passes the path value pv to rbac.AuthorizeHost.
func (a access) scopedHost(pv string) access {
	a.scoped, a.object = true, scopedObject{kind: "host", pathValue: pv}
	return a
}

// scopedFolder: the handler passes the path value pv to
// rbac.AuthorizeFolder.
func (a access) scopedFolder(pv string) access {
	a.scoped, a.object = true, scopedObject{kind: "folder", pathValue: pv}
	return a
}

// scopedPermissions are the permissions a folder grant can give; a route
// that needs any other cannot serve scoped members.
var scopedPermissions = map[rbac.Permission]bool{
	rbac.PermView: true, rbac.PermConnect: true, rbac.PermPower: true, rbac.PermEdit: true, rbac.PermRunFleet: true,
	rbac.PermViewServerTools: true, rbac.PermChangeServerTools: true, rbac.PermUseSudo: true,
}

// public: anyone, without a session.
func public() access { return access{kind: accessPublic} }

// authenticated: any user with a valid session.
func authenticated() access { return access{kind: accessAuthenticated} }

// instance: users holding the instance permission p.
func instance(p rbac.Permission) access { return access{kind: accessInstance, perm: p} }

// navigation: a GET under /auth/oidc/ that a browser navigates to, outside
// /api/ because the identity provider's redirect back is a cross-site
// top-level navigation, which fetchSiteGuard refuses on /api/ and which does
// not carry SameSite=Strict cookies. The route has no session: its handler
// checks the attempt cookie and state itself (T10.3 decision 1), and it is
// never served on BMC hosts nor in desktop mode.
func navigation() access { return access{kind: accessNavigation} }

// workspace: members of the {workspace} in the path whose role grants p.
func workspace(p rbac.Permission) access { return access{kind: accessWorkspace, perm: p} }

func (a access) String() string {
	switch a.kind {
	case accessPublic:
		return "public"
	case accessNavigation:
		return "navigation"
	case accessAuthenticated:
		return "authenticated"
	case accessInstance:
		return "instance(" + string(a.perm) + ")"
	case accessWorkspace:
		s := "workspace(" + string(a.perm) + ")"
		if a.scoped {
			s += ".scoped(" + a.object.kind
			if a.object.pathValue != "" {
				s += " {" + a.object.pathValue + "}"
			}
			s += ")"
		}
		return s
	default:
		return "undeclared"
	}
}

// navigationPrefix is the only path navigation routes may have.
const navigationPrefix = "/auth/oidc/"

// workspacePathValue is the path wildcard that names the workspace.
const workspacePathValue = "workspace"

type route struct {
	pattern string
	access  access
}

// router is the only way handlers are added to the API mux. It authenticates
// and authorizes each request before the handler runs.
type router struct {
	mux    *http.ServeMux
	auth   Auth
	rbac   Authorizer
	audit  AuditLog
	denied *refusalGate // limits denial events per user, route and reason
	logger *slog.Logger
	routes []route
	// origins are checked on WebSocket upgrades, which are GET requests
	// that originGuard lets through.
	origins origins
	// wsRoutes are the WebSocket routes, served outside the API's
	// request timeout.
	wsRoutes []string
	// streamRoutes are the streaming download and upload routes, also
	// served outside the API's request timeout.
	streamRoutes []string
	// desktop leaves out the routes refusedOnDesktop names (T8.D1).
	desktop bool
	// navRoutes are the navigation route patterns, served outside /api/.
	navRoutes []string
}

// newRouter returns a router on its own mux. The mux is reachable only
// through the router's methods.
func newRouter(a Auth, authz Authorizer, log AuditLog, logger *slog.Logger, now func() time.Time) *router {
	return &router{mux: http.NewServeMux(), auth: a, rbac: authz, audit: log,
		denied: newRefusalGate(refusalEventWindow, limiterKeys, now), logger: logger}
}

// ServeHTTP serves the registered routes.
func (rt *router) ServeHTTP(w http.ResponseWriter, r *http.Request) { rt.mux.ServeHTTP(w, r) }

// notFound answers 404 for unknown API paths instead of falling back to the UI.
func (rt *router) notFound() {
	rt.mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "No such API endpoint.")
	})
}

type (
	sessionKey   struct{}
	workspaceKey struct{}
	csrfKey      struct{}
	liveKey      struct{}
)

// liveFrom returns the live session of the request, for handlers whose
// work outlives it. It is set for every route that is not public.
func liveFrom(ctx context.Context) (liveSession, bool) {
	l, ok := ctx.Value(liveKey{}).(liveSession)
	return l, ok
}

// sessionFrom returns the session the router authenticated. It is set for
// every route that is not public.
func sessionFrom(ctx context.Context) (auth.Session, bool) {
	s, ok := ctx.Value(sessionKey{}).(auth.Session)
	return s, ok
}

// workspaceFrom returns the workspace ID the router authorized. It is set
// only for workspace routes and is the only source of workspace_id that
// their handlers may use (T12): never a query parameter or body field.
func workspaceFrom(ctx context.Context) (string, bool) {
	ws, ok := ctx.Value(workspaceKey{}).(string)
	return ws, ok
}

// csrfFrom returns the CSRF token of the session the router
// authenticated. It is set for every route that is not public.
func csrfFrom(ctx context.Context) string {
	tok, _ := ctx.Value(csrfKey{}).(string)
	return tok
}

// handle registers h for pattern ("METHOD /path") behind a. It panics on an
// undeclared access, a pattern without a method, or a workspace route
// without a {workspace} wildcard: these are programming errors.
func (rt *router) handle(pattern string, a access, h http.HandlerFunc) {
	if rt.desktop && refusedOnDesktop(pattern) {
		return // answered by notFound (T8.D1 Decision 4)
	}
	rt.declare(pattern, a)
	if a.kind == accessNavigation {
		rt.navRoutes = append(rt.navRoutes, pattern)
		rt.mux.HandleFunc(pattern, h)
		return
	}
	if a.kind == accessPublic {
		rt.mux.HandleFunc(pattern, h)
		return
	}
	rt.mux.HandleFunc(pattern, rt.guarded(pattern, a, h))
}

// declare checks and records a route's declaration.
func (rt *router) declare(pattern string, a access) {
	method, path, ok := strings.Cut(pattern, " ")
	if a.kind == accessNavigation {
		if method != http.MethodGet || !strings.HasPrefix(path, navigationPrefix) {
			panic(fmt.Sprintf("api: navigation route %q must be a GET under %s", pattern, navigationPrefix))
		}
	} else if !ok || method == "" || !strings.HasPrefix(path, "/api/") {
		panic(fmt.Sprintf("api: route %q needs a method and an /api/ path", pattern))
	}
	switch a.kind {
	case accessPublic, accessAuthenticated, accessNavigation:
	case accessInstance:
		if !a.perm.IsInstance() {
			panic(fmt.Sprintf("api: route %q: %q is not an instance permission", pattern, a.perm))
		}
	case accessWorkspace:
		if !a.perm.IsWorkspace() {
			panic(fmt.Sprintf("api: route %q: %q is not a workspace permission", pattern, a.perm))
		}
		if !strings.Contains(path, "{"+workspacePathValue+"}") {
			panic(fmt.Sprintf("api: workspace route %q needs a {%s} wildcard", pattern, workspacePathValue))
		}
		if a.scoped {
			declareScoped(pattern, path, a)
		}
	default:
		panic(fmt.Sprintf("api: route %q has no access declaration", pattern))
	}
	if a.scoped && a.kind != accessWorkspace {
		panic(fmt.Sprintf("api: route %q: only workspace routes can be scoped", pattern))
	}
	if a.kind == accessPublic && !safeMethod(method) && !publicWrites[pattern] {
		panic(fmt.Sprintf("api: public write %q gets no CSRF check; add it to publicWrites only after review", pattern))
	}
	rt.routes = append(rt.routes, route{pattern: pattern, access: a})
}

// declareScoped checks a scoped route (T10.1): a permission a folder grant
// can give, and for a route that carries {host} or {folder}, the path
// value its handler authorizes, which must be one the route has.
func declareScoped(pattern, path string, a access) {
	if !scopedPermissions[a.perm] {
		panic(fmt.Sprintf("api: route %q: %q is never held by a folder-scoped member", pattern, a.perm))
	}
	carries := strings.Contains(path, "{host}") || strings.Contains(path, "{folder}")
	switch a.object.kind {
	case "list", "query":
		// A write names its objects in the body; it needs a declaration
		// kind of its own, reviewed for that (T10.1b1b). A query is a POST
		// that only reads.
		method, _, _ := strings.Cut(pattern, " ")
		if a.object.kind == "list" && method != http.MethodGet {
			panic(fmt.Sprintf("api: scoped list route %q must be a GET", pattern))
		}
		if a.object.kind == "query" && method != http.MethodPost {
			panic(fmt.Sprintf("api: scoped query route %q must be a POST", pattern))
		}
		// The router checks no permission for a scoped listing, and the
		// visible set is what the member may view: nothing more.
		if a.perm != rbac.PermView {
			panic(fmt.Sprintf("api: scoped listing %q must need view", pattern))
		}
		if carries {
			panic(fmt.Sprintf("api: scoped route %q carries {host} or {folder}; declare which one the handler authorizes", pattern))
		}
	case "own":
		// Any carried path value is the caller's own object's; the handler
		// authorizes no host by it (see scopedOwn).
	case "create":
		// A create needs edit on the folder its body names, which the core
		// service checks; nothing else is reviewed to work that way.
		method, _, _ := strings.Cut(pattern, " ")
		if method != http.MethodPost || a.perm != rbac.PermEdit {
			panic(fmt.Sprintf("api: scoped create route %q must be a POST that needs edit", pattern))
		}
		if carries {
			panic(fmt.Sprintf("api: scoped create route %q carries {host} or {folder}", pattern))
		}
	case "host", "folder":
		if a.object.pathValue == "" || !strings.Contains(path, "{"+a.object.pathValue+"}") {
			panic(fmt.Sprintf("api: scoped route %q authorizes {%s}, which it does not carry", pattern, a.object.pathValue))
		}
	default:
		panic(fmt.Sprintf("api: scoped route %q declares no object", pattern))
	}
}

// guarded wraps h in the checks of every authenticated route: the session
// cookie, CSRF on writes, the password-change gate and rbac.
func (rt *router) guarded(pattern string, a access, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, token, ok := rt.authenticate(w, r)
		if !ok {
			return
		}
		// Every write on an authenticated route needs the session's CSRF
		// token (T19), checked here so that no handler can forget it.
		if !safeMethod(r.Method) {
			if reason := csrfCheck(r, token); reason != "" {
				rt.logger.Info("csrf token rejected", "user_id", sess.User.ID, "route", r.Pattern, "reason", reason)
				writeError(w, http.StatusForbidden, csrfRejectedMsg)
				return
			}
		}
		// A reset password must be replaced before anything else (T1.6).
		if sess.User.PasswordChangeRequired && !passwordChangeRoutes[pattern] {
			rt.deny(r, sess, a, "", "password_change_required")
			writeError(w, http.StatusForbidden, passwordChangeRequiredMsg)
			return
		}
		if !rt.authorize(w, r, sess, a) {
			return
		}
		ctx, ok := rt.withVisible(w, r, sess, a)
		if !ok {
			return
		}
		ctx = context.WithValue(ctx, sessionKey{}, sess)
		ctx = context.WithValue(ctx, csrfKey{}, csrfToken(token))
		live := rt.live(token)
		ctx = withKeySession(context.WithValue(ctx, liveKey{}, live), live)
		if a.kind == accessWorkspace {
			ctx = context.WithValue(ctx, workspaceKey{}, r.PathValue(workspacePathValue))
		}
		h(w, r.WithContext(ctx))
	}
}

// live returns the live session of token.
func (rt *router) live(token string) liveSession {
	a := rt.auth
	return liveSession{key: sessionRef(token), desktop: rt.desktop, check: func(ctx context.Context, active bool) (auth.Session, error) {
		if active {
			return a.Authenticate(ctx, token)
		}
		return a.Check(ctx, token)
	}}
}

// withKeySession lets the connections made in ctx use the SSH keys that the
// session opened (T221). The desktop app has one such session for as long as
// it runs unlocked.
func withKeySession(ctx context.Context, live liveSession) context.Context {
	if live.desktop {
		return credential.WithKeySession(ctx, credential.KeySession{ID: desktopKeySession})
	}
	return credential.WithKeySession(ctx, credential.KeySession{ID: live.key, Alive: func(ctx context.Context) bool {
		_, err := live.check(ctx, false)
		return err == nil
	}})
}

// streamIdle is the first read and write deadline of a streaming route;
// its handler extends them while data moves.
const streamIdle = 60 * time.Second

// stream registers h for a streaming download (GET) or upload (PUT) on a
// workspace route, served outside the API's request timeout with its own
// deadlines. Before the session is touched, a download must be a
// same-origin request by Sec-Fetch-Site, since a GET gets no Origin or
// CSRF check and BMC subdomains are same-site (T25); an upload must be
// application/octet-stream with a declared length of at most
// maxStreamUpload; a POST is a small JSON request (the desktop's Save
// panel). Then the checks of every route apply, CSRF included for
// uploads (T13, T19); originGuard checks an upload's Origin. An instance
// route may stream downloads only (the encrypted backup, T6.1d2).
func (rt *router) stream(pattern string, a access, h http.HandlerFunc) {
	method, _, _ := strings.Cut(pattern, " ")
	workspaceRoute := a.kind == accessWorkspace && (method == http.MethodGet || method == http.MethodPut || method == http.MethodPost)
	// A desktop POST that waits for a dialog of the operating system.
	instanceDownload := a.kind == accessInstance && (method == http.MethodGet || method == http.MethodPost && rt.desktop)
	if !workspaceRoute && !instanceDownload {
		panic(fmt.Sprintf("api: stream route %q must be a GET, PUT or POST workspace route or a GET instance route", pattern))
	}
	rt.declare(pattern, a)
	rt.streamRoutes = append(rt.streamRoutes, pattern)
	next := rt.guarded(pattern, a, h)
	rt.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(streamIdle))
		_ = rc.SetWriteDeadline(time.Now().Add(streamIdle))
		switch r.Method {
		case http.MethodGet:
			if !sameOriginFetch(r, rt.desktop) {
				writeError(w, http.StatusForbidden, "The request did not come from this site.")
				return
			}
		case http.MethodPost:
			// A small JSON request whose answer waits for the user (the
			// desktop's Save panel): bounded, and never a file upload.
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mediaType != "application/json" {
				writeError(w, http.StatusUnsupportedMediaType, "Send the request as application/json.")
				return
			}
			// The Windows webview sends no Content-Length, so on the desktop
			// the length may be unknown; the body is bounded either way.
			if r.ContentLength > maxBodyBytes || r.ContentLength < 0 && !rt.desktop {
				writeError(w, http.StatusRequestEntityTooLarge, "The request is too large.")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		case http.MethodPut:
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			// The Windows webview sends bytes without a length: the desktop
			// takes the page's size, and the handler reads no more than it.
			if rt.desktop && r.ContentLength < 0 {
				if n, err := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64); err == nil && n >= 0 {
					r.ContentLength = n
				}
			}
			switch {
			case err != nil || mediaType != "application/octet-stream":
				writeError(w, http.StatusUnsupportedMediaType, "Send the file as application/octet-stream.")
				return
			case r.ContentLength < 0:
				writeError(w, http.StatusLengthRequired, "The upload needs a Content-Length.")
				return
			case r.ContentLength > maxStreamUpload:
				writeError(w, http.StatusRequestEntityTooLarge, msgUploadTooLarge)
				return
			}
		default:
			w.Header().Set("Allow", method)
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed.")
			return
		}
		next(w, r)
	})
}

// sameOriginFetch reports whether a GET says it came from this site. On
// desktop, WebView2 does not hand Sec-Fetch-Site to the in-process handler,
// so a missing header is accepted there: no other origin can load in the
// WebView (T59), and the host check still applies. A header that is sent
// must still say same-origin.
func sameOriginFetch(r *http.Request, desktop bool) bool {
	v := r.Header.Values("Sec-Fetch-Site")
	if desktop && len(v) == 0 {
		return true
	}
	return len(v) == 1 && v[0] == "same-origin"
}

// liveSession lets a long-lived handler check its session again.
type liveSession struct {
	// key names the session in the terminal registry: a hash of its token.
	key string
	// desktop marks the desktop app's local session.
	desktop bool
	// check returns the session if it is still valid. active marks it
	// used, which restarts its idle time; otherwise it is only read.
	check func(ctx context.Context, active bool) (auth.Session, error)
}

// wsHandler serves an upgraded WebSocket route.
type wsHandler func(w http.ResponseWriter, r *http.Request, live liveSession)

// upgradeTimeout bounds the checks before a WebSocket upgrade.
const upgradeTimeout = 10 * time.Second

// websocket registers h for a WebSocket route: a GET on a workspace route.
// Before h runs, the request must be a WebSocket upgrade from exactly one
// allowed origin (T19, T25), carry the session cookie and the session's
// CSRF token as a subprotocol (browsers send no custom headers on an
// upgrade), and pass the same password-change and rbac checks as any route
// (T13). The route is served without the API's request timeout; h bounds
// its own connection.
func (rt *router) websocket(pattern string, a access, h wsHandler) {
	method, path, _ := strings.Cut(pattern, " ")
	if method != http.MethodGet || a.kind != accessWorkspace || !a.perm.IsWorkspace() ||
		!strings.HasPrefix(path, "/api/") || !strings.Contains(path, "{"+workspacePathValue+"}") {
		panic(fmt.Sprintf("api: WebSocket route %q must be a GET workspace route", pattern))
	}
	if a.scoped {
		declareScoped(pattern, path, a)
	}
	rt.routes = append(rt.routes, route{pattern: pattern, access: a})
	rt.wsRoutes = append(rt.wsRoutes, pattern)
	rt.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), upgradeTimeout)
		defer cancel()
		r = r.WithContext(ctx)
		sess, token, ok := rt.upgradable(w, r, a)
		if !ok {
			return
		}
		vctx, ok := rt.withVisible(w, r.WithContext(ctx), sess, a)
		if !ok {
			return
		}
		ctx = context.WithValue(vctx, sessionKey{}, sess)
		ctx = context.WithValue(ctx, workspaceKey{}, r.PathValue(workspacePathValue))
		live := rt.live(token)
		h(w, r.WithContext(withKeySession(ctx, live)), live)
	})
}

// upgradable runs every check of a WebSocket upgrade, or answers why not.
func (rt *router) upgradable(w http.ResponseWriter, r *http.Request, a access) (auth.Session, string, bool) {
	// Upgrade and Origin come first, so that a foreign page or a BMC
	// subdomain never touches the session (last_seen) or its audit.
	if !isWebSocketUpgrade(r) {
		writeError(w, http.StatusBadRequest, "This endpoint expects a WebSocket connection.")
		return auth.Session{}, "", false
	}
	if o := r.Header.Values("Origin"); len(o) != 1 || !rt.origins.allowedOrigin(o[0]) {
		writeError(w, http.StatusForbidden, "The request did not come from this site.")
		return auth.Session{}, "", false
	}
	sess, token, ok := rt.authenticate(w, r)
	if !ok {
		return auth.Session{}, "", false
	}
	if sess.User.PasswordChangeRequired {
		rt.deny(r, sess, a, "", "password_change_required")
		writeError(w, http.StatusForbidden, passwordChangeRequiredMsg)
		return auth.Session{}, "", false
	}
	if reason := csrfProtocolCheck(r, token); reason != "" {
		rt.logger.Info("csrf token rejected", "user_id", sess.User.ID, "route", r.Pattern, "reason", reason)
		writeError(w, http.StatusForbidden, csrfRejectedMsg)
		return auth.Session{}, "", false
	}
	// A socket ticket belongs to the session it was issued to.
	if ref, ok := ticketRefFrom(r); ok && ref != sessionRef(token) {
		writeError(w, http.StatusForbidden, "The connection was not authorized. Try again.")
		return auth.Session{}, "", false
	}
	if !rt.authorize(w, r, sess, a) {
		return auth.Session{}, "", false
	}
	return sess, token, true
}

// relaySocket registers h for a WebSocket the desktop passes on to a team
// server: an instance route with the checks of every upgrade.
func (rt *router) relaySocket(pattern string, a access, h http.HandlerFunc) {
	method, path, _ := strings.Cut(pattern, " ")
	if method != http.MethodGet || a.kind != accessInstance || !strings.HasPrefix(path, "/api/") || !rt.desktop {
		panic(fmt.Sprintf("api: relayed WebSocket route %q must be a desktop instance GET", pattern))
	}
	rt.declare(pattern, a)
	rt.wsRoutes = append(rt.wsRoutes, pattern)
	rt.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), upgradeTimeout)
		_, token, ok := rt.upgradable(w, r.WithContext(ctx), a)
		cancel()
		if !ok {
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), liveKey{}, rt.live(token))))
	})
}

// relay registers h for requests the desktop passes on to a team server:
// instance routes served outside the request timeout, which the team
// server's own limits replace. A read gets no Origin or CSRF check, so it
// must be same-origin by Sec-Fetch-Site; a write takes what every route
// takes (T13, T19).
func (rt *router) relay(pattern string, a access, h http.HandlerFunc) {
	method, path, _ := strings.Cut(pattern, " ")
	if a.kind != accessInstance || !strings.HasPrefix(path, "/api/") || !rt.desktop {
		panic(fmt.Sprintf("api: relay route %q must be a desktop instance route", pattern))
	}
	rt.declare(pattern, a)
	rt.streamRoutes = append(rt.streamRoutes, pattern)
	next := rt.guarded(pattern, a, h)
	rt.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(streamIdle))
		_ = rc.SetWriteDeadline(time.Now().Add(streamIdle))
		if method == http.MethodGet {
			if !sameOriginFetch(r, rt.desktop) {
				writeError(w, http.StatusForbidden, "The request did not come from this site.")
				return
			}
		}
		next(w, r)
	})
}

// isDownloadRoute reports whether r matches a GET route that streams its
// answer: a download, or whatever a team server is asked for.
func (rt *router) isDownloadRoute(r *http.Request) bool {
	_, pattern := rt.mux.Handler(r)
	return strings.HasPrefix(pattern, "GET ") && slices.Contains(rt.streamRoutes, pattern)
}

// isWebSocketRoute reports whether r matches a declared WebSocket route.
func (rt *router) isWebSocketRoute(r *http.Request) bool {
	_, pattern := rt.mux.Handler(r)
	return pattern != "" && slices.Contains(rt.wsRoutes, pattern)
}

// isWebSocketUpgrade reports whether r asks for a WebSocket upgrade.
func isWebSocketUpgrade(r *http.Request) bool {
	return headerHasToken(r.Header, "Connection", "upgrade") && headerHasToken(r.Header, "Upgrade", "websocket")
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// sessionRef names a session without its token: the token's SHA-256.
func sessionRef(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// publicWrites are the only state-changing routes without a session, so
// without the router's CSRF check (T19): setup and login have no session
// yet, and logout checks the token itself. Keep this list short and
// reviewed.
var publicWrites = map[string]bool{
	"POST /api/setup":  true,
	"POST /api/login":  true,
	"POST /api/logout": true,
	// A login like the one above, checked by the directory (R0.13).
	"POST /api/login/directory": true,
	// The second step of a login (T1.8): the pending login's Strict cookie
	// and the Origin check; neither has a session to protect yet.
	"POST /api/login/totp":        true,
	"POST /api/login/totp/unseal": true,
	// Desktop mode only: no user exists yet, and the handler has no socket
	// (T8.D1 Decision 2).
	"POST /api/desktop/setup": true,
	// A desktop app has no session yet: the one-time code and its PKCE
	// verifier are the proof, and only JSON from no other origin passes.
	"POST /api/desktop-grant/redeem": true,
}

// passwordChangeRoutes are the only authenticated routes a session may call
// while its user must change their password. Keep this list short and
// reviewed: everything else answers 403.
var passwordChangeRoutes = map[string]bool{
	"GET /api/session":   true,
	"POST /api/password": true,
}

const passwordChangeRequiredMsg = "Change your password to continue."

// authenticate checks the session cookie and returns the session and its
// raw token, or answers 401 or 500.
func (rt *router) authenticate(w http.ResponseWriter, r *http.Request) (auth.Session, string, bool) {
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Log in to continue.")
		return auth.Session{}, "", false
	}
	sess, err := rt.auth.Authenticate(r.Context(), c.Value)
	switch {
	case err == nil:
		return sess, c.Value, true
	case errors.Is(err, auth.ErrSessionInvalid):
		clearSessionCookie(w)
		writeError(w, http.StatusUnauthorized, "Log in to continue.")
	default:
		rt.internalError(w, "checking session", err)
	}
	return auth.Session{}, "", false
}

// authorize asks rbac, or answers 403, 404 or 500. Non-members get 404 so
// that workspace IDs cannot be probed. A folder-scoped member (rbac answers
// ErrScoped) passes only on a route declared scoped, whose handler then
// asks rbac about the visible set or the object; everywhere else they get
// 403 (T10.1).
func (rt *router) authorize(w http.ResponseWriter, r *http.Request, sess auth.Session, a access) bool {
	var ws string
	switch a.kind {
	case accessAuthenticated:
		return true
	case accessWorkspace:
		ws = r.PathValue(workspacePathValue)
	}
	err := rt.rbac.Authorize(r.Context(), sess.User.ID, a.perm, ws)
	switch {
	case err == nil:
		return true
	case errors.Is(err, rbac.ErrNotMember):
		rt.deny(r, sess, a, ws, "not_member")
		writeError(w, http.StatusNotFound, "No such workspace.")
	case errors.Is(err, rbac.ErrScoped) && a.scoped:
		return rt.authorizeScoped(w, r, sess, a, ws)
	case errors.Is(err, rbac.ErrScoped):
		rt.deny(r, sess, a, ws, "scoped")
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
	case errors.Is(err, rbac.ErrTOTPRequired):
		rt.deny(r, sess, a, ws, "totp_required")
		msg := "This workspace requires two-factor login. Set it up to continue."
		if ws == "" {
			msg = "The log holds a workspace that requires two-factor login. Set it up to continue."
		}
		writeErrorCode(w, http.StatusForbidden, codeTOTPRequired, msg)
	case errors.Is(err, rbac.ErrForbidden):
		rt.deny(r, sess, a, ws, "forbidden")
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
	default:
		rt.internalError(w, "checking permission", err)
	}
	return false
}

// objectAuthorizer is the part of the rbac service that answers for one
// host or folder (T10.1). The router's Authorizer need not provide it: a
// scoped route then refuses scoped members.
type objectAuthorizer interface {
	AuthorizeHost(ctx context.Context, userID string, perm rbac.Permission, workspaceID, hostID string) error
	AuthorizeFolder(ctx context.Context, userID string, perm rbac.Permission, workspaceID, folderID string) error
}

// authorizeScoped decides a scoped route for a folder-scoped member. A
// scopedHost or scopedFolder route is checked here, with the route's
// permission, on the host or folder its path names: a hidden or missing
// object answers 404, a visible one without the permission 403. A
// scopedList or scopedQuery route passes; its handler lists through the
// request's visible set (withVisible). A scopedCreate route passes; the
// core service checks the folder its body names. The handler still checks
// every other object it acts on.
func (rt *router) authorizeScoped(w http.ResponseWriter, r *http.Request, sess auth.Session, a access, ws string) bool {
	if a.object.kind == "list" || a.object.kind == "query" || a.object.kind == "create" || a.object.kind == "own" {
		return true
	}
	oa, ok := rt.rbac.(objectAuthorizer)
	if !ok {
		rt.deny(r, sess, a, ws, "scoped")
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
		return false
	}
	id := r.PathValue(a.object.pathValue)
	var err error
	if a.object.kind == "host" {
		err = oa.AuthorizeHost(r.Context(), sess.User.ID, a.perm, ws, id)
	} else {
		err = oa.AuthorizeFolder(r.Context(), sess.User.ID, a.perm, ws, id)
	}
	switch {
	case err == nil:
		return true
	case errors.Is(err, rbac.ErrNotVisible):
		rt.deny(r, sess, a, ws, "not_visible")
		writeError(w, http.StatusNotFound, "Not found.")
	case errors.Is(err, rbac.ErrNotMember):
		rt.deny(r, sess, a, ws, "not_member")
		writeError(w, http.StatusNotFound, "No such workspace.")
	case errors.Is(err, rbac.ErrForbidden):
		rt.deny(r, sess, a, ws, "forbidden")
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
	default:
		rt.internalError(w, "checking permission", err)
	}
	return false
}

// visibility is the part of the rbac service that says what a member may
// list (T10.1). The router's Authorizer need not provide it: scoped
// routes then refuse folder-scoped members and list nothing.
type visibility interface {
	Visible(ctx context.Context, userID, workspaceID string) (rbac.VisibleSet, error)
}

type visibleKey struct{}

// visibleFrom returns the visible set the router read for a scoped route:
// what the caller may list in the route's workspace. Outside a scoped
// route, and when the router could not read one, it is the zero set, which
// shows nothing.
func visibleFrom(ctx context.Context) rbac.VisibleSet {
	v, _ := ctx.Value(visibleKey{}).(rbac.VisibleSet)
	return v
}

// withVisible reads, for a scoped route, the caller's visible set in the
// route's workspace and adds it to the request's context, for every
// member: a workspace-wide member's set shows everything, so their
// answers do not change. A member removed since authorize answers as a
// non-member. Other routes get r's context unchanged.
func (rt *router) withVisible(w http.ResponseWriter, r *http.Request, sess auth.Session, a access) (context.Context, bool) {
	if !a.scoped {
		return r.Context(), true
	}
	ws := r.PathValue(workspacePathValue)
	v, ok := rt.rbac.(visibility)
	if !ok {
		rt.deny(r, sess, a, ws, "scoped")
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
		return nil, false
	}
	vis, err := v.Visible(r.Context(), sess.User.ID, ws)
	switch {
	case err == nil:
		return context.WithValue(r.Context(), visibleKey{}, vis), true
	case errors.Is(err, rbac.ErrNotMember):
		rt.deny(r, sess, a, ws, "not_member")
		writeError(w, http.StatusNotFound, "No such workspace.")
	case errors.Is(err, rbac.ErrForbidden):
		rt.deny(r, sess, a, ws, "forbidden")
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
	default:
		rt.internalError(w, "checking permission", err)
	}
	return nil, false
}

// ActionAccessDenied is the audit action for a refused authorization.
const ActionAccessDenied = "access.denied"

// deny logs and audits a refused authorization: at most one audit event per
// user, route and reason each refusalEventWindow, the next carrying the
// number suppressed in between. For a member without the permission, ws is
// the event's workspace; for a non-member it is unverified, so it is only
// recorded as the requested_workspace detail.
func (rt *router) deny(r *http.Request, sess auth.Session, a access, ws, reason string) {
	rt.logger.Info("authorization denied", "user_id", sess.User.ID, "permission", string(a.perm),
		"route", r.Pattern, "reason", reason)
	ok, suppressed := rt.denied.pass(sess.User.ID + "\x00" + r.Pattern + "\x00" + reason)
	if !ok {
		return
	}
	details := map[string]any{"permission": string(a.perm), "reason": reason}
	if a.object.kind == "host" && reason == "not_visible" {
		// A refused object is named (its path values, if plain IDs), so an
		// admin can see what a member reached for (T82).
		for _, pv := range []string{a.object.pathValue, "endpoint"} {
			if v := r.PathValue(pv); validPathID(v) {
				details[pv] = v
			}
		}
	}
	var eventWS string
	if ws != "" && len(ws) <= 64 && utf8.ValidString(ws) {
		if reason == "forbidden" || reason == "scoped" || reason == "not_visible" || reason == "totp_required" {
			eventWS = ws // membership verified by rbac
		} else {
			details["requested_workspace"] = ws
		}
	}
	if suppressed > 0 {
		details["suppressed"] = suppressed
	}
	ctx, cancel := detach(r.Context())
	defer cancel()
	if err := rt.audit.Append(ctx, audit.Event{UserID: sess.User.ID, WorkspaceID: eventWS, Target: "route:" + r.Pattern,
		Action: ActionAccessDenied, Result: "denied", Details: details}); err != nil {
		rt.logger.Error("writing audit event", "action", ActionAccessDenied, "err", err)
	}
}

func (rt *router) internalError(w http.ResponseWriter, doing string, err error) {
	rt.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}

// validPathID reports whether v is a short plain ID (letters, digits, dots,
// underscores and hyphens), safe to write to the audit log.
func validPathID(v string) bool {
	if v == "" || len(v) > 64 {
		return false
	}
	for _, c := range v {
		if !strings.ContainsRune(pathIDChars, c) {
			return false
		}
	}
	return true
}

// pathIDChars are the characters a plain ID may hold.
const pathIDChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."
