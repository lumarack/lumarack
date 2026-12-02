package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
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
)

// access declares who may call a route. Every route has one (T13).
type access struct {
	kind accessKind
	perm rbac.Permission
}

// public: anyone, without a session.
func public() access { return access{kind: accessPublic} }

// authenticated: any user with a valid session.
func authenticated() access { return access{kind: accessAuthenticated} }

// instance: users holding the instance permission p.
func instance(p rbac.Permission) access { return access{kind: accessInstance, perm: p} }

// workspace: members of the {workspace} in the path whose role grants p.
func workspace(p rbac.Permission) access { return access{kind: accessWorkspace, perm: p} }

func (a access) String() string {
	switch a.kind {
	case accessPublic:
		return "public"
	case accessAuthenticated:
		return "authenticated"
	case accessInstance:
		return "instance(" + string(a.perm) + ")"
	case accessWorkspace:
		return "workspace(" + string(a.perm) + ")"
	default:
		return "undeclared"
	}
}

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
)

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
	method, path, ok := strings.Cut(pattern, " ")
	if !ok || method == "" || !strings.HasPrefix(path, "/api/") {
		panic(fmt.Sprintf("api: route %q needs a method and an /api/ path", pattern))
	}
	switch a.kind {
	case accessPublic, accessAuthenticated:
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
	default:
		panic(fmt.Sprintf("api: route %q has no access declaration", pattern))
	}
	if a.kind == accessPublic && !safeMethod(method) && !publicWrites[pattern] {
		panic(fmt.Sprintf("api: public write %q gets no CSRF check; add it to publicWrites only after review", pattern))
	}
	rt.routes = append(rt.routes, route{pattern: pattern, access: a})
	if a.kind == accessPublic {
		rt.mux.HandleFunc(pattern, h)
		return
	}
	rt.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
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
		ctx := context.WithValue(r.Context(), sessionKey{}, sess)
		ctx = context.WithValue(ctx, csrfKey{}, csrfToken(token))
		if a.kind == accessWorkspace {
			ctx = context.WithValue(ctx, workspaceKey{}, r.PathValue(workspacePathValue))
		}
		h(w, r.WithContext(ctx))
	})
}

// liveSession lets a long-lived handler check its session again.
type liveSession struct {
	// key names the session in the terminal registry: a hash of its token.
	key string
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
	rt.routes = append(rt.routes, route{pattern: pattern, access: a})
	rt.wsRoutes = append(rt.wsRoutes, pattern)
	rt.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), upgradeTimeout)
		defer cancel()
		r = r.WithContext(ctx)
		// Upgrade and Origin come first, so that a foreign page or a BMC
		// subdomain never touches the session (last_seen) or its audit.
		if !isWebSocketUpgrade(r) {
			writeError(w, http.StatusBadRequest, "This endpoint expects a WebSocket connection.")
			return
		}
		if o := r.Header.Values("Origin"); len(o) != 1 || !rt.origins.allowedOrigin(o[0]) {
			writeError(w, http.StatusForbidden, "The request did not come from this site.")
			return
		}
		sess, token, ok := rt.authenticate(w, r)
		if !ok {
			return
		}
		if sess.User.PasswordChangeRequired {
			rt.deny(r, sess, a, "", "password_change_required")
			writeError(w, http.StatusForbidden, passwordChangeRequiredMsg)
			return
		}
		if reason := csrfProtocolCheck(r, token); reason != "" {
			rt.logger.Info("csrf token rejected", "user_id", sess.User.ID, "route", r.Pattern, "reason", reason)
			writeError(w, http.StatusForbidden, csrfRejectedMsg)
			return
		}
		if !rt.authorize(w, r, sess, a) {
			return
		}
		ctx = context.WithValue(ctx, sessionKey{}, sess)
		ctx = context.WithValue(ctx, workspaceKey{}, r.PathValue(workspacePathValue))
		a := rt.auth
		live := liveSession{key: sessionRef(token), check: func(ctx context.Context, active bool) (auth.Session, error) {
			if active {
				return a.Authenticate(ctx, token)
			}
			return a.Check(ctx, token)
		}}
		h(w, r.WithContext(ctx), live)
	})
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
// that workspace IDs cannot be probed.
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
	case errors.Is(err, rbac.ErrForbidden):
		rt.deny(r, sess, a, ws, "forbidden")
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
	default:
		rt.internalError(w, "checking permission", err)
	}
	return false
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
	var eventWS string
	if ws != "" && len(ws) <= 64 && utf8.ValidString(ws) {
		if reason == "forbidden" {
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
