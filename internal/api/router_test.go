package api

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// fakeRBAC grants the permissions listed per user ID; workspace grants are
// keyed "workspace/permission", instance grants by the permission alone.
type fakeRBAC struct {
	mu     sync.Mutex
	grants map[string]map[string]bool
	member map[string]map[string]bool // user ID -> workspace IDs
	err    error
	calls  int
}

func (f *fakeRBAC) Authorize(_ context.Context, userID string, perm rbac.Permission, ws string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return f.err
	}
	if ws != "" && !f.member[userID][ws] {
		return rbac.ErrNotMember
	}
	key := string(perm)
	if ws != "" {
		key = ws + "/" + key
	}
	if f.grants[userID][key] {
		return nil
	}
	return rbac.ErrForbidden
}

var wildcard = regexp.MustCompile(`\{[^}]*\}`)

// TestEveryRouteDeclaresAccess (T13) walks every registered API route: each
// has an access declaration, and each non-public route refuses a request
// without a session.
func TestEveryRouteDeclaresAccess(t *testing.T) {
	t.Parallel()
	cfg := testConfig(fstest.MapFS{})
	cfg.RBAC = &fakeRBAC{}
	s := NewServer(cfg)
	if len(s.apiRoutes) == 0 {
		t.Fatal("no API routes registered")
	}
	h := newHarness(&fakeAuth{})
	for _, rt := range s.apiRoutes {
		if rt.access.kind == accessUndeclared {
			t.Errorf("%s has no access declaration", rt.pattern)
		}
		if rt.access.kind == accessPublic {
			continue
		}
		method, path, _ := strings.Cut(rt.pattern, " ")
		// Sent like a browser's WebSocket upgrade from the app, which
		// WebSocket routes check before the session; other routes ignore it.
		rec := h.do(t, req{method: method, path: wildcard.ReplaceAllString(path, "x"), origin: "http://" + testHost,
			header: upgradeHeader(), ctype: routeCType(method, path)})
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without a session: status %d, want 401", rt.pattern, rec.Code)
		}
	}
}

// reviewedRoutes lists every route that rbac does not check: public routes
// (no session) and authenticated routes (any logged-in user). Adding one
// means updating this list on purpose, after review.
var reviewedRoutes = map[string]string{
	"GET /api/setup":   "public",
	"POST /api/setup":  "public",
	"POST /api/login":  "public",
	"POST /api/logout": "public",
	// Sign-in with the LDAP directory (R0.13): throttled like login. The GET
	// is its name on the sign-in page. Linking one's own account checks the
	// caller's password and code first.
	"POST /api/login/directory":     "public",
	"GET /api/auth/directory":       "public",
	"POST /api/auth/directory/link": "authenticated",
	"GET /api/session":              "authenticated",
	// The version of this build, never told before a login (T183).
	"GET /api/about": "authenticated",
	// Checks the current password, throttled like login (T1.6).
	"POST /api/password": "authenticated",
	// The second step of a login (T1.8): the pending login's cookie, made
	// only by a right password; the unseal also needs the passphrase and
	// manage_vault through rbac.
	"POST /api/login/totp":        "public",
	"POST /api/login/totp/unseal": "public",
	// The caller's own second factor (T1.8), with the password for every
	// change.
	"GET /api/totp":                 "authenticated",
	"POST /api/totp/enrol":          "authenticated",
	"POST /api/totp/confirm":        "authenticated",
	"POST /api/totp/disable":        "authenticated",
	"POST /api/totp/recovery-codes": "authenticated",
	// The state only, so the UI can say connections are disabled.
	"GET /api/vault/status": "authenticated",
	// Sends the caller to their own sign-in provider to prove again who they
	// are (T189): it changes nothing but their own session's confirmation.
	"POST /api/confirm/provider": "authenticated",
	// The caller's own memberships only (T2.1a).
	"GET /api/workspaces": "authenticated",
	// The caller's own keyword highlighting rules (T9.6): the user comes
	// from the session, the key is global, nothing else is read or written.
	"GET /api/prefs/highlight-rules":    "authenticated",
	"PUT /api/prefs/highlight-rules":    "authenticated",
	"DELETE /api/prefs/highlight-rules": "authenticated",
	// The caller's own settings and last session (R0.10): the user comes
	// from the session, the keys are global, the values are choices and
	// IDs, strictly validated; nothing else is read or written.
	"GET /api/prefs/settings":        "authenticated",
	"PUT /api/prefs/settings":        "authenticated",
	"DELETE /api/prefs/settings":     "authenticated",
	"GET /api/prefs/last-session":    "authenticated",
	"PUT /api/prefs/last-session":    "authenticated",
	"DELETE /api/prefs/last-session": "authenticated",
	// A desktop app's sign-in (R0.12, T145): the API level only; the
	// caller's own approval; and the redeem, proven by a one-time code and
	// its PKCE verifier and limited per IP.
	"GET /api/client-info":           "public",
	"POST /api/desktop-grant":        "authenticated",
	"POST /api/desktop-grant/redeem": "public",
}

func TestUncheckedRoutesAreReviewed(t *testing.T) {
	t.Parallel()
	s := NewServer(testConfig(fstest.MapFS{}))
	seen := 0
	for _, rt := range s.apiRoutes {
		k := rt.access.kind
		if k != accessPublic && k != accessAuthenticated {
			continue
		}
		seen++
		if reviewedRoutes[rt.pattern] != rt.access.String() {
			t.Errorf("%s is %s; update reviewedRoutes only after review", rt.pattern, rt.access)
		}
	}
	if seen != len(reviewedRoutes) {
		t.Errorf("%d unchecked routes registered, %d reviewed", seen, len(reviewedRoutes))
	}
}

// outerRoutes are the only patterns Server.routes may register on the outer
// mux; every API route goes through the router.
var outerRoutes = map[string]bool{`"GET /healthz"`: true, `"GET /readyz"`: true, `"/api/"`: true, `"/"`: true}

// TestHandlersOnlyThroughRouter (T13) scans the non-test sources of
// internal/api and its subpackages and fails on any way to register a
// handler that bypasses the router's access declaration.
func TestHandlersOnlyThroughRouter(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	checked := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		checked++
		for _, decl := range f.Decls {
			checkDecl(t, fset, decl)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Fatal("no source files checked")
	}
}

// funcKey names a declaration "Recv.name" or "name"; "" for non-functions.
func funcKey(decl ast.Decl) (key, recv string) {
	fn, ok := decl.(*ast.FuncDecl)
	if !ok {
		return "", ""
	}
	if fn.Recv != nil && len(fn.Recv.List) == 1 {
		typ := fn.Recv.List[0].Type
		if star, ok := typ.(*ast.StarExpr); ok {
			typ = star.X
		}
		if id, ok := typ.(*ast.Ident); ok {
			return id.Name + "." + fn.Name.Name, id.Name
		}
	}
	return fn.Name.Name, ""
}

func isServeMux(expr ast.Expr) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	sel, ok := expr.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "ServeMux"
}

func checkDecl(t *testing.T, fset *token.FileSet, decl ast.Decl) {
	t.Helper()
	key, recv := funcKey(decl)
	fail := func(n ast.Node, what string) {
		t.Errorf("%s: %s in %q bypasses the router", fset.Position(n.Pos()), what, key)
	}
	// routerLoops are the bodies and value variables of `for _, p :=
	// range rt.wsRoutes` and `rt.streamRoutes`, the only loops whose routes
	// may go to the router as is.
	var routerLoops []*ast.RangeStmt
	ast.Inspect(decl, func(n ast.Node) bool {
		if rs, ok := n.(*ast.RangeStmt); ok {
			if sel, ok := rs.X.(*ast.SelectorExpr); ok && isIdent(sel.X, "rt") &&
				(sel.Sel.Name == "wsRoutes" || sel.Sel.Name == "streamRoutes" || sel.Sel.Name == "navRoutes") {
				routerLoops = append(routerLoops, rs)
			}
		}
		return true
	})
	inWSLoop := func(n *ast.CallExpr) bool {
		for _, l := range routerLoops {
			if n.Pos() >= l.Body.Pos() && n.End() <= l.Body.End() && l.Value != nil &&
				isIdent(n.Args[0], l.Value.(*ast.Ident).Name) {
				return true
			}
		}
		return false
	}
	ast.Inspect(decl, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.TypeSpec:
			// Only the router struct may hold a ServeMux.
			if st, ok := n.Type.(*ast.StructType); ok && n.Name.Name != "router" {
				for _, f := range st.Fields.List {
					if isServeMux(f.Type) {
						fail(f, "ServeMux field")
					}
				}
			}
		case *ast.FuncType:
			for _, f := range n.Params.List {
				if isServeMux(f.Type) {
					fail(f, "ServeMux parameter")
				}
			}
		case *ast.CallExpr:
			if sel, ok := n.Fun.(*ast.SelectorExpr); ok && key == "Server.routes" &&
				(sel.Sel.Name == "Handle" || sel.Sel.Name == "HandleFunc") {
				lit, ok := n.Args[0].(*ast.BasicLit)
				// The router's WebSocket routes, served by the router itself
				// outside the request timeout, keep their declaration.
				byRouter := sel.Sel.Name == "Handle" && len(n.Args) == 2 && isIdent(n.Args[1], "rt") && inWSLoop(n)
				if (!ok || !outerRoutes[lit.Value]) && !byRouter {
					fail(n, "outer route not in outerRoutes")
				}
			}
		case *ast.SelectorExpr:
			switch n.Sel.Name {
			case "Handle", "HandleFunc":
				if key != "router.handle" && key != "router.websocket" && key != "router.stream" && key != "router.relay" && key != "router.relaySocket" &&
					key != "router.notFound" && key != "Server.routes" {
					fail(n, n.Sel.Name)
				}
			case "NewServeMux":
				if key != "newRouter" && key != "Server.routes" {
					fail(n, "NewServeMux")
				}
			case "mux":
				if recv != "router" {
					fail(n, "router mux access")
				}
			}
		}
		return true
	})
}

func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

func TestRouterRejectsBadDeclarations(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, pattern string
		access        access
	}{
		{name: "undeclared", pattern: "GET /api/x", access: access{}},
		{name: "no method", pattern: "/api/x", access: public()},
		{name: "outside api", pattern: "GET /x", access: public()},
		{name: "workspace without wildcard", pattern: "GET /api/x", access: workspace(rbac.PermView)},
		{name: "workspace with instance permission", pattern: "GET /api/w/{workspace}", access: workspace(rbac.PermManageUsers)},
		{name: "instance with workspace permission", pattern: "GET /api/x", access: instance(rbac.PermView)},
		{name: "unknown permission", pattern: "GET /api/x", access: instance("bogus")},
		{name: "unreviewed public write", pattern: "POST /api/x", access: public()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			defer func() {
				if recover() == nil {
					t.Fatal("handle did not panic")
				}
			}()
			rt := testRouter(&fakeAuth{}, denyAll{}, nil)
			rt.handle(tc.pattern, tc.access, func(http.ResponseWriter, *http.Request) {})
		})
	}
}

func TestRouterAuthorization(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{}
	opTok, _ := fa.newSession("op", false)
	fr := &fakeRBAC{
		grants: map[string]map[string]bool{"u-op": {"w1/view": true, "manage_users": true}},
		member: map[string]map[string]bool{"u-op": {"w1": true}},
	}
	rt := testRouter(fa, fr, nil)
	var gotUser, gotWS string
	ok := func(w http.ResponseWriter, r *http.Request) {
		s, _ := sessionFrom(r.Context())
		gotUser = s.User.ID
		gotWS, _ = workspaceFrom(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}
	rt.handle("GET /api/w/{workspace}/hosts", workspace(rbac.PermView), ok)
	rt.handle("POST /api/w/{workspace}/power", workspace(rbac.PermPower), ok)
	rt.handle("GET /api/users", instance(rbac.PermManageUsers), ok)
	rt.handle("GET /api/vault", instance(rbac.PermManageVault), ok)
	rt.handle("GET /api/me", authenticated(), ok)

	tests := []struct {
		name, method, path, cookie string
		rbacErr                    error
		want                       int
	}{
		{name: "member with permission", method: "GET", path: "/api/w/w1/hosts", cookie: opTok, want: 204},
		{name: "member without permission", method: "POST", path: "/api/w/w1/power", cookie: opTok, want: 403},
		{name: "non-member", method: "GET", path: "/api/w/w2/hosts", cookie: opTok, want: 404},
		{name: "instance permission", method: "GET", path: "/api/users", cookie: opTok, want: 204},
		{name: "missing instance permission", method: "GET", path: "/api/vault", cookie: opTok, want: 403},
		{name: "authenticated", method: "GET", path: "/api/me", cookie: opTok, want: 204},
		{name: "no session", method: "GET", path: "/api/me", want: 401},
		{name: "invalid session", method: "GET", path: "/api/w/w1/hosts", cookie: "nope", want: 401},
		{name: "rbac failure", method: "GET", path: "/api/w/w1/hosts", cookie: opTok, rbacErr: errors.New("db down"), want: 500},
	}
	for _, tc := range tests {
		// Sequential: the cases share fr.err and gotUser.
		fr.mu.Lock()
		fr.err = tc.rbacErr
		fr.mu.Unlock()
		gotUser, gotWS = "", ""
		r := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil)
		if tc.cookie != "" {
			r.AddCookie(&http.Cookie{Name: SessionCookie, Value: tc.cookie}) // #nosec G124 -- request side
			r.Header.Set(CSRFHeader, csrfToken(tc.cookie))
		}
		rec := httptest.NewRecorder()
		rt.mux.ServeHTTP(rec, r)
		if rec.Code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, rec.Code, tc.want)
		}
		if tc.want == 204 && gotUser != "u-op" {
			t.Errorf("%s: handler saw user %q", tc.name, gotUser)
		}
		if tc.want == 204 && strings.HasPrefix(tc.path, "/api/w/") && gotWS != "w1" {
			t.Errorf("%s: handler saw workspace %q, want w1", tc.name, gotWS)
		}
		if tc.want == 204 && !strings.HasPrefix(tc.path, "/api/w/") && gotWS != "" {
			t.Errorf("%s: non-workspace route has workspace %q", tc.name, gotWS)
		}
		if tc.want != 204 && gotUser != "" {
			t.Errorf("%s: handler ran", tc.name)
		}
		if tc.rbacErr != nil && strings.Contains(rec.Body.String(), "db down") {
			t.Errorf("%s: internal error leaked", tc.name)
		}
	}
}

// TestNoRBACDeniesAll: a server without an Authorizer fails closed.
func TestNoRBACDeniesAll(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{}
	tok, _ := fa.newSession("admin", true)
	h := newHarness(fa)
	rec := h.do(t, req{method: "GET", path: "/api/admin/session-policy", cookie: tok})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", rec.Code)
	}
}

// testRouter returns a router writing audit events to log; nil logs only.
func testRouter(a Auth, authz Authorizer, log AuditLog) *router {
	if log == nil {
		log = logOnlyAudit{logger: discardLogger()}
	}
	return newRouter(a, authz, log, discardLogger(), time.Now)
}
