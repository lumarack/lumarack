package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

// orgHarness serves the org routes with the real org and rbac services on
// a temporary database. Workspace A has an operator, a viewer and an
// admin; workspace B has its own admin; root is an instance admin without
// memberships.
type orgHarness struct {
	harness
	srv                          *Server
	org                          *org.Service
	db                           *store.DB
	logs                         *bytes.Buffer
	a, b                         org.Workspace
	root, ops, viewer, otherTeam string // session tokens
}

func newOrgHarness(t *testing.T) orgHarness {
	t.Helper()
	return newOrgHarnessWith(t, nil)
}

// newOrgHarnessWith is newOrgHarness with more services in the config.
func newOrgHarnessWith(t *testing.T, more func(*Config, *store.DB, *audit.Log, *rbac.Service)) orgHarness {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() {
		// A handler whose client already went away may still hold a
		// connection. Close would not wait for it, and the file stays
		// locked, which on Windows fails the removal of the temp dir.
		for end := time.Now().Add(waitBudget(t)); db.Stats().InUse > 0 && time.Now().Before(end); {
			time.Sleep(time.Millisecond)
		}
		_ = db.Close()
	})
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	log := audit.New(db.DB)
	authz := rbac.New(db.DB, log)
	o := org.New(db.DB, log, authz)
	fa := &fakeAuth{}
	oh := orgHarness{org: o, db: db, logs: &bytes.Buffer{}}
	oh.root, _ = fa.newSession("root", true)
	oh.ops, _ = fa.newSession("ops", false)
	oh.viewer, _ = fa.newSession("viewer", false)
	oh.otherTeam, _ = fa.newSession("other", false)
	for _, u := range []struct {
		id    string
		admin int
	}{{"u-root", 1}, {"u-ops", 0}, {"u-viewer", 0}, {"u-other", 0}} {
		if _, err := db.ExecContext(t.Context(), `INSERT INTO users (id, username, instance_admin) VALUES (?, ?, ?)`,
			u.id, u.id, u.admin); err != nil {
			t.Fatal(err)
		}
	}
	if oh.a, err = o.CreateWorkspace(t.Context(), "u-root", "A", ""); err != nil {
		t.Fatal(err)
	}
	if oh.b, err = o.CreateWorkspace(t.Context(), "u-root", "B", ""); err != nil {
		t.Fatal(err)
	}
	for _, m := range []struct {
		user, ws string
		role     rbac.Role
	}{{"u-ops", oh.a.ID, rbac.RoleOperator}, {"u-viewer", oh.a.ID, rbac.RoleViewer}, {"u-other", oh.b.ID, rbac.RoleAdmin}} {
		if err := authz.SetMembership(t.Context(), "u-root", m.user, m.ws, m.role); err != nil {
			t.Fatal(err)
		}
	}
	cfg := testConfig(fstest.MapFS{})
	cfg.Auth, cfg.RBAC, cfg.Org, cfg.Audit = fa, authz, o, log
	cfg.Logger = slog.New(slog.NewTextHandler(oh.logs, nil))
	if more != nil {
		more(&cfg, db, log, authz)
	}
	srv := NewServer(cfg)
	// Runs before the database closes: the sessions a test leaves open end
	// on their own goroutines and write their end events, which would
	// otherwise race the close (and, on Windows, the removal of test.db).
	t.Cleanup(func() { endSessions(srv) })
	oh.harness, oh.srv = harness{h: srv.Handler(), auth: fa}, srv
	return oh
}

// endSessions ends the terminals, files connections and forwards of s, as
// Serve does on shutdown, and waits for their end events.
func endSessions(s *Server) {
	ctx, cancel := context.WithTimeout(context.Background(), ShutdownTimeout)
	defer cancel()
	s.terminals.closeAll()
	s.files.closeAll()
	s.forwards.closeAll()
	s.terminals.wait(ctx)
	s.files.wait(ctx)
	s.forwards.wait(ctx)
}

func decodeInto[T any](t *testing.T, body []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return v
}

func (oh orgHarness) mkFolder(t *testing.T, ws, body string) folderJSON {
	t.Helper()
	rec := oh.do(t, req{method: "POST", path: "/api/workspaces/" + ws + "/folders", cookie: oh.ops, body: body})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create folder %s: %d %s", body, rec.Code, rec.Body)
	}
	return decodeInto[folderJSON](t, rec.Body.Bytes())
}

func TestWorkspaceAdminEndpoints(t *testing.T) {
	t.Parallel()
	oh := newOrgHarness(t)

	for _, tok := range []string{oh.ops, oh.otherTeam} {
		if rec := oh.do(t, req{method: "POST", path: "/api/admin/workspaces", cookie: tok, body: `{"name":"C"}`}); rec.Code != http.StatusForbidden {
			t.Errorf("non-admin create: %d", rec.Code)
		}
		if rec := oh.do(t, req{method: "GET", path: "/api/admin/workspaces", cookie: tok}); rec.Code != http.StatusForbidden {
			t.Errorf("non-admin list: %d", rec.Code)
		}
	}

	rec := oh.do(t, req{method: "POST", path: "/api/admin/workspaces", cookie: oh.root, body: `{"name":"Client C","color":"green"}`})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	c := decodeInto[workspaceJSON](t, rec.Body.Bytes())
	if c.Name != "Client C" || c.Color != "green" || c.Role != "" {
		t.Fatalf("created %+v", c)
	}
	if rec := oh.do(t, req{method: "POST", path: "/api/admin/workspaces", cookie: oh.root, body: `{"name":"client c"}`}); rec.Code != http.StatusConflict {
		t.Errorf("duplicate: %d", rec.Code)
	}
	if rec := oh.do(t, req{method: "POST", path: "/api/admin/workspaces", cookie: oh.root, body: `{"name":"x","color":"#fff"}`}); rec.Code != http.StatusBadRequest {
		t.Errorf("bad color: %d", rec.Code)
	}
	rec = oh.do(t, req{method: "PATCH", path: "/api/admin/workspaces/" + c.ID, cookie: oh.root, body: `{"name":"Client D"}`})
	if rec.Code != http.StatusOK || decodeInto[workspaceJSON](t, rec.Body.Bytes()).Name != "Client D" {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	rec = oh.do(t, req{method: "GET", path: "/api/admin/workspaces", cookie: oh.root})
	if all := decodeInto[map[string][]workspaceJSON](t, rec.Body.Bytes())["workspaces"]; len(all) != 3 {
		t.Fatalf("list: %s", rec.Body)
	}

	oh.mkFolder(t, oh.a.ID, `{"name":"DC1"}`)
	if rec := oh.do(t, req{method: "DELETE", path: "/api/admin/workspaces/" + oh.a.ID, cookie: oh.root, body: `{"name":"x","lost":[]}`}); rec.Code != http.StatusConflict {
		t.Errorf("delete non-empty: %d", rec.Code)
	}
	for body, want := range map[string]int{`{}`: http.StatusConflict, `{"name":"Client C","lost":[]}`: http.StatusConflict, `{"lose":1}`: http.StatusBadRequest} {
		if rec := oh.do(t, req{method: "DELETE", path: "/api/admin/workspaces/" + c.ID, cookie: oh.root, body: body}); rec.Code != want {
			t.Errorf("delete with %s: %d", body, rec.Code)
		}
	}
	if rec := oh.do(t, req{method: "DELETE", path: "/api/admin/workspaces/" + c.ID, cookie: oh.root, body: `{"name":"Client D","lost":[]}`}); rec.Code != http.StatusNoContent {
		t.Errorf("delete: %d %s", rec.Code, rec.Body)
	}
	for _, id := range []string{c.ID, "missing", strings.Repeat("x", 65)} {
		if rec := oh.do(t, req{method: "DELETE", path: "/api/admin/workspaces/" + id, cookie: oh.root, body: `{"name":"Client D","lost":[]}`}); rec.Code != http.StatusNotFound {
			t.Errorf("delete %q: %d", id, rec.Code)
		}
	}
}

func TestMyWorkspacesListsOnlyMemberships(t *testing.T) {
	t.Parallel()
	oh := newOrgHarness(t)
	cases := map[string][]string{oh.ops: {oh.a.ID}, oh.otherTeam: {oh.b.ID}, oh.root: {}}
	for tok, want := range cases {
		rec := oh.do(t, req{method: "GET", path: "/api/workspaces", cookie: tok})
		got := decodeInto[map[string][]workspaceJSON](t, rec.Body.Bytes())["workspaces"]
		if rec.Code != http.StatusOK || len(got) != len(want) {
			t.Errorf("%s: %d %s", tok, rec.Code, rec.Body)
			continue
		}
		for i := range want {
			if got[i].ID != want[i] || got[i].Role == "" {
				t.Errorf("%s: %+v", tok, got)
			}
		}
	}
}

// TestMyWorkspacesRunFleet: the list tells each member whether rbac grants
// them run_fleet (T9.3c): admins always, operators only by grant.
func TestMyWorkspacesRunFleet(t *testing.T) {
	t.Parallel()
	var authz *rbac.Service
	oh := newOrgHarnessWith(t, func(_ *Config, _ *store.DB, _ *audit.Log, a *rbac.Service) { authz = a })
	runFleet := func(tok string) bool {
		t.Helper()
		rec := oh.do(t, req{method: "GET", path: "/api/workspaces", cookie: tok})
		got := decodeInto[map[string][]workspaceJSON](t, rec.Body.Bytes())["workspaces"]
		if rec.Code != http.StatusOK || len(got) != 1 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return got[0].RunFleet
	}
	if runFleet(oh.ops) || runFleet(oh.viewer) || !runFleet(oh.otherTeam) {
		t.Fatal("before the grant")
	}
	grant := true
	if err := authz.SetMembershipFleet(t.Context(), "u-root", "u-ops", oh.a.ID, rbac.RoleOperator, &grant); err != nil {
		t.Fatal(err)
	}
	if !runFleet(oh.ops) || runFleet(oh.viewer) {
		t.Fatal("after the grant")
	}
}

func TestFolderEndpoints(t *testing.T) {
	t.Parallel()
	oh := newOrgHarness(t)
	base := "/api/workspaces/" + oh.a.ID + "/folders"
	dc := oh.mkFolder(t, oh.a.ID, `{"name":"Frankfurt"}`)
	if dc.ParentID != nil {
		t.Fatalf("top-level parent = %v", *dc.ParentID)
	}
	rack := oh.mkFolder(t, oh.a.ID, `{"name":"DC1","parentId":"`+dc.ID+`","sortOrder":2}`)
	if rack.ParentID == nil || *rack.ParentID != dc.ID || rack.SortOrder != 2 {
		t.Fatalf("child %+v", rack)
	}

	rec := oh.do(t, req{method: "GET", path: base, cookie: oh.viewer})
	if list := decodeInto[map[string][]folderJSON](t, rec.Body.Bytes())["folders"]; rec.Code != http.StatusOK || len(list) != 2 {
		t.Fatalf("viewer list: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "POST", path: base, cookie: oh.viewer, body: `{"name":"x"}`}); rec.Code != http.StatusForbidden {
		t.Errorf("viewer create: %d", rec.Code)
	}

	rec = oh.do(t, req{method: "PATCH", path: base + "/" + rack.ID, cookie: oh.ops, body: `{"name":"DC 1"}`})
	if rec.Code != http.StatusOK || decodeInto[folderJSON](t, rec.Body.Bytes()).Name != "DC 1" {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	for body, want := range map[string]int{
		`{"parentId":"` + rack.ID + `"}`: http.StatusConflict, // cycle
		`{"parentId":"` + dc.ID + `"}`:   http.StatusConflict, // into itself
		`{}`:                             http.StatusBadRequest,
		`{"parentId":5}`:                 http.StatusBadRequest,
		`{"parentId":"missing"}`:         http.StatusNotFound,
		`{"parentId":""}`:                http.StatusNotFound,
	} {
		if rec := oh.do(t, req{method: "POST", path: base + "/" + dc.ID + "/move", cookie: oh.ops, body: body}); rec.Code != want {
			t.Errorf("move %s: %d %s, want %d", body, rec.Code, rec.Body, want)
		}
	}
	rec = oh.do(t, req{method: "POST", path: base + "/" + rack.ID + "/move", cookie: oh.ops, body: `{"parentId":null,"sortOrder":1}`})
	if moved := decodeInto[folderJSON](t, rec.Body.Bytes()); rec.Code != http.StatusOK || moved.ParentID != nil || moved.SortOrder != 1 {
		t.Fatalf("move to top: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "DELETE", path: base + "/" + rack.ID, cookie: oh.ops}); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "POST", path: base, cookie: oh.ops, body: `{"name":"\u0000"}`}); rec.Code != http.StatusBadRequest {
		t.Errorf("bad name: %d", rec.Code)
	}
}

// TestFolderRoutesAreWorkspaceScoped (T12): a member of B cannot reach A's
// folders through any route, an instance admin without membership gets
// 404 too, and A's folder IDs do not work under B's path.
func TestFolderRoutesAreWorkspaceScoped(t *testing.T) {
	t.Parallel()
	oh := newOrgHarness(t)
	fa := oh.mkFolder(t, oh.a.ID, `{"name":"in A"}`)
	routes := []struct{ method, suffix, body string }{
		{"GET", "/folders", ""},
		{"POST", "/folders", `{"name":"x"}`},
		{"PATCH", "/folders/" + fa.ID, `{"name":"x"}`},
		{"DELETE", "/folders/" + fa.ID, ""},
		{"POST", "/folders/" + fa.ID + "/move", `{"parentId":null}`},
	}
	for _, r := range routes {
		for name, tok := range map[string]string{"other workspace's admin": oh.otherTeam, "instance admin": oh.root} {
			rec := oh.do(t, req{method: r.method, path: "/api/workspaces/" + oh.a.ID + r.suffix, cookie: tok, body: r.body})
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s as %s: %d", r.method, r.suffix, name, rec.Code)
			}
		}
	}
	// B's admin uses A's folder ID under B's path.
	for _, r := range routes[2:] {
		rec := oh.do(t, req{method: r.method, path: "/api/workspaces/" + oh.b.ID + r.suffix, cookie: oh.otherTeam, body: r.body})
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s under B: %d %s", r.method, r.suffix, rec.Code, rec.Body)
		}
	}
	rec := oh.do(t, req{method: "POST", path: "/api/workspaces/" + oh.b.ID + "/folders", cookie: oh.otherTeam,
		body: `{"name":"x","parentId":"` + fa.ID + `"}`})
	if rec.Code != http.StatusNotFound {
		t.Errorf("create under A's folder from B: %d", rec.Code)
	}
	list, _ := oh.org.Folders(t.Context(), oh.all(t, oh.a.ID))
	if len(list) != 1 || list[0].Name != "in A" || list[0].ParentID != "" {
		t.Fatalf("A's tree changed: %+v", list)
	}
}

// TestOrgWritesAreAudited (T18): each write and each refusal leaves an
// event with the acting user.
func TestOrgWritesAreAudited(t *testing.T) {
	t.Parallel()
	oh := newOrgHarness(t)
	f := oh.mkFolder(t, oh.a.ID, `{"name":"x"}`)
	oh.do(t, req{method: "POST", path: "/api/workspaces/" + oh.a.ID + "/folders/" + f.ID + "/move", cookie: oh.ops,
		body: `{"parentId":"` + f.ID + `"}`})
	rows, err := oh.db.QueryContext(t.Context(), `SELECT coalesce(user_id, ''), coalesce(workspace_id, ''), action, result
		FROM audit_events WHERE action LIKE 'folder.%' ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var user, ws, action, result string
		if err := rows.Scan(&user, &ws, &action, &result); err != nil {
			t.Fatal(err)
		}
		if user != "u-ops" || ws != oh.a.ID {
			t.Errorf("%s by %q in %q", action, user, ws)
		}
		got = append(got, action+" "+result)
	}
	if want := "folder.create success,folder.move failure"; strings.Join(got, ",") != want {
		t.Fatalf("events %v, want %s", got, want)
	}
}

// TestUnauditedRefusalIsLogged: a refusal whose failure event cannot be
// written keeps its status and is logged as an error.
func TestUnauditedRefusalIsLogged(t *testing.T) {
	t.Parallel()
	oh := newOrgHarness(t)
	if _, err := oh.db.ExecContext(t.Context(), `CREATE TRIGGER fail_failures BEFORE INSERT ON audit_events
		WHEN NEW.result = 'failure' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	rec := oh.do(t, req{method: "POST", path: "/api/workspaces/" + oh.a.ID + "/folders", cookie: oh.ops, body: `{"name":" "}`})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d", rec.Code)
	}
	if !strings.Contains(oh.logs.String(), "writing audit event") {
		t.Fatalf("not logged: %s", oh.logs.String())
	}
}

// TestMyWorkspacesScopeMarker (T10.1c): a folder-scoped member's workspace
// carries "scope": "folders" (the picker's "Limited access" marker); a
// workspace-wide member's carries no scope key, as the members listing.
func TestMyWorkspacesScopeMarker(t *testing.T) {
	t.Parallel()
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		cfg.Users, cfg.Members = auth.New(db.DB, nil, log), authz
		if _, err := db.ExecContext(t.Context(), `INSERT INTO users (id, username) VALUES ('u-scoped', 'scoped')`); err != nil {
			t.Fatal(err)
		}
	})
	oh.setScoped(t, oh.a.ID, false)
	scoped, _ := oh.auth.newSession("scoped", false)
	for _, tc := range []struct {
		tok    string
		scoped bool
	}{{scoped, true}, {oh.viewer, false}} {
		rec := oh.do(t, req{method: "GET", path: "/api/workspaces", cookie: tc.tok})
		body := rec.Body.String()
		if rec.Code != http.StatusOK || strings.Contains(body, `"scope":"folders"`) != tc.scoped {
			t.Errorf("%d %s", rec.Code, body)
		}
		if !tc.scoped && strings.Contains(body, `"scope"`) {
			t.Errorf("workspace member has a scope key: %s", body)
		}
	}
}
