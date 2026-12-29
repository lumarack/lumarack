package org

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

type env struct {
	s  *Service
	db *store.DB
}

func newEnv(t *testing.T) env {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return env{s: New(db.DB, audit.New(db.DB), admins{"actor": true, "u": true}), db: db}
}

func (e env) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := e.db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func (e env) workspace(t *testing.T, name string) Workspace {
	t.Helper()
	w, err := e.s.CreateWorkspace(t.Context(), "actor", name, "")
	if err != nil {
		t.Fatalf("create workspace %q: %v", name, err)
	}
	return w
}

func (e env) folder(t *testing.T, ws, parent, name string) Folder {
	t.Helper()
	f, err := e.s.CreateFolder(t.Context(), "actor", ws, NewFolder{ParentID: parent, Name: name})
	if err != nil {
		t.Fatalf("create folder %q: %v", name, err)
	}
	return f
}

type event struct {
	user, workspace, target, action, result string
	details                                 map[string]any
}

// lastEvent returns the newest audit event.
func (e env) lastEvent(t *testing.T) event {
	t.Helper()
	var ev event
	var user, ws *string
	var details string
	err := e.db.QueryRowContext(t.Context(), `SELECT user_id, workspace_id, target, action, result, details
		FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&user, &ws, &ev.target, &ev.action, &ev.result, &details)
	if err != nil {
		t.Fatalf("reading audit event: %v", err)
	}
	if user != nil {
		ev.user = *user
	}
	if ws != nil {
		ev.workspace = *ws
	}
	if err := json.Unmarshal([]byte(details), &ev.details); err != nil {
		t.Fatalf("details: %v", err)
	}
	return ev
}

func (e env) eventCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestWorkspaceLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	w, err := e.s.CreateWorkspace(ctx, "admin", "  Client A ", "blue")
	if err != nil {
		t.Fatal(err)
	}
	if w.Name != "Client A" || w.Color != "blue" || w.ID == "" {
		t.Fatalf("created %+v", w)
	}
	ev := e.lastEvent(t)
	if ev.action != ActionWorkspaceCreate || ev.result != "success" || ev.user != "admin" ||
		ev.workspace != w.ID || ev.target != "workspace:"+w.ID || ev.details["name"] != "Client A" {
		t.Fatalf("create event %+v", ev)
	}

	name, color := "Client B", "red"
	w, err = e.s.UpdateWorkspace(ctx, "admin", w.ID, WorkspaceUpdate{Name: &name, Color: &color})
	if err != nil || w.Name != name || w.Color != color {
		t.Fatalf("update: %+v %v", w, err)
	}
	if got, _ := e.s.Workspace(ctx, w.ID); got != w {
		t.Fatalf("stored %+v, want %+v", got, w)
	}
	if ev := e.lastEvent(t); ev.action != ActionWorkspaceUpdate || ev.details["old_name"] != "Client A" {
		t.Fatalf("update event %+v", ev)
	}

	e.exec(t, `INSERT INTO users (id, username) VALUES ('u1', 'u1')`)
	e.exec(t, `INSERT INTO users (id, username) VALUES ('u2', 'u2')`)
	e.exec(t, `INSERT INTO memberships (user_id, workspace_id, role) VALUES ('u1', ?, 'viewer')`, w.ID)
	e.exec(t, `INSERT INTO memberships (user_id, workspace_id, role, fleet) VALUES ('u2', ?, 'operator', 1)`, w.ID)
	if err := e.s.DeleteWorkspace(ctx, "admin", w.ID, nil); err != nil {
		t.Fatal(err)
	}
	if ev := e.lastEvent(t); ev.action != ActionWorkspaceDelete || ev.details["memberships_removed"] != float64(2) {
		t.Fatalf("delete event %+v", ev)
	}
	var removed int
	if err := e.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action = 'membership.remove'
		AND target = 'user:u1' AND workspace_id = ? AND details ->> 'role' = 'viewer'
		AND details ->> 'reason' = 'workspace_deleted'`, w.ID).Scan(&removed); err != nil || removed != 1 {
		t.Fatalf("membership.remove events: %d %v", removed, err)
	}
	// A run_fleet grant that ends with the workspace is recorded (T9.3a).
	if err := e.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action = 'membership.remove'
		AND target = 'user:u2' AND details ->> 'fleet_cleared' = 1`).Scan(&removed); err != nil || removed != 1 {
		t.Fatalf("fleet_cleared on workspace delete: %d %v", removed, err)
	}
	if _, err := e.s.Workspace(ctx, w.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}

func TestWorkspaceRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	a := e.workspace(t, "Client A")
	long := strings.Repeat("x", 129)

	cases := []struct {
		name string
		do   func() error
		want error
	}{
		{"empty name", func() error { _, err := e.s.CreateWorkspace(ctx, "u", "  ", ""); return err }, ErrInvalidName},
		{"long name", func() error { _, err := e.s.CreateWorkspace(ctx, "u", long, ""); return err }, ErrInvalidName},
		{"control", func() error { _, err := e.s.CreateWorkspace(ctx, "u", "a\x00b", ""); return err }, ErrInvalidName},
		{"zero width", func() error { _, err := e.s.CreateWorkspace(ctx, "u", "Prod\u200b", ""); return err }, ErrInvalidName},
		{"separator", func() error { _, err := e.s.CreateWorkspace(ctx, "u", "a\u2028b", ""); return err }, ErrInvalidName},
		{"bidi", func() error { _, err := e.s.CreateWorkspace(ctx, "u", "a\u202eb", ""); return err }, ErrInvalidName},
		{"not utf-8", func() error { _, err := e.s.CreateWorkspace(ctx, "u", "a\xffb", ""); return err }, ErrInvalidName},
		{"color", func() error { _, err := e.s.CreateWorkspace(ctx, "u", "C", "#ff0000"); return err }, ErrInvalidColor},
		{"taken", func() error { _, err := e.s.CreateWorkspace(ctx, "u", "client a", ""); return err }, ErrNameTaken},
		{"unknown update", func() error {
			_, err := e.s.UpdateWorkspace(ctx, "u", "nope", WorkspaceUpdate{})
			return err
		}, ErrNotFound},
		{"unknown delete", func() error { return e.s.DeleteWorkspace(ctx, "u", strings.Repeat("z", 100), nil) }, ErrNotFound},
	}
	for _, c := range cases {
		before := e.eventCount(t)
		if err := c.do(); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
			continue
		}
		if e.eventCount(t) != before+1 {
			t.Errorf("%s: refusal not audited", c.name)
			continue
		}
		if ev := e.lastEvent(t); ev.result != "failure" || ev.details["error"] != c.want.Error() {
			t.Errorf("%s: event %+v", c.name, ev)
		}
	}

	// An allowed discovery range alone keeps the workspace (T5.3b).
	e.exec(t, `INSERT INTO discovery_ranges (workspace_id, cidr, created_at, created_by) VALUES (?, '10.0.0.0/24', 't', 'u')`, a.ID)
	if err := e.s.DeleteWorkspace(ctx, "u", a.ID, nil); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("delete with a discovery range: %v", err)
	}
	e.exec(t, `DELETE FROM discovery_ranges`)
	// A recording alone keeps the workspace until its retention ends (T8.D3).
	e.exec(t, `INSERT INTO secrets (id, ciphertext, nonce, created_at) VALUES ('k1', x'00', zeroblob(12), 't')`)
	e.exec(t, `INSERT INTO recordings (id, workspace_id, user_id, username, host_id, host_name, environment,
		endpoint_id, connection_id, key_secret, started_at, status) VALUES ('r1', ?, 'u', 'u', 'h', 'h', '', 'e', 'c',
		'k1', 't', 'complete')`, a.ID)
	if err := e.s.DeleteWorkspace(ctx, "u", a.ID, nil); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("delete with a recording: %v", err)
	}
	e.folder(t, a.ID, "", "DC1")
	if err := e.s.DeleteWorkspace(ctx, "u", a.ID, nil); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("delete with folders: %v", err)
	}
	if ev := e.lastEvent(t); ev.workspace != a.ID || ev.result != "failure" {
		t.Fatalf("event %+v", ev)
	}
}

func TestWorkspacesOfListsMembershipsOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, b := e.workspace(t, "B side"), e.workspace(t, "A side")
	e.workspace(t, "Other")
	e.exec(t, `INSERT INTO users (id, username) VALUES ('u1', 'u1')`)
	e.exec(t, `INSERT INTO memberships (user_id, workspace_id, role) VALUES ('u1', ?, 'viewer'), ('u1', ?, 'admin')`, a.ID, b.ID)
	got, err := e.s.WorkspacesOf(t.Context(), "u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != b.ID || got[0].Role != "admin" || got[1].ID != a.ID || got[1].Role != "viewer" {
		t.Fatalf("got %+v", got)
	}
	if all, _ := e.s.AllWorkspaces(t.Context()); len(all) != 3 {
		t.Fatalf("all = %+v", all)
	}
	if none, _ := e.s.WorkspacesOf(t.Context(), "nobody"); none == nil || len(none) != 0 {
		t.Fatalf("none = %#v", none)
	}
}

func TestFolderLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	w := e.workspace(t, "W")
	dc := e.folder(t, w.ID, "", "Frankfurt")
	if ev := e.lastEvent(t); ev.action != ActionFolderCreate || ev.workspace != w.ID || ev.target != "folder:"+dc.ID {
		t.Fatalf("create event %+v", ev)
	}
	rack := e.folder(t, w.ID, dc.ID, "DC1")
	e.folder(t, w.ID, "", "DC1") // same name, other parent

	if _, err := e.s.CreateFolder(ctx, "u", w.ID, NewFolder{ParentID: dc.ID, Name: "dc1"}); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("sibling name: %v", err)
	}
	if _, err := e.s.CreateFolder(ctx, "u", w.ID, NewFolder{Name: "x", SortOrder: -1}); !errors.Is(err, ErrInvalidSortOrder) {
		t.Fatalf("sort order: %v", err)
	}

	name, order := "DC 1", 5
	got, err := e.s.UpdateFolder(ctx, "u", w.ID, rack.ID, FolderUpdate{Name: &name, SortOrder: &order})
	if err != nil || got.Name != name || got.SortOrder != 5 || got.ParentID != dc.ID {
		t.Fatalf("update: %+v %v", got, err)
	}

	if err := e.s.DeleteFolder(ctx, "u", w.ID, dc.ID); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("delete with subfolder: %v", err)
	}
	e.exec(t, `INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES ('h1', ?, ?, 'h1')`, w.ID, rack.ID)
	if err := e.s.DeleteFolder(ctx, "u", w.ID, rack.ID); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("delete with host: %v", err)
	}
	e.exec(t, `DELETE FROM hosts`)
	if err := e.s.DeleteFolder(ctx, "u", w.ID, rack.ID); err != nil {
		t.Fatal(err)
	}
	if ev := e.lastEvent(t); ev.action != ActionFolderDelete || ev.result != "success" {
		t.Fatalf("delete event %+v", ev)
	}
	list, err := e.s.Folders(ctx, e.all(t, w.ID))
	if err != nil || len(list) != 2 {
		t.Fatalf("folders = %+v %v", list, err)
	}
}

// TestFoldersStayInTheirWorkspace (T12): no folder operation reaches a
// folder or parent of another workspace.
func TestFoldersStayInTheirWorkspace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	a, b := e.workspace(t, "A"), e.workspace(t, "B")
	fa := e.folder(t, a.ID, "", "in A")
	fb := e.folder(t, b.ID, "", "in B")
	name := "renamed"

	checks := map[string]error{}
	_, checks["create under other parent"] = e.s.CreateFolder(ctx, "u", a.ID, NewFolder{ParentID: fb.ID, Name: "x"})
	_, checks["update"] = e.s.UpdateFolder(ctx, "u", a.ID, fb.ID, FolderUpdate{Name: &name})
	_, checks["move other folder"] = e.s.MoveFolder(ctx, "u", a.ID, fb.ID, "", nil)
	_, checks["move under other parent"] = e.s.MoveFolder(ctx, "u", a.ID, fa.ID, fb.ID, nil)
	checks["delete"] = e.s.DeleteFolder(ctx, "u", a.ID, fb.ID)
	_, checks["create in unknown workspace"] = e.s.CreateFolder(ctx, "u", "nope", NewFolder{Name: "x"})
	for name, err := range checks {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", name, err)
		}
	}
	list, _ := e.s.Folders(ctx, e.all(t, a.ID))
	if len(list) != 1 || list[0].ID != fa.ID {
		t.Fatalf("A lists %+v", list)
	}
	if got, _ := e.s.Folders(ctx, e.all(t, b.ID)); len(got) != 1 || got[0].Name != "in B" {
		t.Fatalf("B changed: %+v", got)
	}
}

func TestMoveFolder(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	w := e.workspace(t, "W")
	root := e.folder(t, w.ID, "", "root")
	child := e.folder(t, w.ID, root.ID, "child")
	grand := e.folder(t, w.ID, child.ID, "grand")
	other := e.folder(t, w.ID, "", "other")

	for name, target := range map[string]string{"itself": root.ID, "child": child.ID, "grandchild": grand.ID} {
		if _, err := e.s.MoveFolder(ctx, "u", w.ID, root.ID, target, nil); !errors.Is(err, ErrCycle) {
			t.Errorf("into %s: %v", name, err)
		}
		if ev := e.lastEvent(t); ev.action != ActionFolderMove || ev.result != "failure" {
			t.Errorf("into %s: event %+v", name, ev)
		}
	}

	order := 3
	moved, err := e.s.MoveFolder(ctx, "u", w.ID, child.ID, other.ID, &order)
	if err != nil || moved.ParentID != other.ID || moved.SortOrder != 3 {
		t.Fatalf("move: %+v %v", moved, err)
	}
	if ev := e.lastEvent(t); ev.details["old_parent"] != root.ID || ev.details["parent"] != other.ID {
		t.Fatalf("move event %+v", ev)
	}
	chain, err := ancestors(ctx, e.db, w.ID, grand.ID)
	if err != nil || len(chain) != 3 || chain[2].ID != other.ID {
		t.Fatalf("chain after move: %+v %v", chain, err)
	}
	if moved, err = e.s.MoveFolder(ctx, "u", w.ID, child.ID, "", nil); err != nil || moved.ParentID != "" {
		t.Fatalf("move to top level: %+v %v", moved, err)
	}
	e.folder(t, w.ID, other.ID, "child")
	if _, err := e.s.MoveFolder(ctx, "u", w.ID, child.ID, other.ID, nil); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("name clash: %v", err)
	}
}

func TestDepthBound(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	w := e.workspace(t, "W")
	parent := ""
	var chain []Folder
	for i := range MaxDepth {
		f := e.folder(t, w.ID, parent, fmt.Sprintf("level %d", i+1))
		chain = append(chain, f)
		parent = f.ID
	}
	if _, err := e.s.CreateFolder(ctx, "u", w.ID, NewFolder{ParentID: parent, Name: "too deep"}); !errors.Is(err, ErrTooDeep) {
		t.Fatalf("create at depth 33: %v", err)
	}
	// A two-level subtree fits at depth 31 but not under level 31.
	top := e.folder(t, w.ID, "", "top")
	e.folder(t, w.ID, top.ID, "below")
	if _, err := e.s.MoveFolder(ctx, "u", w.ID, top.ID, chain[MaxDepth-2].ID, nil); !errors.Is(err, ErrTooDeep) {
		t.Fatalf("move to depth 32+1: %v", err)
	}
	if _, err := e.s.MoveFolder(ctx, "u", w.ID, top.ID, chain[MaxDepth-3].ID, nil); err != nil {
		t.Fatalf("move to depth 31+1: %v", err)
	}
}

// TestCorruptTreeIsBounded (T0.2): a cycle written behind the service's
// back makes walks fail instead of looping.
func TestCorruptTreeIsBounded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	w := e.workspace(t, "W")
	a := e.folder(t, w.ID, "", "a")
	b := e.folder(t, w.ID, a.ID, "b")
	c := e.folder(t, w.ID, "", "c")
	e.exec(t, `UPDATE folders SET parent_id = ? WHERE id = ?`, b.ID, a.ID)

	if _, err := ancestors(ctx, e.db, w.ID, a.ID); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("ancestors: %v", err)
	}
	if _, err := e.s.CreateFolder(ctx, "u", w.ID, NewFolder{ParentID: b.ID, Name: "x"}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("create under cycle: %v", err)
	}
	// Server-side failures are audited too, without the error text.
	if ev := e.lastEvent(t); ev.action != ActionFolderCreate || ev.result != "failure" || ev.details["error"] != "internal" {
		t.Fatalf("event %+v", ev)
	}
	if _, err := e.s.MoveFolder(ctx, "u", w.ID, a.ID, c.ID, nil); !errors.Is(err, ErrTooDeep) {
		t.Fatalf("move looping subtree: %v", err)
	}
}

func TestFolderCountBound(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.workspace(t, "W")
	e.exec(t, `WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO folders (id, workspace_id, name) SELECT 'f' || i, ?, 'f' || i FROM n`, MaxFolders, w.ID)
	if _, err := e.s.CreateFolder(t.Context(), "u", w.ID, NewFolder{Name: "one more"}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("create past the bound: %v", err)
	}
}

// TestUnwrittenFailureEventIsReported: if a failure event cannot be
// written, the caller still sees the refusal and also ErrNotAudited.
func TestUnwrittenFailureEventIsReported(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.exec(t, `CREATE TRIGGER fail_failures BEFORE INSERT ON audit_events WHEN NEW.result = 'failure'
		BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`)
	_, err := e.s.CreateWorkspace(t.Context(), "u", "", "")
	if !errors.Is(err, ErrInvalidName) || !errors.Is(err, ErrNotAudited) {
		t.Fatalf("err = %v", err)
	}
}

// all returns what a workspace-wide viewer of ws may list: every folder.
func (e env) all(t *testing.T, ws string) rbac.VisibleSet {
	t.Helper()
	e.exec(t, `INSERT OR IGNORE INTO users (id, username) VALUES ('lister', 'lister')`)
	e.exec(t, `INSERT OR IGNORE INTO memberships (user_id, workspace_id, role) VALUES ('lister', ?, 'viewer')`, ws)
	vis, err := rbac.New(e.db.DB, audit.New(e.db.DB)).Visible(t.Context(), "lister", ws)
	if err != nil || !vis.All() {
		t.Fatalf("visible set of %s: %v", ws, err)
	}
	return vis
}

// TestWorkspacesOfShowsScope (T10.1c): a folder-scoped membership is marked
// "folders" and a workspace-wide one "workspace", with the base role.
func TestWorkspacesOfShowsScope(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, b := e.workspace(t, "A side"), e.workspace(t, "B side")
	e.exec(t, `INSERT INTO users (id, username) VALUES ('u1', 'u1')`)
	e.exec(t, `INSERT INTO memberships (user_id, workspace_id, role, scope) VALUES ('u1', ?, 'none', 'folders'),
		('u1', ?, 'viewer', 'workspace')`, a.ID, b.ID)
	got, err := e.s.WorkspacesOf(t.Context(), "u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != a.ID || got[0].Scope != "folders" || got[0].Role != "none" ||
		got[1].ID != b.ID || got[1].Scope != "workspace" || got[1].Role != "viewer" {
		t.Fatalf("got %+v", got)
	}
}

// TestWorkspaceContents: what blocks a deletion and what would go with it are
// counted, and the event keeps the counts (T182).
func TestWorkspaceContents(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, other := e.workspace(t, "Client A"), e.workspace(t, "Client B")
	e.folder(t, other.ID, "", "elsewhere")
	e.exec(t, `INSERT INTO users (id, username) VALUES ('u1', 'u1')`)
	e.exec(t, `INSERT INTO memberships (user_id, workspace_id, role) VALUES ('u1', ?, 'viewer')`, a.ID)
	e.exec(t, `INSERT INTO user_prefs (user_id, workspace_id, key, value, updated_at) VALUES ('u1', ?, 'layouts', '[]', 't')`, a.ID)
	for i, name := range []string{"one", "two"} {
		e.exec(t, `INSERT INTO macros (id, workspace_id, name, body, params, revision, updated_at) VALUES (?, ?, ?, 'ls', '[]', 1, 't')`,
			i, a.ID, name)
	}
	folder := e.folder(t, a.ID, "", "DC1")
	want := []WorkspaceItem{{"members", 1}, {"macros", 2}, {"preferences", 1}}
	c, err := e.s.WorkspaceContents(t.Context(), a.ID)
	if err != nil || !slices.Equal(c.Blocking, []WorkspaceItem{{"folders", 1}}) || !slices.Equal(c.Lost, want) {
		t.Fatalf("contents %+v, %v", c, err)
	}
	if _, err := e.s.WorkspaceContents(t.Context(), "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown workspace: %v", err)
	}
	e.exec(t, `DELETE FROM folders WHERE id = ?`, folder.ID)
	// What the admin was not shown is not deleted.
	for _, seen := range []SeenWorkspace{{"Client", want}, {a.Name, want[:2]}, {a.Name, []WorkspaceItem{{"members", 1}, {"macros", 1}, {"preferences", 1}}}} {
		if err := e.s.DeleteWorkspace(t.Context(), "admin", a.ID, &seen); !errors.Is(err, ErrWorkspaceChanged) {
			t.Fatalf("seen %+v: %v", seen, err)
		}
	}
	if err := e.s.DeleteWorkspace(t.Context(), "admin", a.ID, &SeenWorkspace{a.Name, want}); err != nil {
		t.Fatal(err)
	}
	ev := e.lastEvent(t)
	if ev.details["memberships_removed"] != float64(1) || ev.details["macros_removed"] != float64(2) || ev.details["preferences_removed"] != float64(1) {
		t.Fatalf("event %+v", ev)
	}
}

// Every table that belongs to a workspace is counted before one is deleted,
// or named here with the reason it is not (T182).
func TestWorkspaceContentsCoversSchema(t *testing.T) {
	t.Parallel()
	skipped := map[string]string{ // #nosec G101 -- table names
		"audit_events":          "the log keeps its rows",
		"recording_policies":    "a policy, not something a user made",
		"fleet_policies":        "likewise",
		"telnet_policies":       "likewise",
		"server_tools_policies": "likewise",
		"sudo_hosts":            "goes with its host",
		"folder_grants":         "goes with its folder or member, which are counted",
		"credential_previous":   "goes with its credential profile",
		"host_tags":             "goes with its host",
		"remote_endpoints":      "likewise",
		"rdp_certs":             "goes with its endpoint",
		"telnet_endpoints":      "likewise",
		"macro_revisions":       "goes with its macro",
		"runbook_files":         "goes with its runbook",
		"runbook_revisions":     "likewise",
		"fleet_runbook_runs":    "goes with its run",
		"login_addresses":       "goes with its credential profile",
		"alert_settings":        "a policy, not something a user made",
		"alert_targets":         "goes with its host or folder",
		"alert_hosts":           "goes with its host",
		"alert_logins":          "a count of refused logins",
		"alert_problems":        "goes with its host",
		"notify_outbox":         "goes with its channel",
		"schedule_hosts":        "goes with its host",
	}
	e := newEnv(t)
	rows, err := e.db.QueryContext(t.Context(), `SELECT m.name FROM sqlite_schema m JOIN pragma_table_info(m.name) c
		WHERE m.type = 'table' AND c.name = 'workspace_id' ORDER BY m.name`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			t.Fatal(err)
		}
		listed := slices.ContainsFunc(contentsOf, func(c struct {
			kind, table string
			blocks      bool
		}) bool {
			return c.table == table
		})
		if _, ok := skipped[table]; ok == listed {
			t.Errorf("table %s: listed %t, skipped %t", table, listed, ok)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}
