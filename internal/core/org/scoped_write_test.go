package org

import (
	"errors"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// TestScopedFolderWrites (T10.1b1b): a folder-scoped member creates, moves
// and deletes folders only with edit on every folder the change touches; a
// hidden folder answers exactly as a missing one; choosing a jump host
// needs connect on it, and a hidden one answers as a missing one (review
// H1); the top level stays with workspace-wide members.
func TestScopedFolderWrites(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	w, err := e.s.CreateWorkspace(ctx, "actor", "W", "")
	if err != nil {
		t.Fatal(err)
	}
	mk := func(parent, name string) string {
		t.Helper()
		f, err := e.s.CreateFolder(ctx, "actor", w.ID, NewFolder{ParentID: parent, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	// R > A > A1, R > A > A2, R > B, R > V, R > D; the member is operator
	// on A and D and viewer on V.
	r := mk("", "R")
	a := mk(r, "A")
	a1 := mk(a, "A1")
	a2 := mk(a, "A2")
	b := mk(r, "B")
	v := mk(r, "V")
	d := mk(r, "D")
	jumpA, jumpB, jumpV := id.New(), id.New(), id.New()
	e.exec(t, `INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES (?, ?, ?, 'ja'), (?, ?, ?, 'jb'), (?, ?, ?, 'jv')`,
		jumpA, w.ID, a, jumpB, w.ID, b, jumpV, w.ID, v)

	e.exec(t, `INSERT INTO users (id, username) VALUES ('scoped', 'scoped')`)
	rb := rbac.New(e.db.DB, audit.New(e.db.DB))
	if err := rb.SetScopedMembership(ctx, "actor", "scoped", w.ID, rbac.RoleNone); err != nil {
		t.Fatal(err)
	}
	for _, g := range []struct {
		folder string
		role   rbac.Role
	}{{a, rbac.RoleOperator}, {d, rbac.RoleOperator}, {v, rbac.RoleViewer}} {
		if err := rb.SetGrant(ctx, "actor", "scoped", w.ID, g.folder, g.role, false); err != nil {
			t.Fatal(err)
		}
	}
	s := New(e.db.DB, audit.New(e.db.DB), rb)
	missing := id.New()
	jump := func(h string) Settings { return Settings{JumpHost: &h} }

	created, err := s.CreateFolder(ctx, "scoped", w.ID, NewFolder{ParentID: a, Name: "new"})
	if err != nil {
		t.Fatalf("create under a granted folder: %v", err)
	}
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"create under a hidden folder", ret(s.CreateFolder(ctx, "scoped", w.ID, NewFolder{ParentID: b, Name: "x"})), ErrNotFound},
		{"create under a missing folder", ret(s.CreateFolder(ctx, "scoped", w.ID, NewFolder{ParentID: missing, Name: "x"})), ErrNotFound},
		// R shows only as an ancestor: a name taken under it must not show
		// through.
		{"create a taken name under an ancestor", ret(s.CreateFolder(ctx, "scoped", w.ID, NewFolder{ParentID: r, Name: "B"})), ErrNotFound},
		{"create at the top level", ret(s.CreateFolder(ctx, "scoped", w.ID, NewFolder{Name: "x"})), ErrFolderPermission},
		{"create under a viewer grant", ret(s.CreateFolder(ctx, "scoped", w.ID, NewFolder{ParentID: v, Name: "x"})), ErrFolderPermission},
		{"move into a hidden folder", ret(s.MoveFolder(ctx, "scoped", w.ID, a1, b, nil)), ErrNotFound},
		{"move into a missing folder", ret(s.MoveFolder(ctx, "scoped", w.ID, a1, missing, nil)), ErrNotFound},
		{"move to the top level", ret(s.MoveFolder(ctx, "scoped", w.ID, a1, "", nil)), ErrFolderPermission},
		{"move into a viewer grant", ret(s.MoveFolder(ctx, "scoped", w.ID, a1, v, nil)), ErrFolderPermission},
		{"move a granted folder out of its parent", ret(s.MoveFolder(ctx, "scoped", w.ID, a, d, nil)), ErrFolderPermission},
		{"delete a granted folder from its parent", s.DeleteFolder(ctx, "scoped", w.ID, d), ErrFolderPermission},
		{"choose a hidden jump host", s.SetFolderSettings(ctx, "scoped", w.ID, a1, jump(jumpB)), ErrUnknownRef},
		{"choose a missing jump host", s.SetFolderSettings(ctx, "scoped", w.ID, a1, jump(missing)), ErrUnknownRef},
		{"choose a jump host seen without connect", s.SetFolderSettings(ctx, "scoped", w.ID, a1, jump(jumpV)), ErrJumpHostPermission},
	} {
		if !errors.Is(tc.err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, tc.err, tc.want)
		}
	}
	// A hidden folder and a missing one give the same error text too.
	hidden := ret(s.CreateFolder(ctx, "scoped", w.ID, NewFolder{ParentID: b, Name: "x"}))
	gone := ret(s.CreateFolder(ctx, "scoped", w.ID, NewFolder{ParentID: missing, Name: "x"}))
	if hidden.Error() != gone.Error() {
		t.Fatalf("hidden %q, missing %q", hidden, gone)
	}

	// Renaming a granted top folder needs edit on its parent, whose other
	// children are hidden (review M2); a folder below it renames.
	newName := "B"
	if _, err := s.UpdateFolder(ctx, "scoped", w.ID, a, FolderUpdate{Name: &newName}); !errors.Is(err, ErrFolderPermission) {
		t.Fatalf("rename a granted top folder: %v", err)
	}
	if _, err := s.UpdateFolder(ctx, "scoped", w.ID, b, FolderUpdate{Name: &newName}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rename a hidden folder: %v", err)
	}
	newName = "A1 renamed"
	if _, err := s.UpdateFolder(ctx, "scoped", w.ID, a1, FolderUpdate{Name: &newName}); err != nil {
		t.Fatalf("rename inside the grant: %v", err)
	}

	// Inside the grants everything works.
	if _, err := s.MoveFolder(ctx, "scoped", w.ID, a1, a2, nil); err != nil {
		t.Fatalf("move inside the grant: %v", err)
	}
	if _, err := s.MoveFolder(ctx, "scoped", w.ID, created.ID, d, nil); err != nil {
		t.Fatalf("move between two grants: %v", err)
	}
	if err := s.SetFolderSettings(ctx, "scoped", w.ID, a1, jump(jumpA)); err != nil {
		t.Fatalf("choose a visible jump host: %v", err)
	}
	if err := s.DeleteFolder(ctx, "scoped", w.ID, created.ID); err != nil {
		t.Fatalf("delete inside the grant: %v", err)
	}

	// A move that makes a folder inherit a hidden jump host is choosing
	// it (review H1): D now resolves jb.
	if err := e.s.SetFolderSettings(ctx, "actor", w.ID, d, jump(jumpB)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MoveFolder(ctx, "scoped", w.ID, a2, d, nil); !errors.Is(err, ErrUnknownRef) {
		t.Fatalf("move under a hidden jump host: %v", err)
	}
	if err := e.s.SetFolderSettings(ctx, "actor", w.ID, d, jump(jumpA)); err != nil {
		t.Fatal(err)
	}
	// a2 holds a1, which sets its own jump host; a2 itself resolves none
	// before and ja after.
	if _, err := s.MoveFolder(ctx, "scoped", w.ID, a2, d, nil); err != nil {
		t.Fatalf("move under a visible jump host: %v", err)
	}

	// The member's settings write keeps the own jump host they cannot see
	// (their answer left it out); a workspace member clears it.
	if err := e.s.SetFolderSettings(ctx, "actor", w.ID, a, jump(jumpB)); err != nil {
		t.Fatal(err)
	}
	user := "root"
	if err := s.SetFolderSettings(ctx, "scoped", w.ID, a, Settings{SSHUser: &user}); err != nil {
		t.Fatalf("settings with a hidden own jump host: %v", err)
	}
	own, _, err := s.FolderSettings(ctx, w.ID, a)
	if err != nil || own.JumpHost == nil || *own.JumpHost != jumpB || own.SSHUser == nil {
		t.Fatalf("own settings after the member's write: %+v, %v", own, err)
	}
	if ev := e.lastEvent(t); ev.details["jump_host"] != nil {
		t.Fatalf("kept jump host recorded as changed: %+v", ev)
	}
	if err := e.s.SetFolderSettings(ctx, "actor", w.ID, a, Settings{}); err != nil {
		t.Fatal(err)
	}
	if own, _, _ := s.FolderSettings(ctx, w.ID, a); own.JumpHost != nil {
		t.Fatalf("a workspace member's write kept the jump host")
	}
}

// TestFolderGrantsAudited (T10.1a L3): a folder move counts the grants
// that move with the subtree, and a folder delete the grants it removes.
func TestFolderGrantsAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	w, err := e.s.CreateWorkspace(ctx, "actor", "W", "")
	if err != nil {
		t.Fatal(err)
	}
	mk := func(parent, name string) string {
		t.Helper()
		f, err := e.s.CreateFolder(ctx, "actor", w.ID, NewFolder{ParentID: parent, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	a := mk("", "A")
	a1 := mk(a, "A1")
	c := mk("", "C")
	e.exec(t, `INSERT INTO users (id, username) VALUES ('s1', 's1'), ('s2', 's2')`)
	rb := rbac.New(e.db.DB, audit.New(e.db.DB))
	for _, g := range []struct{ user, folder string }{{"s1", a}, {"s2", a}, {"s2", a1}} {
		if err := rb.SetScopedMembership(ctx, "actor", g.user, w.ID, rbac.RoleNone); err != nil {
			t.Fatal(err)
		}
		if err := rb.SetGrant(ctx, "actor", g.user, w.ID, g.folder, rbac.RoleViewer, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.s.MoveFolder(ctx, "actor", w.ID, a, c, nil); err != nil {
		t.Fatal(err)
	}
	if ev := e.lastEvent(t); ev.action != ActionFolderMove || ev.details["grants_moved"] != float64(3) {
		t.Fatalf("move event %+v", ev)
	}
	if err := e.s.DeleteFolder(ctx, "actor", w.ID, a1); err != nil {
		t.Fatal(err)
	}
	if ev := e.lastEvent(t); ev.action != ActionFolderDelete || ev.details["grants_deleted"] != float64(1) {
		t.Fatalf("delete event %+v", ev)
	}
	if g, err := rb.Grants(ctx, "s2", w.ID); err != nil || len(g) != 1 {
		t.Fatalf("grants after the delete: %+v, %v", g, err)
	}
}

// ret returns a call's error, dropping its value.
func ret[T any](_ T, err error) error { return err }
