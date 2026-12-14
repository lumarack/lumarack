package org

import (
	"errors"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// TestScopedFolders (T10.1b1): a folder-scoped member's tree holds their
// granted subtrees, and the ancestors of those flagged AncestorOnly; no
// other folder is in it.
func TestScopedFolders(t *testing.T) {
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
	// R > S > A > A1, R > S > Sib, R > B, C.
	r := mk("", "R")
	s := mk(r, "S")
	a := mk(s, "A")
	mk(a, "A1")
	mk(s, "Sib")
	mk(r, "B")
	c := mk("", "C")
	mk(c, "C1")

	e.exec(t, `INSERT INTO users (id, username) VALUES ('scoped', 'scoped')`)
	authz := rbac.New(e.db.DB, audit.New(e.db.DB))
	if err := authz.SetScopedMembership(ctx, "actor", "scoped", w.ID, rbac.RoleNone); err != nil {
		t.Fatal(err)
	}
	tree := func() string {
		t.Helper()
		vis, err := authz.Visible(ctx, "scoped", w.ID)
		if err != nil {
			t.Fatal(err)
		}
		list, err := e.s.Folders(ctx, vis)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range list {
			name := f.Name
			if f.AncestorOnly {
				name += "*"
			}
			out = append(out, name)
		}
		return strings.Join(out, ",")
	}
	if got := tree(); got != "" {
		t.Errorf("no grants: %q", got)
	}
	if err := authz.SetGrant(ctx, "actor", "scoped", w.ID, a, rbac.RoleViewer, false); err != nil {
		t.Fatal(err)
	}
	if got := tree(); got != "A,A1,R*,S*" {
		t.Errorf("grant on A: %q", got)
	}
	if err := authz.SetGrant(ctx, "actor", "scoped", w.ID, c, rbac.RoleOperator, false); err != nil {
		t.Fatal(err)
	}
	if got := tree(); got != "A,A1,C,C1,R*,S*" {
		t.Errorf("grants on A and C: %q", got)
	}
	// A grant on an ancestor of another grant: nothing is ancestor-only
	// below it.
	if err := authz.SetGrant(ctx, "actor", "scoped", w.ID, s, rbac.RoleViewer, false); err != nil {
		t.Fatal(err)
	}
	if got := tree(); got != "A,A1,C,C1,R*,S,Sib" {
		t.Errorf("grants on S, A and C: %q", got)
	}
	// A base viewer sees the whole tree.
	if err := authz.SetScopedMembership(ctx, "actor", "scoped", w.ID, rbac.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if got := tree(); got != "A,A1,B,C,C1,R,S,Sib" {
		t.Errorf("base viewer: %q", got)
	}
	// The zero set lists nothing.
	if list, err := e.s.Folders(ctx, rbac.VisibleSet{}); err != nil || len(list) != 0 {
		t.Errorf("zero set: %v, %v", list, err)
	}
}

// A looping tree is an error for a scoped member, never a guess.
func TestScopedFoldersCorrupt(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	w, err := e.s.CreateWorkspace(ctx, "actor", "W", "")
	if err != nil {
		t.Fatal(err)
	}
	a, err := e.s.CreateFolder(ctx, "actor", w.ID, NewFolder{Name: "A"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := e.s.CreateFolder(ctx, "actor", w.ID, NewFolder{ParentID: a.ID, Name: "B"})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, `INSERT INTO users (id, username) VALUES ('scoped', 'scoped')`)
	authz := rbac.New(e.db.DB, audit.New(e.db.DB))
	if err := authz.SetScopedMembership(ctx, "actor", "scoped", w.ID, rbac.RoleNone); err != nil {
		t.Fatal(err)
	}
	if err := authz.SetGrant(ctx, "actor", "scoped", w.ID, b.ID, rbac.RoleViewer, false); err != nil {
		t.Fatal(err)
	}
	vis, err := authz.Visible(ctx, "scoped", w.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, `UPDATE folders SET parent_id = ? WHERE id = ?`, b.ID, a.ID)
	if _, err := e.s.Folders(ctx, vis); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("looping tree: %v, want ErrCorrupt", err)
	}
}
