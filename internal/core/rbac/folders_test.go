package rbac

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// allPermissions are the ten workspace permissions.
var allPermissions = []Permission{PermView, PermConnect, PermPower, PermEdit, PermViewCredentials,
	PermManageWorkspace, PermManageCredentials, PermTrustHostKeys, PermViewRecordings, PermRunFleet, PermViewAudit}

// tree builds, in workspace ws, the folders R > A > A1 > A1x and R > B,
// with host h-<folder> in each and h-root in no folder.
func (e env) tree(t *testing.T, ws string) {
	t.Helper()
	for _, f := range []struct{ id, parent string }{{"R", ""}, {"A", "R"}, {"A1", "A"}, {"A1x", "A1"}, {"B", "R"}} {
		var parent any
		if f.parent != "" {
			parent = ws + "-" + f.parent
		}
		e.exec(t, `INSERT INTO folders (id, workspace_id, parent_id, name) VALUES (?, ?, ?, ?)`, ws+"-"+f.id, ws, parent, f.id)
		e.exec(t, `INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES (?, ?, ?, ?)`, ws+"-h-"+f.id, ws, ws+"-"+f.id, f.id)
	}
	e.exec(t, `INSERT INTO hosts (id, workspace_id, name) VALUES (?, ?, 'root')`, ws+"-h-root", ws)
}

func (e env) scoped(t *testing.T, userID, ws string, base Role, grants ...Grant) {
	t.Helper()
	if err := e.s.SetScopedMembership(t.Context(), "actor", userID, ws, base); err != nil {
		t.Fatalf("scoped membership: %v", err)
	}
	for _, g := range grants {
		if err := e.s.SetGrant(t.Context(), "actor", userID, ws, g.FolderID, g.Role, g.Fleet); err != nil {
			t.Fatalf("grant %+v: %v", g, err)
		}
	}
}

// events returns "action result target details" of the audit events whose
// action starts with prefix, oldest first.
func (e env) events(t *testing.T, prefix string) []string {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT action || ' ' || result || ' ' || target || ' ' || details
		FROM audit_events WHERE action LIKE ? || '%' ORDER BY seq`, prefix)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestFolderGrantMatrix checks every base role × grant × grant depth ×
// permission for a folder-scoped member, through AuthorizeHost and
// AuthorizeFolder, and that Authorize refuses every permission with
// ErrScoped.
func TestFolderGrantMatrix(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.tree(t, "w")

	type grantCase struct {
		name  string
		grant *Grant // on folder A
	}
	grants := []grantCase{
		{"no grant", nil},
		{"viewer on A", &Grant{FolderID: "w-A", Role: RoleViewer}},
		{"operator on A", &Grant{FolderID: "w-A", Role: RoleOperator}},
		{"operator with fleet on A", &Grant{FolderID: "w-A", Role: RoleOperator, Fleet: true}},
	}
	// Objects relative to the grant on A: the folder itself, below it (two
	// depths), its parent, a sibling subtree and a host in no folder.
	objects := []struct {
		name    string
		host    string
		folder  string
		covered bool
	}{
		{"at the grant", "w-h-A", "w-A", true},
		{"one below", "w-h-A1", "w-A1", true},
		{"two below", "w-h-A1x", "w-A1x", true},
		{"parent", "w-h-R", "w-R", false},
		{"sibling", "w-h-B", "w-B", false},
		{"no folder", "w-h-root", "", false},
	}
	n := 0
	for _, base := range []Role{RoleNone, RoleViewer} {
		for _, gc := range grants {
			n++
			user := fmt.Sprintf("u%d", n)
			e.user(t, user, false)
			if gc.grant != nil {
				e.scoped(t, user, "w", base, *gc.grant)
			} else {
				e.scoped(t, user, "w", base)
			}
			for _, obj := range objects {
				for _, perm := range allPermissions {
					// The expected answer, from the brief's rules: a base viewer
					// views everything; a grant adds its role's permissions on
					// what it covers; admin-only permissions never.
					want := base == RoleViewer && perm == PermView
					if obj.covered && gc.grant != nil {
						switch gc.grant.Role {
						case RoleViewer:
							want = want || perm == PermView
						case RoleOperator:
							want = want || slices.Contains([]Permission{PermView, PermConnect, PermPower, PermEdit}, perm) ||
								(perm == PermRunFleet && gc.grant.Fleet)
						}
					}
					visible := base == RoleViewer || (obj.covered && gc.grant != nil)
					name := fmt.Sprintf("base %s, %s, %s, %s", base, gc.name, obj.name, perm)
					check := func(kind string, err error) {
						t.Helper()
						switch {
						case want && err != nil:
							t.Errorf("%s: %s = %v, want allowed", name, kind, err)
						case !want && visible && (err == nil || !errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotVisible)):
							t.Errorf("%s: %s = %v, want ErrForbidden", name, kind, err)
						case !want && !visible && !errors.Is(err, ErrNotVisible):
							t.Errorf("%s: %s = %v, want ErrNotVisible", name, kind, err)
						}
					}
					check("AuthorizeHost", e.s.AuthorizeHost(t.Context(), user, perm, "w", obj.host))
					if obj.folder != "" {
						check("AuthorizeFolder", e.s.AuthorizeFolder(t.Context(), user, perm, "w", obj.folder))
					}
				}
			}
			for _, perm := range allPermissions {
				err := e.s.Authorize(t.Context(), user, perm, "w")
				if !errors.Is(err, ErrScoped) || !errors.Is(err, ErrForbidden) {
					t.Errorf("base %s, %s: Authorize(%s) = %v, want ErrScoped wrapping ErrForbidden", base, gc.name, perm, err)
				}
			}
			// A host or folder that does not exist answers as a hidden one.
			for _, err := range []error{
				e.s.AuthorizeHost(t.Context(), user, PermView, "w", "missing"),
				e.s.AuthorizeFolder(t.Context(), user, PermView, "w", "missing"),
			} {
				if !errors.Is(err, ErrNotVisible) {
					t.Errorf("base %s, %s: missing object = %v, want ErrNotVisible", base, gc.name, err)
				}
			}
		}
	}
}

// Grants add up along the chain: a viewer grant above and an operator
// grant below give operator below and viewer above, and a fleet grant on
// one level is not lost to a plain operator grant on another.
func TestFolderGrantsAddUp(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.tree(t, "w")
	e.user(t, "u", false)
	e.scoped(t, "u", "w", RoleNone,
		Grant{FolderID: "w-R", Role: RoleViewer},
		Grant{FolderID: "w-A", Role: RoleOperator, Fleet: true},
		Grant{FolderID: "w-A1", Role: RoleOperator})
	for _, tc := range []struct {
		host string
		perm Permission
		ok   bool
	}{
		{"w-h-B", PermView, true}, {"w-h-B", PermConnect, false},
		{"w-h-A1x", PermConnect, true}, {"w-h-A1x", PermRunFleet, true},
		{"w-h-A", PermRunFleet, true}, {"w-h-R", PermEdit, false},
		{"w-h-root", PermView, false},
	} {
		if err := e.s.AuthorizeHost(t.Context(), "u", tc.perm, "w", tc.host); (err == nil) != tc.ok {
			t.Errorf("%s %s: %v, want allowed %v", tc.host, tc.perm, err, tc.ok)
		}
	}
}

// A workspace-wide member gets the same answer from Authorize,
// AuthorizeHost and AuthorizeFolder, for every role and permission, for
// hosts and folders that exist or not.
func TestWorkspaceMembersSameAnswer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.tree(t, "w")
	for _, role := range []Role{RoleAdmin, RoleOperator, RoleViewer} {
		user := "u-" + string(role)
		e.user(t, user, false)
		e.member(t, user, "w", role)
		for _, perm := range allPermissions {
			want := e.s.Authorize(t.Context(), user, perm, "w")
			for _, obj := range []string{"w-h-A1x", "w-h-root", "missing"} {
				if got := e.s.AuthorizeHost(t.Context(), user, perm, "w", obj); !errors.Is(got, want) || !errors.Is(want, got) { // the same sentinel, not only one that wraps it
					t.Errorf("%s %s host %s: %v, Authorize %v", role, perm, obj, got, want)
				}
			}
			for _, obj := range []string{"w-A1x", "missing"} {
				if got := e.s.AuthorizeFolder(t.Context(), user, perm, "w", obj); !errors.Is(got, want) || !errors.Is(want, got) { // the same sentinel, not only one that wraps it
					t.Errorf("%s %s folder %s: %v, Authorize %v", role, perm, obj, got, want)
				}
			}
		}
		v, err := e.s.Visible(t.Context(), user, "w")
		if err != nil || !v.All() || v.Scoped() || v.WorkspaceID() != "w" || len(v.Roots()) != 0 {
			t.Errorf("%s: Visible = %+v, %v", role, v, err)
		}
	}
	// Non-members, and everyone in another workspace.
	e.user(t, "stranger", false)
	e.workspace(t, "w2")
	e.tree(t, "w2")
	for _, err := range []error{
		e.s.AuthorizeHost(t.Context(), "stranger", PermView, "w", "w-h-A"),
		e.s.AuthorizeFolder(t.Context(), "stranger", PermView, "w", "w-A"),
		e.s.AuthorizeHost(t.Context(), "u-admin", PermView, "w2", "w2-h-A"),
	} {
		if !errors.Is(err, ErrNotMember) {
			t.Errorf("non-member: %v, want ErrNotMember", err)
		}
	}
	if _, err := e.s.Visible(t.Context(), "stranger", "w"); !errors.Is(err, ErrNotMember) {
		t.Errorf("Visible for a non-member: %v", err)
	}
	for _, err := range []error{
		e.s.AuthorizeHost(t.Context(), "", PermView, "w", "w-h-A"),
		e.s.AuthorizeHost(t.Context(), "u-admin", PermView, "", "w-h-A"),
		e.s.AuthorizeHost(t.Context(), "u-admin", PermManageUsers, "w", "w-h-A"),
		e.s.AuthorizeFolder(t.Context(), "u-admin", Permission("bogus"), "w", "w-A"),
	} {
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("bad arguments: %v, want ErrForbidden", err)
		}
	}
}

// A scoped member's grant in one workspace says nothing about another
// workspace's objects, even with the same folder names.
func TestScopedGrantStaysInWorkspace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.workspace(t, "w2")
	e.tree(t, "w")
	e.tree(t, "w2")
	e.user(t, "u", false)
	e.scoped(t, "u", "w", RoleNone, Grant{FolderID: "w-R", Role: RoleOperator})
	e.scoped(t, "u", "w2", RoleNone)
	if err := e.s.AuthorizeHost(t.Context(), "u", PermView, "w2", "w2-h-A"); !errors.Is(err, ErrNotVisible) {
		t.Fatalf("other workspace: %v", err)
	}
	// Asking with w's IDs in w2 finds nothing.
	if err := e.s.AuthorizeHost(t.Context(), "u", PermView, "w2", "w-h-A"); !errors.Is(err, ErrNotVisible) {
		t.Fatalf("w's host in w2: %v", err)
	}
	if err := e.s.SetGrant(t.Context(), "actor", "u", "w2", "w-A", RoleViewer, false); !errors.Is(err, ErrFolderNotFound) {
		t.Fatalf("grant on another workspace's folder: %v", err)
	}
}

func TestVisible(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.tree(t, "w")
	e.user(t, "none", false)
	e.user(t, "granted", false)
	e.user(t, "viewer", false)
	e.scoped(t, "none", "w", RoleNone)
	e.scoped(t, "granted", "w", RoleNone, Grant{FolderID: "w-B", Role: RoleViewer}, Grant{FolderID: "w-A1", Role: RoleOperator})
	e.scoped(t, "viewer", "w", RoleViewer, Grant{FolderID: "w-A", Role: RoleOperator})
	v, err := e.s.Visible(t.Context(), "none", "w")
	if err != nil || v.All() || !v.Scoped() || len(v.Roots()) != 0 {
		t.Fatalf("no grants: %+v, %v", v, err)
	}
	v, err = e.s.Visible(t.Context(), "granted", "w")
	if err != nil || v.All() || !v.Scoped() || strings.Join(v.Roots(), ",") != "w-A1,w-B" {
		t.Fatalf("granted: %+v, %v", v, err)
	}
	roots := v.Roots()
	roots[0] = "w-R"
	if v.Roots()[0] != "w-A1" {
		t.Fatal("Roots shares its slice")
	}
	for _, tc := range []struct {
		chain []string
		want  bool
	}{
		{[]string{"w-A1"}, true},
		{[]string{"w-A1x", "w-A1", "w-A"}, true},
		{[]string{"w-B"}, true},
		{[]string{"w-A"}, false},
		{[]string{"w-A2", "w-A"}, false},
		{nil, false},
	} {
		if got := v.Covers(tc.chain); got != tc.want {
			t.Errorf("granted covers %v: %v, want %v", tc.chain, got, tc.want)
		}
	}
	v, err = e.s.Visible(t.Context(), "viewer", "w")
	if err != nil || !v.All() || !v.Scoped() || !v.Covers(nil) || !v.Covers([]string{"w-B"}) {
		t.Fatalf("base viewer: %+v, %v", v, err)
	}
	var zero VisibleSet
	if zero.All() || zero.Scoped() || len(zero.Roots()) != 0 || zero.WorkspaceID() != "" ||
		zero.Covers(nil) || zero.Covers([]string{"w-A"}) {
		t.Fatal("the zero VisibleSet shows something")
	}
}

// A looping or too deep folder tree is an error, never a grant.
func TestScopedChainLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.tree(t, "w")
	e.user(t, "u", false)
	e.scoped(t, "u", "w", RoleNone, Grant{FolderID: "w-R", Role: RoleOperator})

	// A chain of exactly MaxFolderDepth levels below R is too deep only
	// past the limit: the deepest host of MaxFolderDepth levels answers,
	// one more level fails.
	parent := "w-R"
	for i := 2; i <= MaxFolderDepth+1; i++ {
		id := fmt.Sprintf("w-d%d", i)
		e.exec(t, `INSERT INTO folders (id, workspace_id, parent_id, name) VALUES (?, 'w', ?, ?)`, id, parent, id)
		e.exec(t, `INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES (?, 'w', ?, ?)`, "h-"+id, id, id)
		parent = id
	}
	if err := e.s.AuthorizeHost(t.Context(), "u", PermConnect, "w", fmt.Sprintf("h-w-d%d", MaxFolderDepth)); err != nil {
		t.Fatalf("host at depth %d: %v", MaxFolderDepth, err)
	}
	err := e.s.AuthorizeHost(t.Context(), "u", PermConnect, "w", fmt.Sprintf("h-w-d%d", MaxFolderDepth+1))
	if err == nil || !errors.Is(err, errCorrupt) {
		t.Fatalf("host past the depth limit: %v, want an error", err)
	}

	// A loop A > A1 > A1x > A: every object in it fails, none is granted.
	e.exec(t, `UPDATE folders SET parent_id = 'w-A1x' WHERE id = 'w-A'`)
	for _, obj := range []string{"w-h-A", "w-h-A1x"} {
		if err := e.s.AuthorizeHost(t.Context(), "u", PermView, "w", obj); err == nil || !errors.Is(err, errCorrupt) {
			t.Errorf("%s in a loop: %v, want an error", obj, err)
		}
	}
	if err := e.s.AuthorizeFolder(t.Context(), "u", PermView, "w", "w-A1"); err == nil || !errors.Is(err, errCorrupt) {
		t.Errorf("folder in a loop: %v, want an error", err)
	}
	// Outside the loop nothing changes.
	if err := e.s.AuthorizeHost(t.Context(), "u", PermConnect, "w", "w-h-B"); err != nil {
		t.Errorf("host outside the loop: %v", err)
	}
}

// A grant names its folder: moving the folder moves the access with it,
// and the next check sees the move (nothing is cached).
func TestGrantOnMovedFolder(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.tree(t, "w")
	e.user(t, "u", false)
	e.scoped(t, "u", "w", RoleNone, Grant{FolderID: "w-B", Role: RoleOperator})
	if err := e.s.AuthorizeHost(t.Context(), "u", PermConnect, "w", "w-h-A1x"); !errors.Is(err, ErrNotVisible) {
		t.Fatalf("before the move: %v", err)
	}
	// A1 (with A1x) moves under B; A stays where it was.
	e.exec(t, `UPDATE folders SET parent_id = 'w-B' WHERE id = 'w-A1'`)
	if err := e.s.AuthorizeHost(t.Context(), "u", PermConnect, "w", "w-h-A1x"); err != nil {
		t.Fatalf("moved into the grant: %v", err)
	}
	if err := e.s.AuthorizeHost(t.Context(), "u", PermView, "w", "w-h-A"); !errors.Is(err, ErrNotVisible) {
		t.Fatalf("A after the move: %v", err)
	}
	// B, with its grant, moves under A: the grant follows.
	e.exec(t, `UPDATE folders SET parent_id = NULL WHERE id = 'w-A1'`)
	e.exec(t, `UPDATE folders SET parent_id = 'w-A' WHERE id = 'w-B'`)
	if err := e.s.AuthorizeFolder(t.Context(), "u", PermEdit, "w", "w-B"); err != nil {
		t.Fatalf("grant on a moved folder: %v", err)
	}
	if err := e.s.AuthorizeHost(t.Context(), "u", PermView, "w", "w-h-A1x"); !errors.Is(err, ErrNotVisible) {
		t.Fatalf("moved out of the grant: %v", err)
	}
	// A host moved out of the grant disappears at once.
	e.exec(t, `UPDATE hosts SET folder_id = 'w-R' WHERE id = 'w-h-B'`)
	if err := e.s.AuthorizeHost(t.Context(), "u", PermView, "w", "w-h-B"); !errors.Is(err, ErrNotVisible) {
		t.Fatalf("host moved out: %v", err)
	}
}

// Deleting a folder deletes the grants on it; removing the membership
// deletes all of them, and the event says how many.
func TestGrantCascade(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.tree(t, "w")
	e.user(t, "u", false)
	e.scoped(t, "u", "w", RoleNone, Grant{FolderID: "w-A1x", Role: RoleOperator}, Grant{FolderID: "w-B", Role: RoleViewer})
	e.exec(t, `DELETE FROM hosts WHERE folder_id = 'w-A1x'`)
	e.exec(t, `DELETE FROM folders WHERE id = 'w-A1x'`)
	g, err := e.s.Grants(t.Context(), "u", "w")
	if err != nil || len(g) != 1 || g[0] != (Grant{FolderID: "w-B", Role: RoleViewer}) {
		t.Fatalf("grants after folder delete: %+v, %v", g, err)
	}
	if err := e.s.RemoveMembership(t.Context(), "actor", "u", "w"); err != nil {
		t.Fatal(err)
	}
	if g, err := e.s.Grants(t.Context(), "u", "w"); err != nil || len(g) != 0 {
		t.Fatalf("grants after membership delete: %+v, %v", g, err)
	}
	got := e.events(t, ActionMembershipRemove)
	if len(got) != 1 || got[0] != `membership.remove success user:u {"grants_cleared":1}` {
		t.Fatalf("remove event: %q", got)
	}
}

// Changing scope either way is one transaction, audited: to workspace
// deletes the grants, to folders ends the workspace-wide role and its
// run_fleet grant.
func TestScopeChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.tree(t, "w")
	e.user(t, "u", false)
	fleet := true
	if err := e.s.SetMembershipFleet(t.Context(), "actor", "u", "w", RoleOperator, &fleet); err != nil {
		t.Fatal(err)
	}
	e.scoped(t, "u", "w", RoleNone, Grant{FolderID: "w-A", Role: RoleOperator}, Grant{FolderID: "w-B", Role: RoleViewer})
	if err := e.s.Authorize(t.Context(), "u", PermRunFleet, "w"); !errors.Is(err, ErrScoped) {
		t.Fatalf("after scoping: %v", err)
	}
	ms, err := e.s.Memberships(t.Context(), "u")
	if err != nil || len(ms) != 1 || !ms[0].Scoped || ms[0].Role != RoleNone || ms[0].Fleet {
		t.Fatalf("memberships: %+v, %v", ms, err)
	}
	// Base role change keeps the grants.
	e.scoped(t, "u", "w", RoleViewer)
	if g, _ := e.s.Grants(t.Context(), "u", "w"); len(g) != 2 {
		t.Fatalf("grants after base change: %+v", g)
	}
	e.member(t, "u", "w", RoleViewer)
	if g, _ := e.s.Grants(t.Context(), "u", "w"); len(g) != 0 {
		t.Fatalf("grants after scope change: %+v", g)
	}
	if err := e.s.Authorize(t.Context(), "u", PermView, "w"); err != nil {
		t.Fatalf("workspace viewer again: %v", err)
	}
	if err := e.s.AuthorizeHost(t.Context(), "u", PermConnect, "w", "w-h-A"); !errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotVisible) {
		t.Fatalf("old grant after scope change: %v", err)
	}
	got := e.events(t, ActionMembershipSet)
	want := []string{
		`membership.set success user:u {"fleet":true,"fleet_granted":true,"role":"operator"}`,
		`membership.set success user:u {"fleet_cleared":true,"previous_role":"operator","previous_scope":"workspace","role":"none","scope":"folders"}`,
		`membership.set success user:u {"previous_role":"none","previous_scope":"folders","role":"viewer","scope":"folders"}`,
		`membership.set success user:u {"grants_cleared":2,"previous_role":"viewer","previous_scope":"folders","role":"viewer","scope":"workspace"}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, base := range []Role{RoleAdmin, RoleOperator, "", "root"} {
		if err := e.s.SetScopedMembership(t.Context(), "actor", "u", "w", base); !errors.Is(err, ErrBaseRole) {
			t.Errorf("base %q: %v", base, err)
		}
	}
	if err := e.s.SetMembership(t.Context(), "actor", "u", "w", RoleNone); !errors.Is(err, ErrInvalidRole) {
		t.Errorf("workspace role none: %v", err)
	}
	if err := e.s.SetScopedMembership(t.Context(), "actor", "nobody", "w", RoleNone); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
}

// Grants are audited, refused with a reason, and limited per membership.
func TestGrantsAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.tree(t, "w")
	e.user(t, "u", false)
	e.user(t, "wide", false)
	e.member(t, "wide", "w", RoleOperator)
	e.scoped(t, "u", "w", RoleNone)
	ctx := t.Context()
	steps := []struct {
		err  error
		want error
	}{
		{e.s.SetGrant(ctx, "actor", "u", "w", "w-A", RoleViewer, false), nil},
		{e.s.SetGrant(ctx, "actor", "u", "w", "w-A", RoleOperator, true), nil},
		{e.s.SetGrant(ctx, "actor", "u", "w", "w-B", RoleAdmin, false), ErrGrantRole},
		{e.s.SetGrant(ctx, "actor", "u", "w", "w-B", RoleViewer, true), ErrFleetRole},
		{e.s.SetGrant(ctx, "actor", "u", "w", "missing", RoleViewer, false), ErrFolderNotFound},
		{e.s.SetGrant(ctx, "actor", "wide", "w", "w-B", RoleViewer, false), ErrNotScoped},
		{e.s.SetGrant(ctx, "actor", "nobody", "w", "w-B", RoleViewer, false), ErrNotFound},
		{e.s.RemoveGrant(ctx, "actor", "u", "w", "w-A"), nil},
		{e.s.RemoveGrant(ctx, "actor", "u", "w", "w-A"), ErrGrantNotFound},
	}
	for i, s := range steps {
		if !errors.Is(s.err, s.want) || (s.want == nil) != (s.err == nil) {
			t.Errorf("step %d: %v, want %v", i, s.err, s.want)
		}
	}
	got := e.events(t, "membership.")
	want := []string{
		`membership.set success user:u {"role":"none","scope":"folders"}`,
		`membership.grant success user:u {"fleet":false,"folder":"w-A","role":"viewer"}`,
		`membership.grant success user:u {"fleet":true,"folder":"w-A","replaced_fleet":false,"replaced_role":"viewer","role":"operator"}`,
		`membership.grant failure user:u {"error":"a folder grant's role must be viewer or operator","fleet":false,"folder":"w-B","role":"admin"}`,
		`membership.grant failure user:u {"error":"only operators can be granted run_fleet","fleet":true,"folder":"w-B","role":"viewer"}`,
		`membership.grant failure user:u {"error":"folder not found","fleet":false,"folder":"missing","role":"viewer"}`,
		`membership.grant failure user:wide {"error":"the membership is not folder-scoped","fleet":false,"folder":"w-B","role":"viewer"}`,
		`membership.grant failure user:nobody {"error":"user, workspace or membership not found","fleet":false,"folder":"w-B","role":"viewer"}`,
		`membership.revoke_grant success user:u {"fleet":true,"folder":"w-A","role":"operator"}`,
		`membership.revoke_grant failure user:u {"error":"folder grant not found","folder":"w-A"}`,
	}
	// The first event is the operator membership of "wide".
	if len(got) < 1 || strings.Join(got[1:], "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant after the first:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// The limit counts new grants only; replacing one at the limit works.
	for i := range MaxGrants {
		id := fmt.Sprintf("w-g%d", i)
		e.exec(t, `INSERT INTO folders (id, workspace_id, name) VALUES (?, 'w', ?)`, id, id)
		e.exec(t, `INSERT INTO folder_grants (workspace_id, user_id, folder_id, role) VALUES ('w', 'u', ?, 'viewer')`, id)
	}
	if err := e.s.SetGrant(ctx, "actor", "u", "w", "w-B", RoleViewer, false); !errors.Is(err, ErrTooManyGrants) {
		t.Fatalf("grant past the limit: %v", err)
	}
	if err := e.s.SetGrant(ctx, "actor", "u", "w", "w-g0", RoleOperator, false); err != nil {
		t.Fatalf("replacing at the limit: %v", err)
	}
}

// The username routes refuse an invalid role before the lookup, as
// SetMember does.
func TestScopedMemberByUsername(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.tree(t, "w")
	e.user(t, "Bob", false)
	ctx := t.Context()
	if err := e.s.SetScopedMember(ctx, "actor", "w", "Bob", RoleNone); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetMemberGrant(ctx, "actor", "w", "Bob", "w-A", RoleOperator, true); err != nil {
		t.Fatal(err)
	}
	if err := e.s.AuthorizeHost(ctx, "Bob", PermRunFleet, "w", "w-h-A1"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.RemoveMemberGrant(ctx, "actor", "w", "Bob", "w-A"); err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		e.s.SetScopedMember(ctx, "actor", "w", "nobody", RoleNone),
		e.s.SetMemberGrant(ctx, "actor", "w", "nobody", "w-A", RoleViewer, false),
		e.s.RemoveMemberGrant(ctx, "actor", "w", "nobody", "w-A"),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("unknown username: %v", err)
		}
	}
	if err := e.s.SetScopedMember(ctx, "actor", "w", "nobody", RoleAdmin); !errors.Is(err, ErrBaseRole) {
		t.Errorf("invalid base for an unknown username: %v", err)
	}
	if err := e.s.SetMemberGrant(ctx, "actor", "w", "nobody", "w-A", RoleViewer, true); !errors.Is(err, ErrFleetRole) {
		t.Errorf("invalid fleet for an unknown username: %v", err)
	}
	ms, err := e.s.Members(ctx, "w")
	if err != nil || len(ms) != 1 || !ms[0].Scoped {
		t.Fatalf("members: %+v, %v", ms, err)
	}
	all, err := e.s.WorkspaceGrants(ctx, "w")
	if err != nil || len(all) != 0 {
		t.Fatalf("workspace grants: %+v, %v", all, err)
	}
}

// TestAuthorizeSomeHost (T10.1c): a folder-scoped member holds a permission
// on some host only through an operator grant whose subtree holds a host.
// Viewer grants, empty subtrees and no grant answer ErrNotVisible; a
// workspace-wide member gets Authorize's answer.
func TestAuthorizeSomeHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.tree(t, "w")
	e.exec(t, `INSERT INTO folders (id, workspace_id, parent_id, name) VALUES ('w-E', 'w', 'w-R', 'E')`)
	for _, u := range []string{"none", "viewer", "empty", "leaf", "top", "stranger", "admin", "oper"} {
		e.user(t, u, false)
	}
	e.scoped(t, "none", "w", RoleNone)
	e.scoped(t, "viewer", "w", RoleNone, Grant{FolderID: "w-B", Role: RoleViewer})
	e.scoped(t, "empty", "w", RoleNone, Grant{FolderID: "w-E", Role: RoleOperator})
	e.scoped(t, "leaf", "w", RoleNone, Grant{FolderID: "w-A1x", Role: RoleOperator})
	e.scoped(t, "top", "w", RoleViewer, Grant{FolderID: "w-R", Role: RoleOperator})
	e.member(t, "admin", "w", RoleAdmin)
	e.member(t, "oper", "w", RoleOperator)
	// A member with an operator grant with a host in workspace x and nothing in w.
	e.workspace(t, "x")
	e.tree(t, "x")
	e.user(t, "cross", false)
	e.scoped(t, "cross", "w", RoleNone)
	e.scoped(t, "cross", "x", RoleNone, Grant{FolderID: "x-R", Role: RoleOperator})
	if err := e.s.AuthorizeSomeHost(t.Context(), "cross", PermPower, "w"); !errors.Is(err, ErrNotVisible) {
		t.Errorf("operator in another workspace unlocks w: %v", err)
	}
	for _, tc := range []struct {
		user string
		perm Permission
		want error
	}{
		{"none", PermPower, ErrNotVisible},
		{"viewer", PermPower, ErrNotVisible},
		{"viewer", PermView, ErrNotVisible},
		{"empty", PermPower, ErrNotVisible},
		{"leaf", PermPower, nil},
		{"leaf", PermConnect, nil},
		{"top", PermPower, nil},
		{"top", PermManageWorkspace, ErrNotVisible},
		{"leaf", PermManageWorkspace, ErrNotVisible},
		{"admin", PermPower, nil},
		{"oper", PermPower, nil},
		{"stranger", PermPower, ErrNotMember},
	} {
		got := e.s.AuthorizeSomeHost(t.Context(), tc.user, tc.perm, "w")
		switch {
		case tc.want == nil && got != nil:
			t.Errorf("%s %s: %v, want nil", tc.user, tc.perm, got)
		case tc.want != nil && !errors.Is(got, tc.want):
			t.Errorf("%s %s: %v, want %v", tc.user, tc.perm, got, tc.want)
		}
	}
	if err := e.s.AuthorizeSomeHost(t.Context(), "leaf", PermPower, "other"); !errors.Is(err, ErrNotMember) {
		t.Errorf("another workspace: %v", err)
	}
}
