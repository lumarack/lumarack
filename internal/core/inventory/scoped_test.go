package inventory

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// scopedSet makes user a folder-scoped member of ws with base role none
// and an operator grant on each of folders, and returns their visible set.
func (e env) scopedSet(t *testing.T, ws, user string, folders ...string) rbac.VisibleSet {
	t.Helper()
	e.exec(t, `INSERT OR IGNORE INTO users (id, username) VALUES (?, ?)`, user, user)
	authz := rbac.New(e.db.DB, audit.New(e.db.DB))
	if err := authz.SetScopedMembership(t.Context(), "actor", user, ws, rbac.RoleNone); err != nil {
		t.Fatal(err)
	}
	for _, f := range folders {
		if err := authz.SetGrant(t.Context(), "actor", user, ws, f, rbac.RoleOperator, false); err != nil {
			t.Fatal(err)
		}
	}
	vis, err := authz.Visible(t.Context(), user, ws)
	if err != nil {
		t.Fatal(err)
	}
	return vis
}

// hostNames returns a function that lists a page's host names, failing t
// on an error.
func hostNames(t *testing.T) func(HostPage, error) string {
	return func(page HostPage, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, h := range page.Hosts {
			names = append(names, h.Name)
		}
		return strings.Join(names, ",")
	}
}

// TestScopedListings (T10.1b1): a folder-scoped member lists exactly the
// hosts under their grants, through every listing, and a filter or folder
// naming a hidden folder lists nothing, as a missing one does.
func TestScopedListings(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	names := hostNames(t)
	ws := e.workspace(t, "W")
	other := e.workspace(t, "Other")
	// R > A > A1, R > B, C at the top; a host in each, one unfiled.
	r := e.folder(t, ws, "", "R", org.Settings{})
	a := e.folder(t, ws, r, "A", org.Settings{})
	a1 := e.folder(t, ws, a, "A1", org.Settings{})
	b := e.folder(t, ws, r, "B", org.Settings{})
	c := e.folder(t, ws, "", "C", org.Settings{})
	for _, h := range []struct{ folder, name string }{{r, "r1"}, {a, "a1"}, {a1, "a11"}, {b, "b1"}, {c, "c1"}, {"", "loose"}} {
		e.host(t, ws, h.folder, h.name)
	}
	otherFolder := e.folder(t, other, "", "A", org.Settings{})
	e.host(t, other, otherFolder, "o1")

	vis := e.scopedSet(t, ws, "scoped", a)
	none := e.scopedSet(t, ws, "nothing")
	var zero rbac.VisibleSet

	for _, tc := range []struct {
		name string
		vis  rbac.VisibleSet
		q    HostQuery
		want string
	}{
		{"granted subtree", vis, HostQuery{}, "a1,a11"},
		{"granted folder only", vis, HostQuery{FolderID: a1}, "a11"},
		{"hidden folder", vis, HostQuery{FolderID: b}, ""},
		{"ancestor folder", vis, HostQuery{FolderID: r}, ""},
		{"missing folder", vis, HostQuery{FolderID: "f-none"}, ""},
		{"unfiled", vis, HostQuery{Unfiled: true}, ""},
		{"no grants", none, HostQuery{}, ""},
		{"zero set", zero, HostQuery{}, ""},
		{"workspace member", e.all(t, ws), HostQuery{}, "a1,a11,b1,c1,loose,r1"},
	} {
		if got := names(e.s.Hosts(ctx, tc.vis, tc.q)); got != tc.want {
			t.Errorf("Hosts %s: %q, want %q", tc.name, got, tc.want)
		}
	}

	// Filters: a hidden folder, its ancestor and a folder of another
	// workspace answer only visible hosts, never an error.
	for _, tc := range []struct {
		name, filter, want string
	}{
		{"under hidden", cond("folder", "under", b), ""},
		{"under ancestor", cond("folder", "under", r), "a1,a11"},
		{"under granted", cond("folder", "under", a1), "a11"},
		{"under missing", cond("folder", "under", "f-none"), ""},
		{"under other workspace", cond("folder", "under", otherFolder), ""},
		{"not under granted", `{"not":` + cond("folder", "under", a1) + `}`, "a1"},
		{"name", cond("name", "prefix", "b"), ""},
		{"text of a hidden host", cond("text", "contains", "b1"), ""},
		{"text of a hidden folder", cond("text", "contains", "C"), ""},
		{"text of a folder above", cond("text", "contains", "R / A"), "a1,a11"},
	} {
		f, err := ParseFilter([]byte(tc.filter))
		if err != nil {
			t.Fatal(err)
		}
		if got := names(e.s.FilterHosts(ctx, vis, f, HostQuery{})); got != tc.want {
			t.Errorf("FilterHosts %s: %q, want %q", tc.name, got, tc.want)
		}
	}

	// A smart folder lists its visible hosts, and its definition is
	// hidden from a scoped member.
	all, err := ParseFilter([]byte(cond("name", "contains", "1")))
	if err != nil {
		t.Fatal(err)
	}
	sf, err := e.s.CreateSmartFolder(ctx, "actor", ws, "ones", all)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(e.s.SmartFolderHosts(ctx, vis, sf.ID, HostQuery{})); got != "a1,a11" {
		t.Errorf("SmartFolderHosts: %q", got)
	}
	list, err := e.s.SmartFolders(ctx, vis)
	if err != nil || len(list) != 1 || list[0].Name != "ones" || !list[0].FilterHidden || list[0].Filter.root != nil {
		t.Errorf("SmartFolders for a scoped member: %+v, %v", list, err)
	}
	list, err = e.s.SmartFolders(ctx, e.all(t, ws))
	if err != nil || len(list) != 1 || list[0].FilterHidden || list[0].Filter.root == nil {
		t.Errorf("SmartFolders for a workspace member: %+v, %v", list, err)
	}
	if list, err := e.s.SmartFolders(ctx, zero); err != nil || len(list) != 0 {
		t.Errorf("SmartFolders for the zero set: %+v, %v", list, err)
	}

	// Tags: only tags of visible hosts, counted over them.
	hosts, err := e.s.Hosts(ctx, e.all(t, ws), HostQuery{})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]string{}
	for _, h := range hosts.Hosts {
		byName[h.Name] = h.ID
	}
	for name, tags := range map[string][]string{"a1": {"team:x", "role:db"}, "a11": {"team:x"}, "b1": {"team:x", "secret:b"}} {
		if _, err := e.s.SetHostTags(ctx, "actor", ws, byName[name], tags); err != nil {
			t.Fatal(err)
		}
	}
	tagList := func(vis rbac.VisibleSet) string {
		t.Helper()
		tags, err := e.s.Tags(ctx, vis)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, tg := range tags {
			out = append(out, tg.Key+":"+tg.Value+"="+strconv.Itoa(tg.Hosts))
		}
		return strings.Join(out, ",")
	}
	if got := tagList(vis); got != "role:db=1,team:x=2" {
		t.Errorf("Tags for a scoped member: %q", got)
	}
	if got := tagList(e.all(t, ws)); got != "role:db=1,secret:b=1,team:x=3" {
		t.Errorf("Tags for a workspace member: %q", got)
	}
	if got := tagList(none); got != "" {
		t.Errorf("Tags without grants: %q", got)
	}

	// A host moved out of the grant disappears at once; one moved in
	// appears.
	if _, err := e.s.MoveHost(ctx, "actor", ws, byName["a11"], b); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.MoveHost(ctx, "actor", ws, byName["c1"], a1); err != nil {
		t.Fatal(err)
	}
	if got := names(e.s.Hosts(ctx, vis, HostQuery{})); got != "a1,c1" {
		t.Errorf("after moves: %q", got)
	}
	// A grant revoked after the set was read: the set read later lists
	// nothing.
	if err := rbac.New(e.db.DB, audit.New(e.db.DB)).RemoveGrant(ctx, "actor", "scoped", ws, a); err != nil {
		t.Fatal(err)
	}
	later, err := rbac.New(e.db.DB, audit.New(e.db.DB)).Visible(ctx, "scoped", ws)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(e.s.Hosts(ctx, later, HostQuery{})); got != "" {
		t.Errorf("after the grant was revoked: %q", got)
	}
}

// Two grants, one inside the other, list each host once.
func TestScopedOverlappingGrants(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	names := hostNames(t)
	ws := e.workspace(t, "W")
	a := e.folder(t, ws, "", "A", org.Settings{})
	a1 := e.folder(t, ws, a, "A1", org.Settings{})
	e.host(t, ws, a, "a")
	h := e.host(t, ws, a1, "a1")
	if _, err := e.s.SetHostTags(t.Context(), "actor", ws, h.ID, []string{"k:v"}); err != nil {
		t.Fatal(err)
	}
	vis := e.scopedSet(t, ws, "scoped", a, a1)
	if got := names(e.s.Hosts(t.Context(), vis, HostQuery{})); got != "a,a1" {
		t.Errorf("Hosts: %q", got)
	}
	tags, err := e.s.Tags(t.Context(), vis)
	if err != nil || len(tags) != 1 || tags[0].Hosts != 1 {
		t.Errorf("Tags: %+v, %v", tags, err)
	}
	if !slices.Equal(vis.Roots(), []string{a, a1}) && !slices.Equal(vis.Roots(), []string{a1, a}) {
		t.Errorf("roots %v", vis.Roots())
	}
}

// Tags and hosts use one visibility rule: in a looping part of the tree,
// which the walk from the top never reaches, the granted folder's hosts
// are neither listed nor counted.
func TestScopedTagsFollowHosts(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	names := hostNames(t)
	ws := e.workspace(t, "W")
	x := e.folder(t, ws, "", "X", org.Settings{})
	y := e.folder(t, ws, x, "Y", org.Settings{})
	h := e.host(t, ws, y, "y1")
	if _, err := e.s.SetHostTags(t.Context(), "actor", ws, h.ID, []string{"k:v"}); err != nil {
		t.Fatal(err)
	}
	vis := e.scopedSet(t, ws, "scoped", y)
	if got := names(e.s.Hosts(t.Context(), vis, HostQuery{})); got != "y1" {
		t.Fatalf("before the loop: %q", got)
	}
	e.exec(t, `UPDATE folders SET parent_id = ? WHERE id = ?`, y, x)
	if got := names(e.s.Hosts(t.Context(), vis, HostQuery{})); got != "" {
		t.Errorf("hosts in a loop: %q", got)
	}
	if tags, err := e.s.Tags(t.Context(), vis); err != nil || len(tags) != 0 {
		t.Errorf("tags in a loop: %+v, %v", tags, err)
	}
}
