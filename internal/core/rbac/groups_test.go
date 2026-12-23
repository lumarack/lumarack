package rbac

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// linked makes userID the directory account subject.
func (e env) linked(t *testing.T, userID, subject string) {
	t.Helper()
	e.exec(t, `UPDATE users SET external_provider = 'directory', external_issuer = 'directory:x', external_subject = ? WHERE id = ?`,
		subject, userID)
}

func (e env) mapping(t *testing.T, group, ws, folder string, role Role, fleet bool) Mapping {
	t.Helper()
	m, err := e.s.CreateMapping(t.Context(), "actor", Mapping{Provider: ProviderDirectory, Issuer: "directory:x", GroupKey: group, GroupName: "Group " + group,
		WorkspaceID: ws, FolderID: folder, Role: role, Fleet: fleet})
	if err != nil {
		t.Fatalf("mapping %s: %v", group, err)
	}
	return m
}

func from(subject string) GroupIdentity {
	return GroupIdentity{Provider: ProviderDirectory, Issuer: "directory:x", Subject: subject}
}

func (e env) apply(t *testing.T, userID string, groups ...string) {
	t.Helper()
	if err := e.s.ApplyGroups(t.Context(), userID, from("sub-"+userID), GroupAnswer{Keys: groups, Asked: time.Now()}); err != nil {
		t.Fatalf("applying %v: %v", groups, err)
	}
}

// TestGroupRightsUnion compares every pair of a right by hand and one or
// two through groups with the union of what each gives by itself.
func TestGroupRightsUnion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.tree(t, "w")
	type right struct {
		role   Role // "" for none
		folder string
		fleet  bool
	}
	rights := []right{{}, {role: RoleAdmin}, {role: RoleOperator}, {role: RoleOperator, fleet: true}, {role: RoleViewer},
		{role: RoleViewer, folder: "w-A"}, {role: RoleOperator, folder: "w-A"}, {role: RoleOperator, folder: "w-B", fleet: true}}
	for i, r := range rights {
		if r.role != "" {
			e.mapping(t, fmt.Sprint("g", i), "w", r.folder, r.role, r.fleet)
		}
	}
	gives := func(r right, perm Permission, host string) bool {
		inside := r.folder == "" || r.folder == "w-A" && slices.Contains([]string{"w-h-A", "w-h-A1", "w-h-A1x"}, host) ||
			r.folder == "w-B" && host == "w-h-B"
		return r.role != "" && inside && workspaceAllows(r.role, r.fleet, perm)
	}
	n := 0
	for hi, hand := range rights {
		for g1 := range rights {
			for g2 := g1; g2 < len(rights); g2++ {
				n++
				user := fmt.Sprint("u", n)
				e.user(t, user, false)
				e.linked(t, user, "sub-"+user)
				if hand.folder != "" {
					e.scoped(t, user, "w", RoleNone, Grant{FolderID: hand.folder, Role: hand.role, Fleet: hand.fleet})
				} else if hand.role != "" {
					e.exec(t, `INSERT INTO memberships (user_id, workspace_id, role, fleet) VALUES (?, 'w', ?, ?)`, user, string(hand.role), boolInt(hand.fleet))
				}
				e.apply(t, user, fmt.Sprint("g", g1), fmt.Sprint("g", g2))
				all := []right{hand, rights[g1], rights[g2]}
				for _, host := range []string{"w-h-A1x", "w-h-B", "w-h-root"} {
					for _, perm := range []Permission{PermView, PermConnect, PermRunFleet, PermManageWorkspace} {
						want := slices.ContainsFunc(all, func(r right) bool { return gives(r, perm, host) })
						// The one exception: running fleet commands in a folder
						// does not add to a role on the whole workspace.
						wide := slices.ContainsFunc(all, func(r right) bool { return r.role == RoleOperator && r.folder == "" })
						if perm == PermRunFleet && wide {
							want = slices.ContainsFunc(all, func(r right) bool { return r.folder == "" && gives(r, perm, host) })
						}
						if err := e.s.AuthorizeHost(t.Context(), user, perm, "w", host); (err == nil) != want {
							t.Fatalf("hand %d groups %d %d, %s on %s: %v, want %t", hi, g1, g2, perm, host, err, want)
						}
					}
				}
				set, err := e.s.Visible(t.Context(), user, "w")
				none := !slices.ContainsFunc(all, func(r right) bool { return r.role != "" })
				if none != errors.Is(err, ErrNotMember) {
					t.Fatalf("visible %d %d %d: %v", hi, g1, g2, err)
				}
				everything := slices.ContainsFunc(all, func(r right) bool { return r.role != "" && r.folder == "" })
				if set.All() != everything {
					t.Fatalf("visible %d %d %d: all = %t", hi, g1, g2, set.All())
				}
				some := slices.ContainsFunc(all, func(r right) bool { return gives(r, PermConnect, "w-h-A") || gives(r, PermConnect, "w-h-B") })
				if err := e.s.AuthorizeSomeHost(t.Context(), user, PermConnect, "w"); (err == nil) != some {
					t.Fatalf("some host %d %d %d: %v", hi, g1, g2, err)
				}
			}
		}
	}
}

// TestGroupsNeverTouchHand: groups come and go, what was given by hand stays.
func TestGroupsNeverTouchHand(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.workspace(t, "w")
	e.user(t, "u", false)
	e.linked(t, "u", "sub-u")
	e.exec(t, `INSERT INTO memberships (user_id, workspace_id, role) VALUES ('u', 'w', 'viewer')`)
	e.mapping(t, "ops", "w", "", RoleOperator, false)
	admins := e.mapping(t, "admins", "", "", RoleInstanceAdmin, false)
	allowed := func(perm Permission, ws string) bool { return e.s.Authorize(ctx, "u", perm, ws) == nil }

	if allowed(PermConnect, "w") || allowed(PermManageVault, "") {
		t.Fatal("a mapping gave a right before the groups were read")
	}
	e.apply(t, "u", "ops", "admins", "other")
	if !allowed(PermConnect, "w") || !allowed(PermManageVault, "") {
		t.Fatal("groups give nothing")
	}
	list, err := e.s.Members(ctx, "w")
	if err != nil || len(list) != 1 || list[0].Role != RoleViewer || len(list[0].Groups) != 1 ||
		list[0].Groups[0].Role != RoleOperator || list[0].Groups[0].GroupName != "Group ops" {
		t.Fatalf("members = %+v, %v", list, err)
	}
	by, err := e.s.GroupAdmins(ctx)
	if err != nil || len(by["u"]) != 1 {
		t.Fatalf("admins = %v, %v", by, err)
	}
	// An admin by hand stays one without the group.
	e.apply(t, "u")
	if allowed(PermConnect, "w") || allowed(PermManageVault, "") || !allowed(PermView, "w") {
		t.Fatal("leaving the groups")
	}
	e.apply(t, "u", "ops", "admins")
	if err := e.s.DeleteMapping(ctx, "actor", admins.ID); err != nil || allowed(PermManageVault, "") || !allowed(PermConnect, "w") {
		t.Fatalf("deleting a mapping: %v", err)
	}
	if err := e.s.RemoveMembership(ctx, "actor", "u", "w"); err != nil || !allowed(PermConnect, "w") {
		t.Fatalf("removing the hand-given one: %v", err)
	}
	if list, err := e.s.Members(ctx, "w"); err != nil || len(list) != 1 || list[0].Role != "" || len(list[0].Groups) != 1 {
		t.Fatalf("members through a group = %+v, %v", list, err)
	}
	// Linked elsewhere: the groups were another account's.
	e.linked(t, "u", "someone-else")
	if allowed(PermConnect, "w") {
		t.Fatal("a relinked account keeps the groups")
	}
	if err := e.s.ApplyGroups(ctx, "u", from("sub-u"), GroupAnswer{Keys: []string{"ops"}, Asked: time.Now()}); !errors.Is(err, ErrNotLinked) {
		t.Fatalf("groups of another account: %v", err)
	}
	e.linked(t, "u", "sub-u")
	e.exec(t, `UPDATE users SET disabled = 1 WHERE id = 'u'`)
	if err := e.s.ApplyGroups(ctx, "u", from("sub-u"), GroupAnswer{Keys: []string{"ops"}, Asked: time.Now()}); !errors.Is(err, ErrNotLinked) {
		t.Fatalf("groups of a disabled account: %v", err)
	}
	if got := e.events(t, "group_right."); len(got) != 7 || !strings.Contains(got[0], "user:u") {
		t.Fatalf("events = %q", got)
	}
}

func TestMappingRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.workspace(t, "w")
	e.workspace(t, "w2")
	e.tree(t, "w")
	ok := Mapping{Provider: "directory", Issuer: "directory:x", GroupKey: "k", GroupName: "n", WorkspaceID: "w", Role: RoleOperator}
	e.mapping(t, "k", "w", "", RoleViewer, false)
	for name, tc := range map[string]struct {
		change func(*Mapping)
		want   error
	}{
		"twice":           {func(*Mapping) {}, ErrMappingExists},
		"no workspace":    {func(m *Mapping) { m.WorkspaceID = "" }, ErrInvalidMapping},
		"unknown":         {func(m *Mapping) { m.WorkspaceID = "nope" }, ErrNotFound},
		"foreign folder":  {func(m *Mapping) { m.WorkspaceID, m.FolderID = "w2", "w-A" }, ErrFolderNotFound},
		"folder admin":    {func(m *Mapping) { m.FolderID, m.Role = "w-A", RoleAdmin }, ErrInvalidMapping},
		"instance and ws": {func(m *Mapping) { m.Role = RoleInstanceAdmin }, ErrInvalidMapping},
		"role":            {func(m *Mapping) { m.Role = "owner" }, ErrInvalidMapping},
		"none":            {func(m *Mapping) { m.Role = RoleNone }, ErrInvalidMapping},
		"fleet viewer":    {func(m *Mapping) { m.Role, m.Fleet = RoleViewer, true }, ErrInvalidMapping},
		"no issuer":       {func(m *Mapping) { m.Issuer = "" }, ErrInvalidMapping},
		"empty group":     {func(m *Mapping) { m.GroupKey = "" }, ErrInvalidMapping},
		"line break":      {func(m *Mapping) { m.GroupName = "a\nb" }, ErrInvalidMapping},
	} {
		m := ok
		tc.change(&m)
		if _, err := e.s.CreateMapping(ctx, "actor", m); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	if err := e.s.DeleteMapping(ctx, "actor", "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting nothing: %v", err)
	}
	// A deleted folder takes its mappings along.
	e.mapping(t, "k", "w", "w-B", RoleOperator, false)
	e.exec(t, `DELETE FROM hosts WHERE folder_id = 'w-B'`)
	e.exec(t, `DELETE FROM folders WHERE id = 'w-B'`)
	if list, err := e.s.Mappings(ctx); err != nil || len(list) != 1 {
		t.Errorf("mappings = %+v, %v", list, err)
	}
}

// An older answer never replaces a newer one, another issuer's group of the
// same name gives nothing, and a deleted mapping names who had it.
func TestGroupAnswerOrder(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.workspace(t, "w")
	e.user(t, "u", false)
	e.linked(t, "u", "sub-u")
	m := e.mapping(t, "ops", "w", "", RoleOperator, false)
	may := func() bool { return e.s.Authorize(ctx, "u", PermConnect, "w") == nil }
	now := time.Now()
	apply := func(at time.Time, keys ...string) {
		t.Helper()
		if err := e.s.ApplyGroups(ctx, "u", from("sub-u"), GroupAnswer{Keys: keys, Asked: at}); err != nil {
			t.Fatal(err)
		}
	}
	apply(now)
	if apply(now.Add(-time.Second), "ops"); may() {
		t.Fatal("an older answer gave a right back")
	}
	// An answer from before the clock was set back is no newer one.
	if _, err := e.db.ExecContext(ctx, `UPDATE group_checks SET checked_at = '2999-01-01T00:00:00.000Z'`); err != nil {
		t.Fatal(err)
	}
	if apply(now.Add(time.Second), "ops"); !may() {
		t.Fatal("a newer answer gives nothing")
	}
	before := len(e.events(t, ActionGroupRevoke))
	if err := e.s.DeleteMapping(ctx, "actor", m.ID); err != nil || may() {
		t.Fatalf("deleting: %v", err)
	}
	if got := e.events(t, ActionGroupRevoke); len(got) != before+1 || !strings.Contains(got[len(got)-1], "user:u") {
		t.Fatalf("events = %q", got)
	}
	if _, err := e.s.CreateMapping(ctx, "actor", Mapping{Provider: ProviderDirectory, Issuer: "directory:y", GroupKey: "ops",
		GroupName: "ops", WorkspaceID: "w", Role: RoleOperator}); err != nil {
		t.Fatal(err)
	}
	if apply(now.Add(2*time.Second), "ops"); may() {
		t.Fatal("another issuer's group counts")
	}
}

// Rights through a provider's earlier issuer end at the next start.
func TestDropOldIssuers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.workspace(t, "w")
	e.user(t, "u", false)
	if _, err := e.db.ExecContext(ctx, `UPDATE users SET external_provider = 'corp', external_issuer = 'https://a', external_subject = 's' WHERE id = 'u'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.CreateMapping(ctx, "actor", Mapping{Provider: "corp", Issuer: "https://a", GroupKey: "ops", GroupName: "ops",
		WorkspaceID: "w", Role: RoleOperator}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ApplyGroups(ctx, "u", GroupIdentity{Provider: "corp", Issuer: "https://a", Subject: "s"},
		GroupAnswer{Keys: []string{"ops"}, Asked: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		issuer string
		want   bool
	}{{"https://a", true}, {"https://b", false}} {
		if err := e.s.DropOldIssuers(ctx, map[string]string{"corp": tc.issuer}); err != nil {
			t.Fatal(err)
		}
		if got := e.s.Authorize(ctx, "u", PermConnect, "w") == nil; got != tc.want {
			t.Errorf("issuer %s: %t", tc.issuer, got)
		}
	}
	if got := e.events(t, ActionGroupRevoke); len(got) != 1 {
		t.Errorf("events = %q", got)
	}
}

func TestStaleGroups(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.workspace(t, "w")
	e.mapping(t, "ops", "w", "", RoleOperator, false)
	old := time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	for _, u := range []string{"fresh", "session", "password", "gone"} {
		e.user(t, u, false)
		e.linked(t, u, "sub-"+u)
		e.apply(t, u, "ops")
		if u != "fresh" {
			e.exec(t, `UPDATE group_checks SET checked_at = ? WHERE user_id = ?`, old, u)
		}
	}
	for u, via := range map[string]string{"session": "directory", "password": "password"} {
		key := strings.Repeat("0", 64-len(u)) + u
		e.exec(t, `INSERT INTO sessions (id, user_id, created_at, last_seen, expires_at, via) VALUES (?, ?, ?, ?, ?, ?)`, key, u, old, old, old, via)
	}
	if err := e.s.DropStaleGroups(ctx); err != nil {
		t.Fatal(err)
	}
	for u, want := range map[string]bool{"fresh": true, "session": true, "password": false, "gone": false} {
		if got := e.s.Authorize(ctx, u, PermConnect, "w") == nil; got != want {
			t.Errorf("%s: %t", u, got)
		}
	}
	if err := e.s.ClearProvider(ctx, ProviderDirectory); err != nil || e.s.Authorize(ctx, "fresh", PermConnect, "w") == nil {
		t.Errorf("clearing: %v", err)
	}
}

// An account that signs in through the directory has a password there, so a
// workspace that requires the second factor requires it of them too.
func TestDirectoryNeedsSecondFactor(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.exec(t, `UPDATE workspaces SET require_totp = 1 WHERE id = 'w'`)
	e.mapping(t, "ops", "w", "", RoleOperator, false)
	e.user(t, "u", false)
	e.exec(t, `UPDATE users SET password_hash = '' WHERE id = 'u'`)
	e.linked(t, "u", "sub-u")
	e.apply(t, "u", "ops")
	if err := e.s.Authorize(t.Context(), "u", PermView, "w"); !errors.Is(err, ErrTOTPRequired) {
		t.Fatalf("without a factor: %v", err)
	}
	if list, err := e.s.TOTPRequiredBy(t.Context(), "u"); err != nil || len(list) != 1 {
		t.Fatalf("required by %v, %v", list, err)
	}
}
