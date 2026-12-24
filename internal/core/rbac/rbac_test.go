package rbac

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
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
	return env{s: New(db.DB, audit.New(db.DB)), db: db}
}

func (e env) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := e.db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func (e env) user(t *testing.T, id string, instanceAdmin bool) {
	t.Helper()
	admin := 0
	if instanceAdmin {
		admin = 1
	}
	e.exec(t, `INSERT INTO users (id, username, instance_admin) VALUES (?, ?, ?)`, id, id, admin)
}

func (e env) workspace(t *testing.T, id string) {
	t.Helper()
	e.exec(t, `INSERT INTO workspaces (id, name) VALUES (?, ?)`, id, id)
}

func (e env) member(t *testing.T, userID, workspaceID string, role Role) {
	t.Helper()
	if err := e.s.SetMembership(t.Context(), "actor", userID, workspaceID, role); err != nil {
		t.Fatalf("set membership: %v", err)
	}
}

// planRows maps each row of the roles table in docs/PLAN.md to the
// permissions it grants.
var planRows = map[string][]Permission{
	"View inventory, Redfish status":        {PermView},
	"Connect via SSH, SFTP, BMC panel, KVM": {PermConnect},
	"Power actions, virtual media":          {PermPower},
	"Edit hosts and folders, run discovery": {PermEdit},
	"View or export credential contents":    {PermViewCredentials},
	"Server tools: see and change containers, services, cron jobs and logs (when the workspace's policy allows it)": {PermViewServerTools,
		PermChangeServerTools},
	"Use a sudo password for the server tools (on hosts where a workspace admin allows it)": {PermUseSudo},
	"View every terminal recording (members see their own)":                                 {PermViewRecordings},
	// Operators hold it only by grant (TestRunFleetGrant), not by role.
	"Run one command on many hosts (Run Command, MultiExec)":           {PermRunFleet},
	"Read and export the workspace's audit log and connection reports": {PermViewAudit},
	"Manage users, roles, vault, workspaces":                           {PermManageWorkspace, PermManageCredentials, PermTrustHostKeys},
}

// TestRoleTableMatchesPlan reads the roles table from docs/PLAN.md and checks
// every cell against rolePermissions.
func TestRoleTableMatchesPlan(t *testing.T) {
	t.Parallel()
	f, err := os.Open(filepath.Join("..", "..", "..", "docs", "PLAN.md"))
	if err != nil {
		t.Fatalf("open plan: %v", err)
	}
	defer func() { _ = f.Close() }()

	roles := []Role{RoleAdmin, RoleOperator, RoleViewer}
	seen := map[string]bool{}
	granted := map[Role]map[Permission]bool{}
	for _, r := range roles {
		granted[r] = map[Permission]bool{}
	}
	sc := bufio.NewScanner(f)
	inTable := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "| Permission | Admin | Operator | Viewer |") {
			inTable = true
			continue
		}
		if !inTable {
			continue
		}
		if !strings.HasPrefix(line, "|") {
			break
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if strings.HasPrefix(cells[0], "---") {
			continue
		}
		if len(cells) != 4 {
			t.Fatalf("row %q: want 4 cells", line)
		}
		perms, ok := planRows[cells[0]]
		if !ok {
			t.Fatalf("plan row %q has no permission; add it to rbac", cells[0])
		}
		seen[cells[0]] = true
		for i, r := range roles {
			for _, p := range perms {
				want := cells[i+1] == "Yes"
				if got := rolePermissions[r][p]; got != want {
					t.Errorf("%s / %s: rbac grants %v, plan says %q", cells[0], r, got, cells[i+1])
				}
				if want {
					granted[r][p] = true
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(seen) != len(planRows) {
		t.Fatalf("found %d plan rows, want %d", len(seen), len(planRows))
	}
	// rbac grants nothing the plan does not list.
	for r, perms := range rolePermissions {
		for p := range perms {
			if !granted[r][p] {
				t.Errorf("%s has %s, which the plan does not grant", r, p)
			}
		}
	}
}

func TestPermissionScopes(t *testing.T) {
	t.Parallel()
	for p := range instancePermissions {
		if p.IsWorkspace() {
			t.Errorf("%s is both instance and workspace", p)
		}
	}
	if Permission("bogus").IsInstance() || Permission("bogus").IsWorkspace() {
		t.Error("unknown permission has a scope")
	}
}

func TestAuthorizeWorkspace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w1")
	e.workspace(t, "w2")
	for _, r := range []Role{RoleAdmin, RoleOperator, RoleViewer} {
		e.user(t, string(r), false)
		e.member(t, string(r), "w1", r)
	}
	all := []Permission{PermView, PermConnect, PermPower, PermEdit, PermViewCredentials, PermManageWorkspace,
		PermManageCredentials, PermTrustHostKeys, PermViewRecordings, PermRunFleet, PermViewAudit}
	for _, r := range []Role{RoleAdmin, RoleOperator, RoleViewer} {
		for _, p := range all {
			err := e.s.Authorize(t.Context(), string(r), p, "w1")
			want := rolePermissions[r][p]
			if (err == nil) != want {
				t.Errorf("%s %s in w1: err = %v, want allowed %v", r, p, err, want)
			}
			if !want && !errors.Is(err, ErrForbidden) {
				t.Errorf("%s %s: err = %v, want ErrForbidden", r, p, err)
			}
			// No membership in w2: never allowed, whatever the role in w1.
			if err := e.s.Authorize(t.Context(), string(r), p, "w2"); !errors.Is(err, ErrNotMember) {
				t.Errorf("%s %s in w2: err = %v, want ErrNotMember", r, p, err)
			}
		}
	}
}

func TestAuthorizeDenials(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w1")
	e.user(t, "root", true)
	e.user(t, "op", false)
	e.member(t, "op", "w1", RoleOperator)

	tests := []struct {
		name, user  string
		perm        Permission
		workspace   string
		wantErr     error
		wantAllowed bool
	}{
		{name: "instance admin manages settings", user: "root", perm: PermManageSettings, wantAllowed: true},
		{name: "instance admin has no implicit workspace access", user: "root", perm: PermView, workspace: "w1", wantErr: ErrNotMember},
		{name: "member lacks instance permission", user: "op", perm: PermManageUsers, wantErr: ErrForbidden},
		{name: "instance permission with workspace", user: "root", perm: PermManageVault, workspace: "w1", wantErr: ErrForbidden},
		{name: "workspace permission without workspace", user: "op", perm: PermView, wantErr: ErrForbidden},
		{name: "unknown permission", user: "root", perm: "bogus", wantErr: ErrForbidden},
		{name: "empty permission", user: "op", perm: "", workspace: "w1", wantErr: ErrForbidden},
		{name: "empty user", user: "", perm: PermView, workspace: "w1", wantErr: ErrForbidden},
		{name: "unknown user, instance", user: "ghost", perm: PermManageUsers, wantErr: ErrForbidden},
		{name: "unknown user, workspace", user: "ghost", perm: PermView, workspace: "w1", wantErr: ErrNotMember},
		{name: "unknown workspace", user: "op", perm: PermView, workspace: "nope", wantErr: ErrNotMember},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := e.s.Authorize(t.Context(), tc.user, tc.perm, tc.workspace)
			if tc.wantAllowed {
				if err != nil {
					t.Fatalf("err = %v, want allowed", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestChangesTakeEffectAtOnce covers T14: nothing is cached between calls.
func TestChangesTakeEffectAtOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w1")
	e.user(t, "u", true)
	e.member(t, "u", "w1", RoleOperator)
	ctx := t.Context()

	if err := e.s.Authorize(ctx, "u", PermConnect, "w1"); err != nil {
		t.Fatalf("operator connect: %v", err)
	}
	e.member(t, "u", "w1", RoleViewer)
	if err := e.s.Authorize(ctx, "u", PermConnect, "w1"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("after demotion: err = %v, want ErrForbidden", err)
	}
	if err := e.s.RemoveMembership(ctx, "actor", "u", "w1"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Authorize(ctx, "u", PermView, "w1"); !errors.Is(err, ErrNotMember) {
		t.Fatalf("after removal: err = %v, want ErrNotMember", err)
	}

	if err := e.s.Authorize(ctx, "u", PermManageUsers, ""); err != nil {
		t.Fatalf("instance admin: %v", err)
	}
	e.exec(t, `UPDATE users SET instance_admin = 0 WHERE id = 'u'`)
	if err := e.s.Authorize(ctx, "u", PermManageUsers, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("after demotion: err = %v, want ErrForbidden", err)
	}
	e.exec(t, `DELETE FROM users WHERE id = 'u'`)
	if err := e.s.Authorize(ctx, "u", PermView, "w1"); !errors.Is(err, ErrNotMember) {
		t.Fatalf("deleted user: err = %v, want ErrNotMember", err)
	}
}

func TestMemberships(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.workspace(t, "w1")
	e.workspace(t, "w2")
	e.user(t, "a", false)
	e.user(t, "b", false)
	e.member(t, "a", "w1", RoleAdmin)
	e.member(t, "a", "w2", RoleViewer)
	e.member(t, "b", "w2", RoleOperator)

	if err := e.s.SetMembership(ctx, "actor", "a", "w1", "owner"); !errors.Is(err, ErrInvalidRole) {
		t.Errorf("invalid role: err = %v", err)
	}
	if err := e.s.SetMembership(ctx, "actor", "ghost", "w1", RoleViewer); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: err = %v", err)
	}
	if err := e.s.SetMembership(ctx, "actor", "a", "nope", RoleViewer); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown workspace: err = %v", err)
	}
	if err := e.s.RemoveMembership(ctx, "actor", "b", "w1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove missing: err = %v", err)
	}

	got, err := e.s.Members(ctx, "w1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !reflect.DeepEqual(got[0], Membership{UserID: "a", Username: "a", WorkspaceID: "w1", Role: RoleAdmin}) {
		t.Errorf("w1 members = %+v", got)
	}
	got, err = e.s.Members(ctx, "w2")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].UserID != "a" || got[1].UserID != "b" {
		t.Errorf("w2 members = %+v", got)
	}
	for _, m := range got {
		if m.WorkspaceID != "w2" {
			t.Errorf("w2 listing leaks %+v", m)
		}
	}
	got, err = e.s.Memberships(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !reflect.DeepEqual(got[0], Membership{UserID: "b", Username: "b", WorkspaceID: "w2", Role: RoleOperator}) {
		t.Errorf("b memberships = %+v", got)
	}

	// Removing b from w2 leaves a's membership there.
	if err := e.s.RemoveMembership(ctx, "actor", "b", "w2"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Authorize(ctx, "a", PermView, "w2"); err != nil {
		t.Errorf("a lost w2: %v", err)
	}
}

// auditRows returns "action result user target workspace details" for each
// event, in chain order.
func (e env) auditRows(t *testing.T) []string {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT action || ' ' || result || ' ' || coalesce(user_id, '-') || ' ' ||
		target || ' ' || coalesce(workspace_id, '-') || ' ' || details FROM audit_events ORDER BY seq`)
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

func TestMembershipChangesAreAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.workspace(t, "w1")
	e.user(t, "root", true)
	e.user(t, "b", false)

	steps := []struct {
		run  func() error
		want string
	}{
		{func() error { return e.s.SetMembership(ctx, "root", "root", "w1", RoleAdmin) },
			`membership.set success root user:root w1 {"role":"admin","self":true}`},
		{func() error { return e.s.SetMembership(ctx, "root", "b", "w1", RoleViewer) },
			`membership.set success root user:b w1 {"role":"viewer"}`},
		{func() error { return e.s.SetMembership(ctx, "root", "b", "w1", "owner") },
			`membership.set failure root user:b w1 {"error":"role must be admin, operator or viewer","role":"owner"}`},
		{func() error { return e.s.SetMembership(ctx, "root", "ghost", "w1", RoleViewer) },
			`membership.set failure root user:ghost w1 {"error":"user, workspace or membership not found","role":"viewer"}`},
		{func() error { return e.s.RemoveMembership(ctx, "root", "b", "w1") },
			`membership.remove success root user:b w1 {}`},
		{func() error { return e.s.RemoveMembership(ctx, "root", "b", "w1") },
			`membership.remove failure root user:b w1 {"error":"user, workspace or membership not found"}`},
	}
	for i, st := range steps {
		_ = st.run()
		got := e.auditRows(t)
		if len(got) != i+1 || got[i] != st.want {
			t.Fatalf("step %d: events %q, want last %q", i, got, st.want)
		}
	}
	rep, err := audit.New(e.db.DB).Verify(ctx)
	if err != nil || !rep.OK() {
		t.Fatalf("verify: %+v, %v", rep, err)
	}
}

// A database error is audited as an internal failure, never with its text
// (T2.1c follow-up).
func TestMembershipDatabaseErrorsAreAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.workspace(t, "w1")
	e.user(t, "b", false)
	e.member(t, "b", "w1", RoleViewer)
	e.exec(t, `CREATE TRIGGER no_set BEFORE UPDATE ON memberships BEGIN SELECT RAISE(ABORT, 'secret-ish text'); END`)
	e.exec(t, `CREATE TRIGGER no_remove BEFORE DELETE ON memberships BEGIN SELECT RAISE(ABORT, 'secret-ish text'); END`)
	if err := e.s.SetMembership(ctx, "root", "b", "w1", RoleAdmin); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("set: %v", err)
	}
	if err := e.s.RemoveMembership(ctx, "root", "b", "w1"); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("remove: %v", err)
	}
	got := e.auditRows(t)
	want := []string{
		`membership.set failure root user:b w1 {"error":"internal","role":"admin"}`,
		`membership.remove failure root user:b w1 {"error":"internal"}`,
	}
	if len(got) < 2 || strings.Join(got[len(got)-2:], "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant last:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if ms, err := e.s.Memberships(ctx, "b"); err != nil || len(ms) != 1 || ms[0].Role != RoleViewer {
		t.Fatalf("membership changed: %+v, %v", ms, err)
	}
}

// Input the audit log would reject is recorded as "invalid", so a refused
// change with bad input still leaves an event.
func TestInvalidMembershipInputIsAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.workspace(t, "w1")
	long := strings.Repeat("x", 5000)
	if err := e.s.SetMembership(ctx, "root", long, "w1", Role(long)); !errors.Is(err, ErrInvalidRole) {
		t.Fatalf("err = %v", err)
	}
	if err := e.s.RemoveMembership(ctx, "root", "u", long); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	got := e.auditRows(t)
	want := []string{
		`membership.set failure root user:invalid w1 {"error":"role must be admin, operator or viewer","role":"invalid"}`,
		`membership.remove failure root user:u - {"error":"user, workspace or membership not found","requested_workspace":"invalid"}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// SetMember and RemoveMember find the user by exact username (ignoring
// case); unknown and malformed usernames are refused and audited.
func TestMembersByUsername(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.workspace(t, "w1")
	e.user(t, "root", true)
	e.user(t, "Bob", false)

	if err := e.s.SetMember(ctx, "root", "w1", "bob", RoleOperator, nil); err != nil {
		t.Fatal(err)
	}
	got, err := e.s.Members(ctx, "w1")
	if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], Membership{UserID: "Bob", Username: "Bob", WorkspaceID: "w1", Role: RoleOperator}) {
		t.Fatalf("members = %+v, %v", got, err)
	}
	if _, err := e.s.Members(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing workspace: %v", err)
	}
	if err := e.s.SetMember(ctx, "root", "w1", "bo", RoleViewer, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("prefix: %v", err)
	}
	if err := e.s.RemoveMember(ctx, "root", "w1", "bob\n"); !errors.Is(err, ErrNotFound) {
		t.Errorf("malformed: %v", err)
	}
	if err := e.s.RemoveMember(ctx, "root", "w1", "Bob"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`membership.set success root user:Bob w1 {"role":"operator"}`,
		`membership.set failure root user w1 {"error":"user, workspace or membership not found","username":"bo"}`,
		`membership.remove failure root user w1 {"error":"user, workspace or membership not found","username":"invalid"}`,
		`membership.remove success root user:Bob w1 {}`,
	}
	if got := e.auditRows(t); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestRunFleetGrant covers T9.3a (T73): admins hold run_fleet by role,
// operators only by grant, viewers never; the grant is refused on any role
// but operator, kept when the role stays operator, cleared by any other
// role so that a later promotion does not bring it back, and every change
// is audited.
func TestRunFleetGrant(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.workspace(t, "w1")
	e.workspace(t, "w2")
	e.user(t, "root", true)
	for _, u := range []string{"adm", "op", "view"} {
		e.user(t, u, false)
	}
	e.member(t, "adm", "w1", RoleAdmin)
	e.member(t, "op", "w1", RoleOperator)
	e.member(t, "op", "w2", RoleOperator)
	e.member(t, "view", "w1", RoleViewer)
	yes, no := true, false

	allowed := func(user, ws string) bool {
		t.Helper()
		err := e.s.Authorize(ctx, user, PermRunFleet, ws)
		if err != nil && !errors.Is(err, ErrForbidden) {
			t.Fatalf("authorize %s in %s: %v", user, ws, err)
		}
		return err == nil
	}
	fleet := func(user, ws string) bool {
		t.Helper()
		got, err := e.s.Members(ctx, ws)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range got {
			if m.UserID == user {
				return m.Fleet
			}
		}
		t.Fatalf("%s is not a member of %s", user, ws)
		return false
	}

	if !allowed("adm", "w1") || allowed("op", "w1") || allowed("view", "w1") {
		t.Fatal("before any grant: want only the admin allowed")
	}
	// The grant, on an operator, in one workspace only.
	if err := e.s.SetMember(ctx, "root", "w1", "op", RoleOperator, &yes); err != nil {
		t.Fatal(err)
	}
	if !allowed("op", "w1") || allowed("op", "w2") || !fleet("op", "w1") {
		t.Fatal("grant: want op allowed in w1 only")
	}
	// Omitted keeps it; the grant gives nothing else.
	if err := e.s.SetMember(ctx, "root", "w1", "op", RoleOperator, nil); err != nil || !allowed("op", "w1") {
		t.Fatalf("role set again without fleet: %v, allowed %v", err, allowed("op", "w1"))
	}
	for _, p := range []Permission{PermManageWorkspace, PermViewCredentials, PermViewRecordings} {
		if err := e.s.Authorize(ctx, "op", p, "w1"); !errors.Is(err, ErrForbidden) {
			t.Errorf("granted operator %s: %v", p, err)
		}
	}
	// Refused on a viewer and on an admin, before and after the lookup.
	if err := e.s.SetMember(ctx, "root", "w1", "view", RoleViewer, &yes); !errors.Is(err, ErrFleetRole) {
		t.Errorf("grant on a viewer: %v", err)
	}
	if err := e.s.SetMembershipFleet(ctx, "root", "adm", "w1", RoleAdmin, &yes); !errors.Is(err, ErrFleetRole) {
		t.Errorf("grant on an admin: %v", err)
	}
	if allowed("view", "w1") || fleet("view", "w1") || fleet("adm", "w1") {
		t.Fatal("a refused grant was stored")
	}
	// false is accepted on any role and changes nothing for an admin.
	if err := e.s.SetMember(ctx, "root", "w1", "adm", RoleAdmin, &no); err != nil || !allowed("adm", "w1") {
		t.Fatalf("fleet false on an admin: %v", err)
	}
	// Demotion clears the grant, and promotion back does not restore it.
	if err := e.s.SetMember(ctx, "root", "w1", "op", RoleViewer, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetMember(ctx, "root", "w1", "op", RoleOperator, nil); err != nil {
		t.Fatal(err)
	}
	if allowed("op", "w1") || fleet("op", "w1") {
		t.Fatal("demote and promote: the grant came back")
	}
	// Promotion to admin clears it too (admins hold run_fleet by role).
	if err := e.s.SetMember(ctx, "root", "w1", "op", RoleOperator, &yes); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetMember(ctx, "root", "w1", "op", RoleAdmin, nil); err != nil || fleet("op", "w1") || !allowed("op", "w1") {
		t.Fatalf("promotion to admin: %v", err)
	}
	if err := e.s.SetMember(ctx, "root", "w1", "op", RoleOperator, nil); err != nil || allowed("op", "w1") {
		t.Fatalf("admin back to operator: %v, allowed %v", err, allowed("op", "w1"))
	}
	// An explicit revoke; and removal ends it with the membership.
	if err := e.s.SetMember(ctx, "root", "w1", "op", RoleOperator, &yes); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetMember(ctx, "root", "w1", "op", RoleOperator, &no); err != nil || allowed("op", "w1") {
		t.Fatalf("revoke: %v", err)
	}
	if err := e.s.SetMember(ctx, "root", "w1", "op", RoleOperator, &yes); err != nil {
		t.Fatal(err)
	}
	if err := e.s.RemoveMember(ctx, "root", "w1", "op"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Authorize(ctx, "op", PermRunFleet, "w1"); !errors.Is(err, ErrNotMember) {
		t.Fatalf("after removal: %v", err)
	}
	// Added again: no grant.
	if err := e.s.SetMember(ctx, "root", "w1", "op", RoleOperator, nil); err != nil || allowed("op", "w1") {
		t.Fatalf("re-added: %v", err)
	}

	got := e.auditRows(t)
	want := []string{
		`membership.set success actor user:adm w1 {"role":"admin"}`,
		`membership.set success actor user:op w1 {"role":"operator"}`,
		`membership.set success actor user:op w2 {"role":"operator"}`,
		`membership.set success actor user:view w1 {"role":"viewer"}`,
		`membership.set success root user:op w1 {"fleet":true,"fleet_granted":true,"role":"operator"}`,
		`membership.set success root user:op w1 {"role":"operator"}`,
		`membership.set failure root user w1 {"error":"only operators can be granted run_fleet","fleet":true,"role":"viewer","username":"view"}`,
		`membership.set failure root user:adm w1 {"error":"only operators can be granted run_fleet","fleet":true,"role":"admin"}`,
		`membership.set success root user:adm w1 {"fleet":false,"role":"admin"}`,
		`membership.set success root user:op w1 {"fleet_cleared":true,"role":"viewer"}`,
		`membership.set success root user:op w1 {"role":"operator"}`,
		`membership.set success root user:op w1 {"fleet":true,"fleet_granted":true,"role":"operator"}`,
		`membership.set success root user:op w1 {"fleet_cleared":true,"role":"admin"}`,
		`membership.set success root user:op w1 {"role":"operator"}`,
		`membership.set success root user:op w1 {"fleet":true,"fleet_granted":true,"role":"operator"}`,
		`membership.set success root user:op w1 {"fleet":false,"fleet_cleared":true,"role":"operator"}`,
		`membership.set success root user:op w1 {"fleet":true,"fleet_granted":true,"role":"operator"}`,
		`membership.remove success root user:op w1 {"fleet_cleared":true}`,
		`membership.set success root user:op w1 {"role":"operator"}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestMembersShowExternalProvider: the member list tells which accounts are
// single sign-on ones, whose provisioned usernames the user may have chosen
// (T10.3 review M3).
func TestMembersShowExternalProvider(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w1")
	e.user(t, "local", false)
	e.user(t, "sso", false)
	e.exec(t, `UPDATE users SET external_provider = 'corp', external_issuer = 'https://idp.example.com',
		external_subject = 's1' WHERE id = 'sso'`)
	e.member(t, "local", "w1", RoleViewer)
	e.member(t, "sso", "w1", RoleViewer)
	got, err := e.s.Members(t.Context(), "w1")
	if err != nil || len(got) != 2 {
		t.Fatalf("members = %+v, %v", got, err)
	}
	if got[0].Username != "local" || got[0].ExternalProvider != "" || got[1].Username != "sso" || got[1].ExternalProvider != "corp" {
		t.Fatalf("members = %+v", got)
	}
}
