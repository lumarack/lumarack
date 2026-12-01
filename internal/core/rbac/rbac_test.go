package rbac

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/store"
)

type env struct {
	s  *Service
	db *store.DB
}

func newEnv(t *testing.T) env {
	t.Helper()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return env{s: New(db.DB), db: db}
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
	if err := e.s.SetMembership(t.Context(), userID, workspaceID, role); err != nil {
		t.Fatalf("set membership: %v", err)
	}
}

// planRows maps each row of the roles table in docs/PLAN.md to the
// permissions it grants.
var planRows = map[string][]Permission{
	"View inventory, Redfish status":         {PermView},
	"Connect via SSH, SFTP, BMC panel, KVM":  {PermConnect},
	"Power actions, virtual media":           {PermPower},
	"Edit hosts and folders, run discovery":  {PermEdit},
	"View or export credential contents":     {PermViewCredentials},
	"Manage users, roles, vault, workspaces": {PermManageWorkspace},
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
	all := []Permission{PermView, PermConnect, PermPower, PermEdit, PermViewCredentials, PermManageWorkspace}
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
	if err := e.s.RemoveMembership(ctx, "u", "w1"); err != nil {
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

	if err := e.s.SetMembership(ctx, "a", "w1", "owner"); !errors.Is(err, ErrInvalidRole) {
		t.Errorf("invalid role: err = %v", err)
	}
	if err := e.s.SetMembership(ctx, "ghost", "w1", RoleViewer); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: err = %v", err)
	}
	if err := e.s.SetMembership(ctx, "a", "nope", RoleViewer); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown workspace: err = %v", err)
	}
	if err := e.s.RemoveMembership(ctx, "b", "w1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove missing: err = %v", err)
	}

	got, err := e.s.Members(ctx, "w1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != (Membership{UserID: "a", WorkspaceID: "w1", Role: RoleAdmin}) {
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
	if len(got) != 1 || got[0] != (Membership{UserID: "b", WorkspaceID: "w2", Role: RoleOperator}) {
		t.Errorf("b memberships = %+v", got)
	}

	// Removing b from w2 leaves a's membership there.
	if err := e.s.RemoveMembership(ctx, "b", "w2"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Authorize(ctx, "a", PermView, "w2"); err != nil {
		t.Errorf("a lost w2: %v", err)
	}
}
