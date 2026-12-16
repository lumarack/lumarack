package rbac

import (
	"context"
	"errors"
	"testing"
)

// workspaceOnly hides Service's AuthorizeHost, as a package's fake or an
// adapter that forgot it would.
type workspaceOnly struct{ s *Service }

func (w workspaceOnly) Authorize(ctx context.Context, userID string, perm Permission, ws string) error {
	return w.s.Authorize(ctx, userID, perm, ws)
}

// TestAuthorizePerHost (T10.1b2c): a folder-scoped member passes the
// per-host path with nil, so the caller must check each host; a workspace
// member gets Authorize's answer, a scoped member's host check still refuses
// outside the grant, and a non-member is refused.
func TestAuthorizePerHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.tree(t, "w")
	e.user(t, "u-scoped", false)
	e.user(t, "u-oper", false)
	e.user(t, "u-out", false)
	e.scoped(t, "u-scoped", "w", RoleNone, Grant{FolderID: "w-A1", Role: RoleOperator, Fleet: true})
	e.member(t, "u-oper", "w", RoleOperator)
	ctx := t.Context()
	cases := []struct {
		name string
		user string
		perm Permission
		want error
	}{
		{"scoped member, run_fleet on the grant", "u-scoped", PermRunFleet, nil},
		{"scoped member, view on the grant", "u-scoped", PermView, nil},
		{"workspace operator without run_fleet", "u-oper", PermRunFleet, ErrForbidden},
		{"workspace operator, edit", "u-oper", PermEdit, nil},
		{"workspace operator, manage", "u-oper", PermManageWorkspace, ErrForbidden},
		{"not a member", "u-out", PermView, ErrNotMember},
	}
	for _, tc := range cases {
		err := AuthorizePerHost(ctx, e.s, tc.user, tc.perm, "w")
		if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	// The scoped member's host rights are still the grant's.
	if err := CheckHost(ctx, e.s, "u-scoped", PermRunFleet, "w", "w-h-B"); !errors.Is(err, ErrNotVisible) {
		t.Fatalf("outside the grant: %v", err)
	}
}

// TestCheckHost (T10.1b2): CheckHost asks AuthorizeHost when the
// authorizer has it, and otherwise the workspace, which refuses
// folder-scoped members; no authorizer refuses.
func TestCheckHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.tree(t, "w")
	e.user(t, "u-scoped", false)
	e.user(t, "u-oper", false)
	e.scoped(t, "u-scoped", "w", RoleNone, Grant{FolderID: "w-A1", Role: RoleOperator})
	e.member(t, "u-oper", "w", RoleOperator)
	ctx := t.Context()

	if err := CheckHost(ctx, e.s, "u-scoped", PermConnect, "w", "w-h-A1"); err != nil {
		t.Fatalf("inside the grant: %v", err)
	}
	if err := CheckHost(ctx, e.s, "u-scoped", PermConnect, "w", "w-h-B"); !errors.Is(err, ErrNotVisible) {
		t.Fatalf("outside the grant: %v", err)
	}
	if err := CheckHost(ctx, e.s, "u-oper", PermConnect, "w", "missing"); err != nil {
		t.Fatalf("workspace member: %v", err)
	}
	// Without AuthorizeHost the check is the workspace's: scoped members
	// are refused, workspace members are not.
	if err := CheckHost(ctx, workspaceOnly{e.s}, "u-scoped", PermConnect, "w", "w-h-A1"); !errors.Is(err, ErrScoped) {
		t.Fatalf("fallback for a scoped member: %v", err)
	}
	if err := CheckHost(ctx, workspaceOnly{e.s}, "u-oper", PermConnect, "w", "w-h-A1"); err != nil {
		t.Fatalf("fallback for a workspace member: %v", err)
	}
	if err := CheckHost(ctx, nil, "u-oper", PermConnect, "w", "w-h-A1"); err == nil || errors.Is(err, ErrForbidden) {
		t.Fatalf("no authorizer: %v", err)
	}
}
