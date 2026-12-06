package desktop

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

type fakeOrg struct {
	mu      sync.Mutex
	spaces  []org.Workspace
	members map[string]rbac.Role // workspace ID -> the local user's role
	actors  []string
	fail    error
}

func (o *fakeOrg) AllWorkspaces(context.Context) ([]org.Workspace, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.fail != nil {
		return nil, o.fail
	}
	return append([]org.Workspace(nil), o.spaces...), nil
}

func (o *fakeOrg) CreateWorkspace(_ context.Context, actorID, name, color string) (org.Workspace, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	w := org.Workspace{ID: fmt.Sprintf("w%d", len(o.spaces)+1), Name: name, Color: color}
	o.spaces = append(o.spaces, w)
	o.actors = append(o.actors, "create:"+actorID)
	return w, nil
}

func (o *fakeOrg) Memberships(_ context.Context, userID string) ([]rbac.Membership, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []rbac.Membership
	for ws, role := range o.members {
		out = append(out, rbac.Membership{UserID: userID, WorkspaceID: ws, Role: role})
	}
	return out, nil
}

func (o *fakeOrg) SetMembership(_ context.Context, actorID, userID, workspaceID string, role rbac.Role) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.members[workspaceID] = role
	o.actors = append(o.actors, fmt.Sprintf("member:%s:%s:%s", actorID, userID, role))
	return nil
}

func newWorkspaceEnv(t *testing.T) (env, *fakeOrg) {
	t.Helper()
	e := newEnv(t)
	o := &fakeOrg{members: map[string]rbac.Role{}}
	e.s.spaces, e.s.members = o, o
	return e, o
}

// TestSetupCreatesLocalWorkspace: setup gives the local user a workspace
// named Local, as its admin; later calls change nothing (T8.D4 Decision 1).
func TestSetupCreatesLocalWorkspace(t *testing.T) {
	t.Parallel()
	e, o := newWorkspaceEnv(t)
	ctx := t.Context()
	if err := e.s.EnsureWorkspaces(ctx); err != nil || len(o.spaces) != 0 {
		t.Fatalf("before setup: %v, %d workspaces", err, len(o.spaces))
	}
	if err := e.s.Setup(ctx, testPass, false); err != nil {
		t.Fatal(err)
	}
	if len(o.spaces) != 1 || o.spaces[0].Name != LocalWorkspaceName || o.members[o.spaces[0].ID] != rbac.RoleAdmin {
		t.Fatalf("after setup: %+v %v", o.spaces, o.members)
	}
	if want := []string{"create:u1", "member:u1:u1:admin"}; fmt.Sprint(o.actors) != fmt.Sprint(want) {
		t.Fatalf("calls %v, want %v", o.actors, want)
	}
	for range 2 {
		if err := e.s.EnsureWorkspaces(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(o.spaces) != 1 || len(o.actors) != 2 {
		t.Fatalf("a later launch changed something: %+v %v", o.spaces, o.actors)
	}
}

// TestEnsureWorkspacesJoinsExisting: a workspace the local user is not a
// member of (an install from before T8.D4 that created one through the
// API) is joined as admin, and no Local workspace is added; an existing
// role is left as it is.
func TestEnsureWorkspacesJoinsExisting(t *testing.T) {
	t.Parallel()
	e, o := newWorkspaceEnv(t)
	ctx := t.Context()
	if err := e.s.Setup(ctx, testPass, false); err != nil {
		t.Fatal(err)
	}
	o.spaces = append(o.spaces, org.Workspace{ID: "w9", Name: "Home lab"}, org.Workspace{ID: "w8", Name: "Kept"})
	o.members["w8"] = rbac.RoleViewer
	if err := e.s.EnsureWorkspaces(ctx); err != nil {
		t.Fatal(err)
	}
	if len(o.spaces) != 3 || o.members["w9"] != rbac.RoleAdmin || o.members["w8"] != rbac.RoleViewer {
		t.Fatalf("%+v %v", o.spaces, o.members)
	}
}

// TestSetupSurvivesWorkspaceFailure: a failure to create the workspace
// does not fail setup; the next launch tries again.
func TestSetupSurvivesWorkspaceFailure(t *testing.T) {
	t.Parallel()
	e, o := newWorkspaceEnv(t)
	ctx := t.Context()
	o.fail = errors.New("disk full")
	if err := e.s.Setup(ctx, testPass, false); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if err := e.s.EnsureWorkspaces(ctx); err == nil {
		t.Fatal("no error while the org service fails")
	}
	o.fail = nil
	if err := e.s.EnsureWorkspaces(ctx); err != nil || len(o.spaces) != 1 {
		t.Fatalf("retry: %v %+v", err, o.spaces)
	}
}
