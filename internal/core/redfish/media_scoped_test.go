package redfish

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
)

// TestMediaImagesScoped (T10.1c): the image library lists for a
// folder-scoped member only with power on a host they can see. A workspace
// viewer lists it as before; a scoped viewer, a member with no grant and a
// member whose operator grant covers no host see an empty list, not an
// error. The rbac service is real, so the visible sets are too.
func TestMediaImagesScoped(t *testing.T) {
	t.Parallel()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "media.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	authz := rbac.New(db.DB, audit.New(db.DB))
	ctx := t.Context()
	for _, q := range []string{
		`INSERT INTO workspaces (id, name) VALUES ('A', 'A')`,
		`INSERT INTO users (id, username) VALUES ('u-oper', 'oper'), ('u-view', 'view'), ('u-empty', 'empty'),
			('u-empty-op', 'emptyop'), ('u-ws-viewer', 'wsviewer')`,
		`INSERT INTO folders (id, workspace_id, parent_id, name) VALUES ('FA', 'A', NULL, 'FA'),
			('FE', 'A', NULL, 'FE')`,
		`INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES ('hA', 'A', 'FA', 'hA')`,
		`INSERT INTO memberships (user_id, workspace_id, role, fleet, scope) VALUES
			('u-oper', 'A', 'none', 0, 'folders'), ('u-view', 'A', 'none', 0, 'folders'),
			('u-empty', 'A', 'none', 0, 'folders'), ('u-empty-op', 'A', 'none', 0, 'folders'),
			('u-ws-viewer', 'A', 'viewer', 0, 'workspace')`,
		`INSERT INTO folder_grants (workspace_id, user_id, folder_id, role, fleet) VALUES
			('A', 'u-oper', 'FA', 'operator', 0), ('A', 'u-view', 'FA', 'viewer', 0),
			('A', 'u-empty-op', 'FE', 'operator', 0)`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_, s := powerHarness(t)
	s.authz = authz
	s.EnableMedia(&fakeTokens{}, fakeHosts{})
	for _, tc := range []struct {
		user   string
		images int
	}{
		{"u-oper", 1},
		{"u-view", 0},
		{"u-empty", 0},
		{"u-empty-op", 0},
		{"u-ws-viewer", 1},
	} {
		v, err := authz.Visible(ctx, tc.user, "A")
		if err != nil {
			t.Fatalf("visible %s: %v", tc.user, err)
		}
		lib, err := s.MediaImages(ctx, tc.user, "A", v)
		if err != nil || len(lib.Images) != tc.images {
			t.Errorf("%s: %+v, %v; want %d images", tc.user, lib, err, tc.images)
		}
		if tc.images == 0 && (lib.Enabled || lib.Scheme != "") {
			t.Errorf("%s: an empty answer shows serving state: %+v", tc.user, lib)
		}
	}
	if _, err := s.MediaImages(ctx, "stranger", "A", rbac.VisibleSet{}); !errors.Is(err, rbac.ErrNotMember) {
		t.Errorf("stranger: %v", err)
	}
}
