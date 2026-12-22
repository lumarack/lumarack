package redfish

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

// TestMediaImagesScoped (T10.1c): the image library lists for a
// folder-scoped member only with power on a host they can see. A workspace
// viewer lists it as before; a scoped viewer, a member with no grant and a
// member whose operator grant covers no host see an empty list, not an
// error. The rbac service is real, so the visible sets are too.
func TestMediaImagesScoped(t *testing.T) {
	t.Parallel()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "media.db")))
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

// TestScopedStatusesOtherWorkspace: a folder-scoped member's set for one
// workspace shows no row of another, whatever host IDs the inventory answers
// (T10.1b2b L4).
func TestScopedStatusesOtherWorkspace(t *testing.T) {
	t.Parallel()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "statuses.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for _, q := range []string{
		`INSERT INTO workspaces (id, name) VALUES ('A', 'A'), ('B', 'B')`,
		`INSERT INTO users (id, username) VALUES ('u-oper', 'oper'), ('u-view', 'view')`,
		`INSERT INTO folders (id, workspace_id, parent_id, name) VALUES ('FA', 'A', NULL, 'FA')`,
		`INSERT INTO memberships (user_id, workspace_id, role, fleet, scope) VALUES
			('u-oper', 'A', 'none', 0, 'folders'), ('u-view', 'A', 'viewer', 0, 'folders')`,
		`INSERT INTO folder_grants (workspace_id, user_id, folder_id, role, fleet) VALUES
			('A', 'u-oper', 'FA', 'operator', 0)`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	authz := rbac.New(db.DB, audit.New(db.DB))
	h, s := powerHarness(t)
	h.w.add("B", "hB", "eB")
	h.at(2 * time.Minute)
	h.at(3 * time.Minute)
	s.EnableMedia(nil, scopedHosts{ids: map[string]bool{"hA": true, "hB": true}})
	if rows := s.c.rows("B"); len(rows) == 0 {
		t.Fatal("no row in B to leak")
	}
	for _, user := range []string{"u-oper", "u-view"} {
		vis, err := authz.Visible(ctx, user, "A")
		if err != nil {
			t.Fatal(err)
		}
		if rows, err := s.Statuses(ctx, "B", vis); err != nil || len(rows) != 0 {
			t.Errorf("%s: rows of B: %+v, %v", user, rows, err)
		}
		if rows, err := s.Statuses(ctx, "A", vis); err != nil || len(rows) != 1 || rows[0].HostID != "hA" {
			t.Errorf("%s: rows of A: %+v, %v", user, rows, err)
		}
	}
}
