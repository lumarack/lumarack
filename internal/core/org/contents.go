package org

import (
	"context"
	"fmt"
	"slices"
)

// WorkspaceItem is one kind of thing a workspace holds, with how many.
type WorkspaceItem struct {
	Kind  string
	Count int
}

// WorkspaceContents is what stands in the way of deleting a workspace, and
// what goes with it without being asked about. Kinds with nothing are left
// out.
type WorkspaceContents struct {
	Blocking []WorkspaceItem
	Lost     []WorkspaceItem
}

// SeenWorkspace is what the admin who confirmed a deletion was shown.
type SeenWorkspace struct {
	Name string
	Lost []WorkspaceItem
}

func (s *SeenWorkspace) covers(name string, lost []WorkspaceItem) bool {
	return s.Name == name && !slices.ContainsFunc(lost, func(l WorkspaceItem) bool {
		return !slices.ContainsFunc(s.Lost, func(i WorkspaceItem) bool { return i.Kind == l.Kind && i.Count >= l.Count })
	})
}

// contentsOf lists the tables that belong to a workspace. blocks: a workspace
// with rows there is not deleted. The rows of the others go with it by their
// foreign key (or, for memberships, one by one with an event each).
// TestWorkspaceContentsCoversSchema keeps the list complete.
var contentsOf = []struct {
	kind, table string
	blocks      bool
}{
	{"folders", "folders", true},
	{"hosts", "hosts", true},
	{"credentials", "credential_profiles", true},
	{"tags", "tags", true},
	{"smart_folders", "smart_folders", true},
	{"discovery_runs", "discovery_runs", true},
	{"discovery_ranges", "discovery_ranges", true},
	{"recordings", "recordings", true},
	{"runs", "fleet_runs", true},
	{"members", "memberships", false},
	{"group_mappings", "group_mappings", false},
	{"runbooks", "runbooks", false},
	{"macros", "macros", false},
	{"schedules", "discovery_schedules", false},
	{"run_schedules", "run_schedules", false},
	{"channels", "notify_channels", false},
	{"media_links", "vmedia_tokens", false},
	{"preferences", "user_prefs", false},
}

func contents(ctx context.Context, q queryRower, workspaceID string) (WorkspaceContents, error) {
	var out WorkspaceContents
	for _, c := range contentsOf {
		n := 0
		// The table names are the constants above.
		if err := q.QueryRowContext(ctx, `SELECT count(*) FROM `+c.table+` WHERE workspace_id = ?`, workspaceID).Scan(&n); err != nil { // #nosec G202
			return WorkspaceContents{}, fmt.Errorf("counting %s: %w", c.kind, err)
		}
		switch {
		case n == 0:
		case c.blocks:
			out.Blocking = append(out.Blocking, WorkspaceItem{c.kind, n})
		default:
			out.Lost = append(out.Lost, WorkspaceItem{c.kind, n})
		}
	}
	return out, nil
}

// WorkspaceContents says what DeleteWorkspace would refuse over and what it
// would delete (R0.14, T182). Only instance administration uses it.
func (s *Service) WorkspaceContents(ctx context.Context, workspaceID string) (WorkspaceContents, error) {
	w, err := workspace(ctx, s.db, workspaceID)
	if err != nil {
		return WorkspaceContents{}, err
	}
	return contents(ctx, s.db, w.ID)
}
