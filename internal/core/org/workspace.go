package org

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/id"
)

// Workspace is an isolation boundary.
type Workspace struct {
	ID    string
	Name  string
	Color string
}

// MemberWorkspace is a workspace together with a user's role in it.
type MemberWorkspace struct {
	Workspace
	// Role is the user's role: the whole-workspace role, or the base role
	// (none or viewer) of a folder-scoped member.
	Role string
	// Scope is "folders" for a folder-scoped member and "workspace"
	// otherwise (T10.1c: the workspace picker shows "Limited access").
	Scope string
}

// WorkspaceUpdate holds the fields to change; nil leaves a field as it is.
type WorkspaceUpdate struct {
	Name  *string
	Color *string
}

// Audit actions for workspaces.
const (
	ActionWorkspaceCreate = "workspace.create"
	ActionWorkspaceUpdate = "workspace.update"
	ActionWorkspaceDelete = "workspace.delete"
	// actionMembershipRemove matches rbac.ActionMembershipRemove.
	actionMembershipRemove = "membership.remove"
)

// CreateWorkspace creates a workspace. Names are unique, ignoring ASCII case.
func (s *Service) CreateWorkspace(ctx context.Context, actorID, name, color string) (Workspace, error) {
	w := Workspace{ID: id.New(), Color: color}
	ev := newEvent(ActionWorkspaceCreate, actorID, "", "workspace:"+w.ID)
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		var err error
		if w.Name, err = cleanName(name); err != nil {
			return err
		}
		if !validColor(color) {
			return ErrInvalidColor
		}
		ev.Details["name"], ev.Details["color"] = w.Name, w.Color
		if err := workspaceNameFree(ctx, tx, w.ID, w.Name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO workspaces (id, name, color) VALUES (?, ?, ?)`,
			w.ID, w.Name, w.Color); err != nil {
			return fmt.Errorf("creating workspace: %w", err)
		}
		ev.WorkspaceID = w.ID
		return nil
	})
	if err != nil {
		return Workspace{}, err
	}
	return w, nil
}

// UpdateWorkspace renames or recolors a workspace.
func (s *Service) UpdateWorkspace(ctx context.Context, actorID, workspaceID string, u WorkspaceUpdate) (Workspace, error) {
	var w Workspace
	ev := newEvent(ActionWorkspaceUpdate, actorID, "", "workspace:"+auditID(workspaceID))
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		var err error
		if w, err = workspace(ctx, tx, workspaceID); err != nil {
			return err
		}
		ev.WorkspaceID = w.ID
		if u.Name != nil {
			name, err := cleanName(*u.Name)
			if err != nil {
				return err
			}
			if err := workspaceNameFree(ctx, tx, w.ID, name); err != nil {
				return err
			}
			ev.Details["old_name"], ev.Details["name"] = w.Name, name
			w.Name = name
		}
		if u.Color != nil {
			if !validColor(*u.Color) {
				return ErrInvalidColor
			}
			ev.Details["old_color"], ev.Details["color"] = w.Color, *u.Color
			w.Color = *u.Color
		}
		if _, err := tx.ExecContext(ctx, `UPDATE workspaces SET name = ?, color = ? WHERE id = ?`,
			w.Name, w.Color, w.ID); err != nil {
			return fmt.Errorf("updating workspace: %w", err)
		}
		return nil
	})
	if err != nil {
		return Workspace{}, err
	}
	return w, nil
}

// DeleteWorkspace deletes an empty workspace: one without folders, hosts,
// credential profiles, tags, smart folders, discovery runs, terminal
// recordings (kept until their retention ends, T8.D3) or command runs
// (likewise, T9.3b). Its memberships and recording and fleet policies are
// deleted with it.
func (s *Service) DeleteWorkspace(ctx context.Context, actorID, workspaceID string) error {
	ev := newEvent(ActionWorkspaceDelete, actorID, "", "workspace:"+auditID(workspaceID))
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		w, err := workspace(ctx, tx, workspaceID)
		if err != nil {
			return err
		}
		ev.WorkspaceID = w.ID
		ev.Details["name"] = w.Name
		var used bool
		if err := tx.QueryRowContext(ctx, `SELECT
			EXISTS (SELECT 1 FROM folders WHERE workspace_id = ?1) OR
			EXISTS (SELECT 1 FROM hosts WHERE workspace_id = ?1) OR
			EXISTS (SELECT 1 FROM credential_profiles WHERE workspace_id = ?1) OR
			EXISTS (SELECT 1 FROM tags WHERE workspace_id = ?1) OR
			EXISTS (SELECT 1 FROM smart_folders WHERE workspace_id = ?1) OR
			EXISTS (SELECT 1 FROM discovery_runs WHERE workspace_id = ?1) OR
			EXISTS (SELECT 1 FROM discovery_ranges WHERE workspace_id = ?1) OR
			EXISTS (SELECT 1 FROM recordings WHERE workspace_id = ?1) OR
			EXISTS (SELECT 1 FROM fleet_runs WHERE workspace_id = ?1)`, w.ID).Scan(&used); err != nil {
			return fmt.Errorf("checking workspace contents: %w", err)
		}
		if used {
			return ErrNotEmpty
		}
		// Each removed role is audited like rbac.RemoveMembership, so the
		// log still shows who had access.
		rows, err := tx.QueryContext(ctx, `DELETE FROM memberships WHERE workspace_id = ? RETURNING user_id, role, fleet`, w.ID)
		if err != nil {
			return fmt.Errorf("deleting memberships: %w", err)
		}
		var removed []audit.Event
		for rows.Next() {
			var user, role string
			var fleet int
			if err := rows.Scan(&user, &role, &fleet); err != nil {
				_ = rows.Close()
				return fmt.Errorf("deleting memberships: %w", err)
			}
			m := newEvent(actionMembershipRemove, ev.UserID, w.ID, "user:"+auditID(user))
			m.Details["role"], m.Details["reason"] = role, "workspace_deleted"
			if fleet == 1 {
				m.Details["fleet_cleared"] = true // T9.3a
			}
			removed = append(removed, m)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return fmt.Errorf("deleting memberships: %w", err)
		}
		for _, m := range removed {
			if err := s.audit.AppendTx(ctx, tx, m); err != nil {
				return err
			}
		}
		ev.Details["memberships_removed"] = len(removed)
		var mapped int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM group_mappings WHERE workspace_id = ?`, w.ID).Scan(&mapped); err != nil {
			return fmt.Errorf("counting group mappings: %w", err)
		}
		if mapped > 0 {
			ev.Details["group_mappings_removed"] = mapped
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM workspaces WHERE id = ?`, w.ID); err != nil {
			return fmt.Errorf("deleting workspace: %w", err)
		}
		return nil
	})
}

// Workspace returns one workspace.
func (s *Service) Workspace(ctx context.Context, workspaceID string) (Workspace, error) {
	return workspace(ctx, s.db, workspaceID)
}

// AllWorkspaces returns every workspace, ordered by name. Only instance
// administration uses it.
func (s *Service) AllWorkspaces(ctx context.Context) ([]Workspace, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, color FROM workspaces ORDER BY name COLLATE NOCASE, id`)
	if err != nil {
		return nil, fmt.Errorf("listing workspaces: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Workspace{}
	for rows.Next() {
		var w Workspace
		if err := rows.Scan(&w.ID, &w.Name, &w.Color); err != nil {
			return nil, fmt.Errorf("listing workspaces: %w", err)
		}
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing workspaces: %w", err)
	}
	return out, nil
}

// WorkspacesOf returns the workspaces userID is a member of, with the
// user's role, ordered by name.
func (s *Service) WorkspacesOf(ctx context.Context, userID string) ([]MemberWorkspace, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT w.id, w.name, w.color, m.role, m.scope
		FROM effective_memberships m JOIN workspaces w ON w.id = m.workspace_id
		WHERE m.user_id = ? ORDER BY w.name COLLATE NOCASE, w.id`, userID)
	if err != nil {
		return nil, fmt.Errorf("listing workspaces: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []MemberWorkspace{}
	for rows.Next() {
		var w MemberWorkspace
		if err := rows.Scan(&w.ID, &w.Name, &w.Color, &w.Role, &w.Scope); err != nil {
			return nil, fmt.Errorf("listing workspaces: %w", err)
		}
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing workspaces: %w", err)
	}
	return out, nil
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func workspace(ctx context.Context, q queryRower, workspaceID string) (Workspace, error) {
	var w Workspace
	err := q.QueryRowContext(ctx, `SELECT id, name, color FROM workspaces WHERE id = ?`, workspaceID).
		Scan(&w.ID, &w.Name, &w.Color)
	if errors.Is(err, sql.ErrNoRows) {
		return Workspace{}, ErrNotFound
	}
	if err != nil {
		return Workspace{}, fmt.Errorf("reading workspace: %w", err)
	}
	return w, nil
}

func workspaceNameFree(ctx context.Context, tx *sql.Tx, workspaceID, name string) error {
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM workspaces WHERE name = ? AND id <> ?)`,
		name, workspaceID).Scan(&taken); err != nil {
		return fmt.Errorf("checking workspace name: %w", err)
	}
	if taken {
		return ErrNameTaken
	}
	return nil
}
