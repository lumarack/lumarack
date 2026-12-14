package org

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// Folder is a node of a workspace's tree. ParentID is empty for a
// top-level folder. AncestorOnly marks, in a folder-scoped member's tree,
// a folder above their grants that they cannot see: only its name and
// place are given, so that the tree has a shape (T10.1).
type Folder struct {
	ID           string
	WorkspaceID  string
	ParentID     string
	Name         string
	SortOrder    int
	AncestorOnly bool
}

// NewFolder describes a folder to create; an empty ParentID makes it a
// top-level folder.
type NewFolder struct {
	ParentID  string
	Name      string
	SortOrder int
}

// FolderUpdate holds the fields to change; nil leaves a field as it is.
type FolderUpdate struct {
	Name      *string
	SortOrder *int
}

// Audit actions for folders.
const (
	ActionFolderCreate = "folder.create"
	ActionFolderUpdate = "folder.update"
	ActionFolderMove   = "folder.move"
	ActionFolderDelete = "folder.delete"
)

// CreateFolder creates a folder in the workspace. The parent, if any, must
// be in the same workspace, and sibling names are unique, ignoring ASCII
// case. It needs edit on the parent: a folder-scoped member creates only
// under a folder they may edit, never at the top level (T10.1).
func (s *Service) CreateFolder(ctx context.Context, actorID, workspaceID string, in NewFolder) (Folder, error) {
	f := Folder{ID: id.New(), WorkspaceID: workspaceID, ParentID: in.ParentID, SortOrder: in.SortOrder}
	ev := newEvent(ActionFolderCreate, actorID, workspaceID, "folder:"+f.ID)
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		// First, so that nothing below answers differently for a hidden
		// parent than for a missing one.
		if err := AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, f.ParentID, ErrNotFound); err != nil {
			ev.Details["parent"] = auditID(f.ParentID)
			return err
		}
		return createFolder(ctx, tx, &f, in.Name, ev.Details)
	})
	if err != nil {
		return Folder{}, err
	}
	return f, nil
}

// CreateFolderTx is CreateFolder inside tx, for a write that spans several
// objects (T6.1b): the same checks but the parent's (T10.1), and its event
// appended through log in tx with details added. The caller must have
// authorized edit on the whole workspace with rbac.Authorize, which refuses
// folder-scoped members. A refusal is returned, not audited; the caller
// rolls tx back and audits its own failure.
func CreateFolderTx(ctx context.Context, tx *sql.Tx, log *audit.Log, actorID, workspaceID string, in NewFolder,
	details map[string]any) (Folder, error) {
	f := Folder{ID: id.New(), WorkspaceID: workspaceID, ParentID: in.ParentID, SortOrder: in.SortOrder}
	ev := newEvent(ActionFolderCreate, actorID, workspaceID, "folder:"+f.ID)
	maps.Copy(ev.Details, details)
	if err := createFolder(ctx, tx, &f, in.Name, ev.Details); err != nil {
		return Folder{}, err
	}
	if err := log.AppendTx(ctx, tx, ev); err != nil {
		return Folder{}, err
	}
	return f, nil
}

// createFolder checks and inserts f with name, recording it in details.
func createFolder(ctx context.Context, tx *sql.Tx, f *Folder, name string, details map[string]any) error {
	var err error
	if f.Name, err = cleanName(name); err != nil {
		return err
	}
	if !validSortOrder(f.SortOrder) {
		return ErrInvalidSortOrder
	}
	details["name"], details["parent"], details["sort_order"] = f.Name, auditID(f.ParentID), f.SortOrder
	if _, err := workspace(ctx, tx, f.WorkspaceID); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM folders WHERE workspace_id = ?`,
		f.WorkspaceID).Scan(&count); err != nil {
		return fmt.Errorf("counting folders: %w", err)
	}
	if count >= MaxFolders {
		return ErrTooMany
	}
	if f.ParentID != "" {
		chain, err := ancestors(ctx, tx, f.WorkspaceID, f.ParentID)
		if err != nil {
			return err
		}
		if len(chain)+1 > MaxDepth {
			return ErrTooDeep
		}
	}
	if err := folderNameFree(ctx, tx, f.WorkspaceID, f.ParentID, f.ID, f.Name); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO folders (id, workspace_id, parent_id, name, sort_order)
		VALUES (?, ?, ?, ?, ?)`, f.ID, f.WorkspaceID, nullable(f.ParentID), f.Name, f.SortOrder); err != nil {
		return fmt.Errorf("creating folder: %w", err)
	}
	return nil
}

// UpdateFolder renames a folder or changes its sort order.
func (s *Service) UpdateFolder(ctx context.Context, actorID, workspaceID, folderID string, u FolderUpdate) (Folder, error) {
	var f Folder
	ev := newEvent(ActionFolderUpdate, actorID, workspaceID, "folder:"+auditID(folderID))
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, folderID, ErrNotFound); err != nil {
			return err
		}
		var err error
		if f, err = folder(ctx, tx, workspaceID, folderID); err != nil {
			return err
		}
		if u.Name != nil {
			// The name must be free among the folder's siblings: for a
			// granted top folder those may be hidden, so renaming needs
			// edit on the parent too (T10.1b1b review M2).
			if err := AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, f.ParentID, ErrFolderPermission); err != nil {
				return err
			}
			name, err := cleanName(*u.Name)
			if err != nil {
				return err
			}
			if err := folderNameFree(ctx, tx, workspaceID, f.ParentID, f.ID, name); err != nil {
				return err
			}
			ev.Details["old_name"], ev.Details["name"] = f.Name, name
			f.Name = name
		}
		if u.SortOrder != nil {
			if !validSortOrder(*u.SortOrder) {
				return ErrInvalidSortOrder
			}
			ev.Details["sort_order"] = *u.SortOrder
			f.SortOrder = *u.SortOrder
		}
		if _, err := tx.ExecContext(ctx, `UPDATE folders SET name = ?, sort_order = ? WHERE workspace_id = ? AND id = ?`,
			f.Name, f.SortOrder, workspaceID, f.ID); err != nil {
			return fmt.Errorf("updating folder: %w", err)
		}
		return nil
	})
	if err != nil {
		return Folder{}, err
	}
	return f, nil
}

// MoveFolder moves a folder, with its subtree, under parentID (empty for
// the top level) in the same workspace. Moving a folder into itself or one
// of its subfolders is refused, as is a move that would nest the subtree
// deeper than MaxDepth. A nil sortOrder keeps the folder's sort order. A
// move that changes which credential profile the folder resolves needs
// manage_credentials (T45). The move needs edit on the folder's current
// parent and on the destination (the router checks the folder itself), and
// a move that changes the jump host the folder resolves needs connect on
// the new one (T10.1 Decision 4, review H1). Grants on the subtree move
// with it; the event counts them ("grants_moved").
func (s *Service) MoveFolder(ctx context.Context, actorID, workspaceID, folderID, parentID string, sortOrder *int) (Folder, error) {
	var f Folder
	ev := newEvent(ActionFolderMove, actorID, workspaceID, "folder:"+auditID(folderID))
	ev.Details["parent"] = auditID(parentID)
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		// The destination first: a hidden one answers as a missing one
		// before anything reads it.
		if err := AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, parentID, ErrNotFound); err != nil {
			return err
		}
		if err := AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, folderID, ErrNotFound); err != nil {
			return err
		}
		var err error
		if f, err = folder(ctx, tx, workspaceID, folderID); err != nil {
			return err
		}
		ev.Details["old_parent"] = f.ParentID
		if err := AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, f.ParentID, ErrFolderPermission); err != nil {
			return err
		}
		if sortOrder != nil {
			if !validSortOrder(*sortOrder) {
				return ErrInvalidSortOrder
			}
			f.SortOrder = *sortOrder
		}
		ev.Details["sort_order"] = f.SortOrder
		depth := 0
		if parentID != "" {
			chain, err := ancestors(ctx, tx, workspaceID, parentID)
			if err != nil {
				return err
			}
			for _, a := range chain {
				if a.ID == f.ID {
					return ErrCycle
				}
			}
			depth = len(chain)
		}
		height, err := subtreeHeight(ctx, tx, workspaceID, f.ID)
		if err != nil {
			return err
		}
		if depth+height > MaxDepth {
			return ErrTooDeep
		}
		if err := folderNameFree(ctx, tx, workspaceID, parentID, f.ID, f.Name); err != nil {
			return err
		}
		before, beforeErr := ResolveIn(ctx, tx, workspaceID, f.ID, Settings{})
		if beforeErr != nil && !errors.Is(beforeErr, ErrCorruptSettings) {
			return beforeErr
		}
		f.ParentID = parentID
		if _, err := tx.ExecContext(ctx, `UPDATE folders SET parent_id = ?, sort_order = ? WHERE workspace_id = ? AND id = ?`,
			nullable(f.ParentID), f.SortOrder, workspaceID, f.ID); err != nil {
			return fmt.Errorf("moving folder: %w", err)
		}
		// Record what the subtree now inherits differently (T2.1b review).
		// Corrupt stored settings do not block a move by itself; the change
		// is then recorded as unknown, and counts as a profile change.
		mc, err := InheritedChangesDetails(ctx, tx, workspaceID, f.ID, Settings{}, before, beforeErr, ev.Details)
		if err != nil {
			return err
		}
		// Every host in the subtree that does not set a profile itself
		// resolves the folder's, so comparing the folder covers them (T45).
		// The same holds for the jump host (review H1).
		if err := AuthorizeAssignment(ctx, s.authz, actorID, workspaceID, mc.ProfileKeys, ev.Details); err != nil {
			return err
		}
		if err := AuthorizeJumpHost(ctx, s.authz, actorID, workspaceID, mc.JumpHost); err != nil {
			return err
		}
		n, err := grantsBelow(ctx, tx, workspaceID, f.ID)
		ev.Details["grants_moved"] = n
		return err
	})
	if err != nil {
		return Folder{}, err
	}
	return f, nil
}

// DeleteFolder deletes an empty folder: one without subfolders or hosts.
// It needs edit on the folder's parent as well (the router checks the
// folder), as creating it did (T10.1). The folder's grants go with it in
// the same transaction; the event counts them ("grants_deleted"), and each
// grant's own membership.grant event names its user.
func (s *Service) DeleteFolder(ctx context.Context, actorID, workspaceID, folderID string) error {
	ev := newEvent(ActionFolderDelete, actorID, workspaceID, "folder:"+auditID(folderID))
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, folderID, ErrNotFound); err != nil {
			return err
		}
		f, err := folder(ctx, tx, workspaceID, folderID)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["parent"] = f.Name, f.ParentID
		if err := AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, f.ParentID, ErrFolderPermission); err != nil {
			return err
		}
		var used bool
		if err := tx.QueryRowContext(ctx, `SELECT
			EXISTS (SELECT 1 FROM folders WHERE workspace_id = ?1 AND parent_id = ?2) OR
			EXISTS (SELECT 1 FROM hosts WHERE workspace_id = ?1 AND folder_id = ?2)`,
			workspaceID, f.ID).Scan(&used); err != nil {
			return fmt.Errorf("checking folder contents: %w", err)
		}
		if used {
			return ErrNotEmpty
		}
		n, err := grantsBelow(ctx, tx, workspaceID, f.ID)
		if err != nil {
			return err
		}
		ev.Details["grants_deleted"] = n
		if _, err := tx.ExecContext(ctx, `DELETE FROM folders WHERE workspace_id = ? AND id = ?`,
			workspaceID, f.ID); err != nil {
			return fmt.Errorf("deleting folder: %w", err)
		}
		return nil
	})
}

// Folders returns the folders of vis's workspace that vis shows, ordered by
// sort order and name: every folder for a member who sees the whole
// workspace; otherwise the granted folders and everything below them
// (rbac.VisibleSet.Covers), and their ancestors flagged AncestorOnly. The
// zero VisibleSet lists nothing. A tree that loops or is deeper than
// MaxDepth answers ErrCorrupt for a scoped member, never a guess.
func (s *Service) Folders(ctx context.Context, vis rbac.VisibleSet) ([]Folder, error) {
	list, err := s.folders(ctx, vis.WorkspaceID())
	if err != nil || vis.All() {
		return list, err
	}
	parent := make(map[string]string, len(list))
	for _, f := range list {
		parent[f.ID] = f.ParentID
	}
	visible, ancestor := map[string]bool{}, map[string]bool{}
	for _, f := range list {
		chain, err := chainIn(parent, f.ID)
		if err != nil {
			return nil, err
		}
		if vis.Covers(chain) {
			visible[f.ID] = true
			for _, a := range chain[1:] {
				ancestor[a] = true
			}
		}
	}
	out := []Folder{}
	for _, f := range list {
		switch {
		case visible[f.ID]:
			out = append(out, f)
		case ancestor[f.ID]:
			f.AncestorOnly = true
			out = append(out, f)
		}
	}
	return out, nil
}

// chainIn returns folderID and its ancestors, nearest first, from parent
// (each folder's parent ID, "" for a top-level folder). A loop, a chain
// longer than MaxDepth or a parent missing from the map is ErrCorrupt.
func chainIn(parent map[string]string, folderID string) ([]string, error) {
	chain := []string{}
	for id := folderID; id != ""; {
		p, ok := parent[id]
		if !ok || len(chain) >= MaxDepth || slices.Contains(chain, id) {
			return nil, ErrCorrupt
		}
		chain = append(chain, id)
		id = p
	}
	return chain, nil
}

// folders returns every folder of the workspace, ordered by sort order and
// name.
func (s *Service) folders(ctx context.Context, workspaceID string) ([]Folder, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, workspace_id, coalesce(parent_id, ''), name, sort_order
		FROM folders WHERE workspace_id = ? ORDER BY sort_order, name COLLATE NOCASE, id`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("listing folders: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Folder{}
	for rows.Next() {
		var f Folder
		if err := rows.Scan(&f.ID, &f.WorkspaceID, &f.ParentID, &f.Name, &f.SortOrder); err != nil {
			return nil, fmt.Errorf("listing folders: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing folders: %w", err)
	}
	return out, nil
}

// FolderWithSettings is a folder with its own, validated settings.
type FolderWithSettings struct {
	Folder
	Settings Settings
}

// FoldersWithSettings returns every folder of the workspace with its own
// settings, in the order of Folders. Corrupt stored settings fail the read
// (ErrCorruptSettings).
func (s *Service) FoldersWithSettings(ctx context.Context, workspaceID string) ([]FolderWithSettings, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, workspace_id, coalesce(parent_id, ''), name, sort_order, settings
		FROM folders WHERE workspace_id = ? ORDER BY sort_order, name COLLATE NOCASE, id`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("listing folders: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []FolderWithSettings{}
	for rows.Next() {
		var f FolderWithSettings
		var raw string
		if err := rows.Scan(&f.ID, &f.WorkspaceID, &f.ParentID, &f.Name, &f.SortOrder, &raw); err != nil {
			return nil, fmt.Errorf("listing folders: %w", err)
		}
		if f.Settings, err = storedSettings(raw); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing folders: %w", err)
	}
	return out, nil
}

func folder(ctx context.Context, q queryRower, workspaceID, folderID string) (Folder, error) {
	var f Folder
	err := q.QueryRowContext(ctx, `SELECT id, workspace_id, coalesce(parent_id, ''), name, sort_order
		FROM folders WHERE workspace_id = ? AND id = ?`, workspaceID, folderID).
		Scan(&f.ID, &f.WorkspaceID, &f.ParentID, &f.Name, &f.SortOrder)
	if errors.Is(err, sql.ErrNoRows) {
		return Folder{}, ErrNotFound
	}
	if err != nil {
		return Folder{}, fmt.Errorf("reading folder: %w", err)
	}
	return f, nil
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// ancestors returns folderID and its ancestors, nearest first, ending at a
// top-level folder. See ancestorChain for the bounds.
func ancestors(ctx context.Context, q querier, workspaceID, folderID string) ([]Folder, error) {
	chain, err := ancestorChain(ctx, q, workspaceID, folderID)
	if err != nil {
		return nil, err
	}
	out := make([]Folder, len(chain))
	for i, n := range chain {
		out[i] = n.Folder
	}
	return out, nil
}

// node is a folder with its stored settings, not yet validated.
type node struct {
	Folder
	settings string
}

// ancestorChain returns folderID and its ancestors with their settings,
// nearest first, ending at a top-level folder, read in one statement.
// Every step filters on workspaceID. The walk is bounded by MaxDepth and
// detects cycles: a stored tree that loops or is too deep gives
// ErrCorrupt, never an endless walk.
func ancestorChain(ctx context.Context, q querier, workspaceID, folderID string) ([]node, error) {
	rows, err := q.QueryContext(ctx, `WITH RECURSIVE up (id, parent_id, name, sort_order, settings, depth) AS (
			SELECT id, parent_id, name, sort_order, settings, 1 FROM folders WHERE workspace_id = ?1 AND id = ?2
			UNION ALL
			SELECT f.id, f.parent_id, f.name, f.sort_order, f.settings, up.depth + 1
			FROM folders f JOIN up ON f.id = up.parent_id
			WHERE f.workspace_id = ?1 AND up.depth <= ?3)
		SELECT id, coalesce(parent_id, ''), name, sort_order, settings FROM up ORDER BY depth`,
		workspaceID, folderID, MaxDepth)
	if err != nil {
		return nil, fmt.Errorf("reading folder ancestors: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var chain []node
	seen := map[string]bool{}
	for rows.Next() {
		n := node{Folder: Folder{WorkspaceID: workspaceID}}
		if err := rows.Scan(&n.ID, &n.ParentID, &n.Name, &n.SortOrder, &n.settings); err != nil {
			return nil, fmt.Errorf("reading folder ancestors: %w", err)
		}
		if seen[n.ID] || len(chain) >= MaxDepth {
			return nil, ErrCorrupt
		}
		seen[n.ID] = true
		chain = append(chain, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading folder ancestors: %w", err)
	}
	if len(chain) == 0 {
		return nil, ErrNotFound
	}
	if chain[len(chain)-1].ParentID != "" {
		return nil, ErrCorrupt
	}
	return chain, nil
}

// subtreeHeight returns the number of levels in the subtree rooted at
// folderID (1 for a folder without subfolders). The walk stops one level
// past MaxDepth, so a looping tree reports a height above MaxDepth.
func subtreeHeight(ctx context.Context, q queryRower, workspaceID, folderID string) (int, error) {
	var h int
	err := q.QueryRowContext(ctx, `WITH RECURSIVE down (id, depth) AS (
			SELECT id, 1 FROM folders WHERE workspace_id = ?1 AND id = ?2
			UNION ALL
			SELECT f.id, down.depth + 1 FROM folders f JOIN down ON f.parent_id = down.id
			WHERE f.workspace_id = ?1 AND down.depth <= ?3)
		SELECT coalesce(max(depth), 0) FROM down`, workspaceID, folderID, MaxDepth).Scan(&h)
	if err != nil {
		return 0, fmt.Errorf("reading subtree: %w", err)
	}
	return h, nil
}

func folderNameFree(ctx context.Context, tx *sql.Tx, workspaceID, parentID, folderID, name string) error {
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM folders
		WHERE workspace_id = ? AND parent_id IS ? AND name = ? COLLATE NOCASE AND id <> ?)`,
		workspaceID, nullable(parentID), name, folderID).Scan(&taken); err != nil {
		return fmt.Errorf("checking folder name: %w", err)
	}
	if taken {
		return ErrNameTaken
	}
	return nil
}
