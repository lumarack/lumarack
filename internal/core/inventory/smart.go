package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// MaxSmartFolders is how many smart folders one workspace may hold.
const MaxSmartFolders = 200

// Errors returned for refused smart folder changes. Each is audited as a
// failure.
var (
	ErrSmartFolderNotFound  = errors.New("smart folder not found")
	ErrSmartFolderNameTaken = errors.New("a smart folder with this name already exists in the workspace")
	ErrTooManySmartFolders  = errors.New("the workspace already holds the maximum number of smart folders")
)

// ErrCorruptFilter means a stored filter no longer parses. It is a server
// fault, not a refusal: the smart folder matches nothing until its filter
// is replaced.
var ErrCorruptFilter = errors.New("stored filter is not valid")

// Audit actions for smart folders. Events carry the name and the filter's
// size, never the filter's text.
const (
	ActionSmartFolderCreate = "smart_folder.create"
	ActionSmartFolderUpdate = "smart_folder.update"
	ActionSmartFolderDelete = "smart_folder.delete"
)

// SmartFolder is a saved filter of a workspace. Corrupt is set, and Filter
// is the zero Filter, when the stored filter no longer parses. FilterHidden
// is set, and Filter is the zero Filter, when the list was read for a
// folder-scoped member, whose answers never carry a smart folder's
// definition: it can name hidden folders, tags and environments (T10.1).
type SmartFolder struct {
	ID           string
	WorkspaceID  string
	Name         string
	Filter       Filter
	Corrupt      bool
	FilterHidden bool
}

// SmartFolderUpdate holds the fields to change; nil leaves a field as it is.
type SmartFolderUpdate struct {
	Name   *string
	Filter *Filter
}

// CreateSmartFolder saves filter f under name in the workspace. Names are
// unique in the workspace, ignoring ASCII case. The filter is stored in
// canonical form.
func (s *Service) CreateSmartFolder(ctx context.Context, actorID, workspaceID, name string, f Filter) (SmartFolder, error) {
	sf := SmartFolder{ID: id.New(), WorkspaceID: workspaceID, Filter: f}
	ev := newEvent(ActionSmartFolderCreate, actorID, workspaceID, "smart_folder:"+sf.ID)
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		var err error
		if sf.Name, err = cleanName(name); err != nil {
			return err
		}
		ev.Details["name"] = sf.Name
		data, err := f.Canonical()
		if err != nil {
			return err
		}
		ev.Details["filter_bytes"] = len(data)
		if err := workspaceExists(ctx, tx, workspaceID); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM smart_folders WHERE workspace_id = ?`,
			workspaceID).Scan(&count); err != nil {
			return fmt.Errorf("counting smart folders: %w", err)
		}
		if count >= MaxSmartFolders {
			return ErrTooManySmartFolders
		}
		if err := smartNameFree(ctx, tx, workspaceID, sf.ID, sf.Name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO smart_folders (id, workspace_id, name, filter) VALUES (?, ?, ?, ?)`,
			sf.ID, workspaceID, sf.Name, string(data)); err != nil {
			return fmt.Errorf("creating smart folder: %w", err)
		}
		return nil
	})
	if err != nil {
		return SmartFolder{}, err
	}
	return sf, nil
}

// UpdateSmartFolder renames a smart folder or replaces its filter. A
// corrupt stored filter can be replaced, so it can be repaired through the
// audited API.
func (s *Service) UpdateSmartFolder(ctx context.Context, actorID, workspaceID, smartID string, u SmartFolderUpdate) (SmartFolder, error) {
	var sf SmartFolder
	ev := newEvent(ActionSmartFolderUpdate, actorID, workspaceID, "smart_folder:"+auditID(smartID))
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		var raw string
		var err error
		if sf, raw, err = smartFolder(ctx, tx, workspaceID, smartID); err != nil {
			return err
		}
		ev.Details["name"] = sf.Name
		if u.Name != nil {
			name, err := cleanName(*u.Name)
			if err != nil {
				return err
			}
			if err := smartNameFree(ctx, tx, workspaceID, sf.ID, name); err != nil {
				return err
			}
			ev.Details["old_name"], ev.Details["name"] = sf.Name, name
			sf.Name = name
		}
		if u.Filter != nil {
			data, err := u.Filter.Canonical()
			if err != nil {
				return err
			}
			ev.Details["filter_bytes"] = len(data)
			raw, sf.Filter, sf.Corrupt = string(data), *u.Filter, false
		}
		if _, err := tx.ExecContext(ctx, `UPDATE smart_folders SET name = ?, filter = ? WHERE workspace_id = ? AND id = ?`,
			sf.Name, raw, workspaceID, sf.ID); err != nil {
			return fmt.Errorf("updating smart folder: %w", err)
		}
		return nil
	})
	if err != nil {
		return SmartFolder{}, err
	}
	return sf, nil
}

// DeleteSmartFolder deletes a smart folder. Its hosts are not affected.
func (s *Service) DeleteSmartFolder(ctx context.Context, actorID, workspaceID, smartID string) error {
	ev := newEvent(ActionSmartFolderDelete, actorID, workspaceID, "smart_folder:"+auditID(smartID))
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		sf, raw, err := smartFolder(ctx, tx, workspaceID, smartID)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["filter_bytes"] = sf.Name, len(raw)
		if _, err := tx.ExecContext(ctx, `DELETE FROM smart_folders WHERE workspace_id = ? AND id = ?`,
			workspaceID, sf.ID); err != nil {
			return fmt.Errorf("deleting smart folder: %w", err)
		}
		return nil
	})
}

// SmartFolders returns the smart folders of vis's workspace by name,
// ignoring ASCII case. Each stored filter is re-parsed; a corrupt one is
// returned with Corrupt set, so that it can be replaced or deleted. For a
// folder-scoped member (vis.Scoped) every filter is left out, with
// FilterHidden set; the names are shown, and SmartFolderHosts lists each
// one's visible hosts. The zero VisibleSet lists nothing.
func (s *Service) SmartFolders(ctx context.Context, vis rbac.VisibleSet) ([]SmartFolder, error) {
	workspaceID := vis.WorkspaceID()
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, filter FROM smart_folders
		WHERE workspace_id = ? ORDER BY name COLLATE NOCASE, id`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("listing smart folders: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []SmartFolder
	for rows.Next() {
		sf := SmartFolder{WorkspaceID: workspaceID}
		var raw string
		if err := rows.Scan(&sf.ID, &sf.Name, &raw); err != nil {
			return nil, fmt.Errorf("reading smart folder: %w", err)
		}
		sf.Filter, sf.Corrupt = storedFilter(raw)
		if vis.Scoped() {
			sf.Filter, sf.FilterHidden = Filter{}, true
		}
		out = append(out, sf)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing smart folders: %w", err)
	}
	return out, nil
}

// SmartFolderHosts returns a page of the hosts vis shows that match a smart
// folder's filter, as FilterHosts. A corrupt stored filter answers
// ErrCorruptFilter, never all hosts.
func (s *Service) SmartFolderHosts(ctx context.Context, vis rbac.VisibleSet, smartID string, q HostQuery) (HostPage, error) {
	sf, _, err := smartFolder(ctx, s.db, vis.WorkspaceID(), smartID)
	if err != nil {
		return HostPage{}, err
	}
	if sf.Corrupt {
		return HostPage{}, fmt.Errorf("smart folder %s: %w", sf.ID, ErrCorruptFilter)
	}
	return s.FilterHosts(ctx, vis, sf.Filter, q)
}

// smartFolder reads a smart folder of the workspace with its stored filter
// text, re-parsing the filter.
func smartFolder(ctx context.Context, q queryRower, workspaceID, smartID string) (SmartFolder, string, error) {
	sf := SmartFolder{WorkspaceID: workspaceID}
	var raw string
	err := q.QueryRowContext(ctx, `SELECT id, name, filter FROM smart_folders WHERE workspace_id = ? AND id = ?`,
		workspaceID, smartID).Scan(&sf.ID, &sf.Name, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return SmartFolder{}, "", ErrSmartFolderNotFound
	}
	if err != nil {
		return SmartFolder{}, "", fmt.Errorf("reading smart folder: %w", err)
	}
	sf.Filter, sf.Corrupt = storedFilter(raw)
	return sf, raw, nil
}

// storedFilter re-validates a filter read from the database with every
// bound of ParseFilter. A filter whose canonical form fails is corrupt too,
// so that encoding a loaded filter in a response cannot fail.
func storedFilter(raw string) (Filter, bool) {
	f, err := ParseFilter([]byte(raw))
	if err != nil {
		return Filter{}, true
	}
	if _, err := f.Canonical(); err != nil {
		return Filter{}, true
	}
	return f, false
}

func smartNameFree(ctx context.Context, tx *sql.Tx, workspaceID, smartID, name string) error {
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM smart_folders
		WHERE workspace_id = ? AND name = ? COLLATE NOCASE AND id <> ?)`,
		workspaceID, name, smartID).Scan(&taken); err != nil {
		return fmt.Errorf("checking smart folder name: %w", err)
	}
	if taken {
		return ErrSmartFolderNameTaken
	}
	return nil
}
