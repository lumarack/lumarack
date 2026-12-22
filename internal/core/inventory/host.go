package inventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/id"
)

// Host is one machine of a workspace. FolderID is empty for a host outside
// any folder.
type Host struct {
	ID          string
	WorkspaceID string
	FolderID    string
	Name        string
	Notes       string
	// Icon is the user's choice and DetectedIcon what a connection
	// suggested; both are names of Icons, or empty.
	Icon         string
	DetectedIcon string
}

// NewHost describes a host to create.
type NewHost struct {
	FolderID string
	Name     string
	Notes    string
	Icon     string
}

// HostUpdate holds the fields to change; nil leaves a field as it is.
type HostUpdate struct {
	Name  *string
	Notes *string
	Icon  *string
}

// Audit actions for hosts.
const (
	ActionHostCreate   = "host.create"
	ActionHostUpdate   = "host.update"
	ActionHostMove     = "host.move"
	ActionHostSettings = "host.settings"
	ActionHostDelete   = "host.delete"
)

func cleanName(name string) (string, error) {
	name, err := org.CleanName(name)
	if err != nil {
		return "", ErrInvalidName
	}
	return name, nil
}

// validNotes accepts at most MaxNotesBytes of UTF-8 text whose only control
// characters are tab, line feed and carriage return, without format
// characters (bidirectional overrides, zero-width characters).
func validNotes(notes string) bool {
	if len(notes) > MaxNotesBytes || !utf8.ValidString(notes) {
		return false
	}
	for _, r := range notes {
		if r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// CreateHost creates a host in the workspace, in in.FolderID if set. The
// folder must be in the same workspace and host names are unique in the
// workspace, ignoring ASCII case. It needs edit on the folder: a
// folder-scoped member creates hosts only in a folder they may edit
// (T10.1).
func (s *Service) CreateHost(ctx context.Context, actorID, workspaceID string, in NewHost) (Host, error) {
	h := Host{ID: id.New(), WorkspaceID: workspaceID, FolderID: in.FolderID, Notes: in.Notes, Icon: in.Icon}
	ev := newEvent(ActionHostCreate, actorID, workspaceID, "host:"+h.ID)
	ev.Details["folder"] = auditID(h.FolderID)
	if err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		// First: a hidden folder answers as a missing one.
		if err := org.AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, h.FolderID, ErrNotFound); err != nil {
			return err
		}
		return createHost(ctx, tx, &h, in.Name, ev.Details)
	}); err != nil {
		return Host{}, err
	}
	return h, nil
}

// CreateHostTx is CreateHost inside tx, for an import (T6.1b): the same
// checks but the folder's (T10.1), and its event appended in tx with
// details added. The caller must have authorized edit on the whole
// workspace with rbac.Authorize, which refuses folder-scoped members. A
// refusal is returned, not audited; the caller rolls tx back and audits
// its failure.
func (s *Service) CreateHostTx(ctx context.Context, tx *sql.Tx, actorID, workspaceID string, in NewHost,
	details map[string]any) (Host, error) {
	h := Host{ID: id.New(), WorkspaceID: workspaceID, FolderID: in.FolderID, Notes: in.Notes, Icon: in.Icon}
	ev := newEvent(ActionHostCreate, actorID, workspaceID, "host:"+h.ID)
	ev.Details["folder"] = auditID(h.FolderID)
	maps.Copy(ev.Details, details)
	if err := createHost(ctx, tx, &h, in.Name, ev.Details); err != nil {
		return Host{}, err
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return Host{}, err
	}
	return h, nil
}

// createHost checks and inserts h with name, recording it in details.
func createHost(ctx context.Context, tx *sql.Tx, h *Host, name string, details map[string]any) error {
	var err error
	if h.Name, err = cleanName(name); err != nil {
		return err
	}
	details["name"] = h.Name
	if !validNotes(h.Notes) {
		return ErrInvalidNotes
	}
	if !validIcon(h.Icon) {
		return ErrInvalidIcon
	}
	if err := workspaceExists(ctx, tx, h.WorkspaceID); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM hosts WHERE workspace_id = ?`,
		h.WorkspaceID).Scan(&count); err != nil {
		return fmt.Errorf("counting hosts: %w", err)
	}
	if count >= MaxHosts {
		return ErrTooManyHosts
	}
	if err := folderExists(ctx, tx, h.WorkspaceID, h.FolderID); err != nil {
		return err
	}
	if err := hostNameFree(ctx, tx, h.WorkspaceID, h.ID, h.Name); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO hosts (id, workspace_id, folder_id, name, notes, icon) VALUES (?, ?, ?, ?, ?, ?)`,
		h.ID, h.WorkspaceID, nullable(h.FolderID), h.Name, h.Notes, h.Icon); err != nil {
		return fmt.Errorf("creating host: %w", err)
	}
	return nil
}

// UpdateHost renames a host or replaces its notes. Notes are not audited
// beyond their length, since they are free text.
func (s *Service) UpdateHost(ctx context.Context, actorID, workspaceID, hostID string, u HostUpdate) (Host, error) {
	var h Host
	ev := newEvent(ActionHostUpdate, actorID, workspaceID, "host:"+auditID(hostID))
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := org.AuthorizeHostEdit(ctx, s.authz, actorID, workspaceID, hostID, ErrNotFound); err != nil {
			return err
		}
		var err error
		if h, _, err = host(ctx, tx, workspaceID, hostID); err != nil {
			return err
		}
		if u.Name != nil {
			name, err := cleanName(*u.Name)
			if err != nil {
				return err
			}
			if err := hostNameFree(ctx, tx, workspaceID, h.ID, name); err != nil {
				return err
			}
			ev.Details["old_name"], ev.Details["name"] = h.Name, name
			h.Name = name
		}
		if u.Notes != nil {
			if !validNotes(*u.Notes) {
				return ErrInvalidNotes
			}
			ev.Details["notes_bytes"] = len(*u.Notes)
			h.Notes = *u.Notes
		}
		if u.Icon != nil {
			if !validIcon(*u.Icon) {
				return ErrInvalidIcon
			}
			ev.Details["icon"] = *u.Icon
			h.Icon = *u.Icon
		}
		if _, err := tx.ExecContext(ctx, `UPDATE hosts SET name = ?, notes = ?, icon = ? WHERE workspace_id = ? AND id = ?`,
			h.Name, h.Notes, h.Icon, workspaceID, h.ID); err != nil {
			return fmt.Errorf("updating host: %w", err)
		}
		return nil
	})
	if err != nil {
		return Host{}, err
	}
	return h, nil
}

// MoveHost moves a host into folderID (empty for outside any folder) in the
// same workspace. The event records which resolved settings change. A move
// that changes which credential profile the host resolves needs
// manage_credentials (T45). The move needs edit on the host's current
// folder and on the destination (the router checks the host), and a move
// that changes the jump host the host resolves needs connect on the new one
// (T10.1 Decision 4, review H1).
func (s *Service) MoveHost(ctx context.Context, actorID, workspaceID, hostID, folderID string) (Host, error) {
	var h Host
	ev := newEvent(ActionHostMove, actorID, workspaceID, "host:"+auditID(hostID))
	ev.Details["folder"] = auditID(folderID)
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		// The destination first: a hidden one answers as a missing one
		// before anything reads it.
		if err := org.AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, folderID, ErrNotFound); err != nil {
			return err
		}
		// Then the host: the bulk routes check none, and a hidden one
		// must answer as a missing one (G12).
		if err := org.AuthorizeHostEdit(ctx, s.authz, actorID, workspaceID, hostID, ErrNotFound); err != nil {
			return err
		}
		var raw string
		var err error
		if h, raw, err = host(ctx, tx, workspaceID, hostID); err != nil {
			return err
		}
		ev.Details["old_folder"] = h.FolderID
		if err := org.AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, h.FolderID, org.ErrFolderPermission); err != nil {
			return err
		}
		if err := folderExists(ctx, tx, workspaceID, folderID); err != nil {
			return err
		}
		// Corrupt overrides must not block a move; the change is then
		// recorded as unknown.
		overrides, beforeErr := storedOverrides(raw)
		var before org.ResolvedSettings
		if beforeErr == nil {
			before, beforeErr = org.ResolveIn(ctx, tx, workspaceID, h.FolderID, overrides)
		}
		if beforeErr != nil && !errors.Is(beforeErr, org.ErrCorruptSettings) {
			return beforeErr
		}
		h.FolderID = folderID
		if _, err := tx.ExecContext(ctx, `UPDATE hosts SET folder_id = ? WHERE workspace_id = ? AND id = ?`,
			nullable(h.FolderID), workspaceID, h.ID); err != nil {
			return fmt.Errorf("moving host: %w", err)
		}
		mc, err := org.InheritedChangesDetails(ctx, tx, workspaceID, h.FolderID, overrides, before, beforeErr, ev.Details)
		if err != nil {
			return err
		}
		if err := org.AuthorizeAssignment(ctx, s.authz, actorID, workspaceID, mc.ProfileKeys, ev.Details); err != nil {
			return err
		}
		return org.AuthorizeJumpHost(ctx, s.authz, actorID, workspaceID, mc.JumpHost)
	})
	if err != nil {
		return Host{}, err
	}
	return h, nil
}

// DeleteHost deletes a host with its endpoints and tags, and the tags no
// other host carries. A host that is the
// jump host of a folder or another host is refused (ErrInUse) until those
// settings change, so that no setting silently loses its jump host.
func (s *Service) DeleteHost(ctx context.Context, actorID, workspaceID, hostID string) error {
	ev := newEvent(ActionHostDelete, actorID, workspaceID, "host:"+auditID(hostID))
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := org.AuthorizeHostEdit(ctx, s.authz, actorID, workspaceID, hostID, ErrNotFound); err != nil {
			return err
		}
		h, _, err := host(ctx, tx, workspaceID, hostID)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["folder"] = h.Name, h.FolderID
		var folders, hosts int
		if err := tx.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM folders WHERE workspace_id = ?1 AND json_extract(settings, '$.jump_host') = ?2),
			(SELECT count(*) FROM hosts WHERE workspace_id = ?1 AND id <> ?2
				AND json_extract(setting_overrides, '$.jump_host') = ?2)`,
			workspaceID, h.ID).Scan(&folders, &hosts); err != nil {
			return fmt.Errorf("checking jump host references: %w", err)
		}
		if folders > 0 || hosts > 0 {
			ev.Details["jump_host_of_folders"], ev.Details["jump_host_of_hosts"] = folders, hosts
			return ErrInUse
		}
		eps, err := endpoints(ctx, tx, workspaceID, h.ID)
		if err != nil {
			return err
		}
		ids := make([]string, 0, len(eps))
		for _, e := range eps {
			ids = append(ids, e.ID)
		}
		ev.Details["endpoints"] = ids
		// Endpoints, their Redfish cache and host tags go with the host
		// (ON DELETE CASCADE).
		if _, err := tx.ExecContext(ctx, `DELETE FROM hosts WHERE workspace_id = ? AND id = ?`,
			workspaceID, h.ID); err != nil {
			return fmt.Errorf("deleting host: %w", err)
		}
		n, err := deleteUnusedTags(ctx, tx, workspaceID)
		ev.Details["tags_deleted"] = n
		return err
	})
}

// SetHostSettings replaces a host's overrides of inherited settings, with
// the same checks as folder settings: referenced credential profiles and
// the jump host must be in the workspace, and a host is never its own jump
// host. The audit event names the changed keys, with values only for IDs
// and the environment. Changing or clearing a profile override needs
// manage_credentials (T45).
func (s *Service) SetHostSettings(ctx context.Context, actorID, workspaceID, hostID string, st org.Settings) error {
	ev := newEvent(ActionHostSettings, actorID, workspaceID, "host:"+auditID(hostID))
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := org.AuthorizeHostEdit(ctx, s.authz, actorID, workspaceID, hostID, ErrNotFound); err != nil {
			return err
		}
		return s.setHostSettings(ctx, tx, actorID, workspaceID, hostID, st, ev.Details)
	})
}

// SetHostSettingsTx is SetHostSettings inside tx (T6.1b): the same checks,
// and its event appended in tx with details added. A refusal is returned,
// not audited.
func (s *Service) SetHostSettingsTx(ctx context.Context, tx *sql.Tx, actorID, workspaceID, hostID string, st org.Settings,
	details map[string]any) error {
	ev := newEvent(ActionHostSettings, actorID, workspaceID, "host:"+auditID(hostID))
	maps.Copy(ev.Details, details)
	if err := s.setHostSettings(ctx, tx, actorID, workspaceID, hostID, st, ev.Details); err != nil {
		return err
	}
	return s.audit.AppendTx(ctx, tx, ev)
}

func (s *Service) setHostSettings(ctx context.Context, tx *sql.Tx, actorID, workspaceID, hostID string, st org.Settings,
	details map[string]any) error {
	if err := st.Validate(); err != nil {
		return err
	}
	h, raw, err := host(ctx, tx, workspaceID, hostID)
	if err != nil {
		return err
	}
	if st.JumpHost != nil && *st.JumpHost == h.ID {
		return &org.SettingError{Key: "jump_host", Err: org.ErrInvalidSettings}
	}
	// Corrupt stored overrides may be replaced, so they can be repaired
	// through the audited API.
	old, err := storedOverrides(raw)
	corrupt := errors.Is(err, org.ErrCorruptSettings)
	if err != nil && !corrupt {
		return err
	}
	named := st.JumpHost
	org.KeepHiddenJumpHost(ctx, s.authz, actorID, workspaceID, old, &st)
	changed, err := org.SettingsChangeDetails(old, corrupt, st, details)
	if err != nil {
		return err
	}
	// Before CheckRefs, so that a refused user learns nothing about the
	// IDs they named (T45).
	if err := org.AuthorizeAssignment(ctx, s.authz, actorID, workspaceID, org.ProfileKeys(changed), details); err != nil {
		return err
	}
	// Before CheckRefs too: a hidden jump host answers as a missing one
	// (T10.1 review H1).
	if err := org.AuthorizeNamedJumpHost(ctx, s.authz, actorID, workspaceID, named, changed, func() (string, error) {
		return org.InheritedJumpHost(ctx, tx, workspaceID, h.FolderID, false)
	}); err != nil {
		return err
	}
	if err := org.CheckRefs(ctx, tx, workspaceID, st); err != nil {
		return err
	}
	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("encoding settings: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET setting_overrides = ? WHERE workspace_id = ? AND id = ?`,
		string(data), workspaceID, h.ID); err != nil {
		return fmt.Errorf("writing settings: %w", err)
	}
	return nil
}

// changeHostSettings changes a host's own settings as they are inside the
// transaction, so that a change made meanwhile is not undone. It checks and
// audits as SetHostSettings does.
func (s *Service) changeHostSettings(ctx context.Context, actorID, workspaceID, hostID string,
	change func(*org.Settings)) error {
	ev := newEvent(ActionHostSettings, actorID, workspaceID, "host:"+auditID(hostID))
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := org.AuthorizeHostEdit(ctx, s.authz, actorID, workspaceID, hostID, ErrNotFound); err != nil {
			return err
		}
		_, raw, err := host(ctx, tx, workspaceID, hostID)
		if err != nil {
			return err
		}
		st, err := storedOverrides(raw)
		if err != nil {
			return err
		}
		// A jump host the caller may not view is not one they name: leave
		// it out, and setHostSettings keeps it.
		if st.JumpHost != nil {
			probe := st
			probe.JumpHost = nil
			org.KeepHiddenJumpHost(ctx, s.authz, actorID, workspaceID, st, &probe)
			if probe.JumpHost != nil {
				st.JumpHost = nil
			}
		}
		change(&st)
		return s.setHostSettings(ctx, tx, actorID, workspaceID, hostID, st, ev.Details)
	})
}

// HostSettings returns a host's own overrides and its resolved settings
// with their sources.
func (s *Service) HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error) {
	// Two reads without a transaction: the store's transactions take the
	// write lock, and a host moved in between only gives a stale answer.
	h, raw, err := host(ctx, s.db, workspaceID, hostID)
	if err != nil {
		return org.Settings{}, org.ResolvedSettings{}, err
	}
	own, err := storedOverrides(raw)
	if err != nil {
		return org.Settings{}, org.ResolvedSettings{}, err
	}
	r, err := org.ResolveIn(ctx, s.db, workspaceID, h.FolderID, own)
	if err != nil {
		return org.Settings{}, org.ResolvedSettings{}, err
	}
	return own, r, nil
}

// Host returns one host with its endpoints, resolved environment and
// effective tags. Inherited values carry their full source.
func (s *Service) Host(ctx context.Context, workspaceID, hostID string) (HostView, []Endpoint, error) {
	// Several reads without a transaction: the store's transactions take
	// the write lock, and a host changed in between only gives a stale
	// answer.
	h, raw, err := host(ctx, s.db, workspaceID, hostID)
	if err != nil {
		return HostView{}, nil, err
	}
	overrides, err := storedOverrides(raw)
	if err != nil {
		return HostView{}, nil, err
	}
	r, err := org.ResolveIn(ctx, s.db, workspaceID, h.FolderID, overrides)
	if err != nil {
		return HostView{}, nil, err
	}
	own, err := ownTags(ctx, s.db, workspaceID, h.ID)
	if err != nil {
		return HostView{}, nil, err
	}
	eps, err := endpoints(ctx, s.db, workspaceID, h.ID)
	if err != nil {
		return HostView{}, nil, err
	}
	return HostView{Host: h, Environment: r.Environment, Tags: HostTags{Own: own, Inherited: r.DefaultTags}}, eps, nil
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// host reads a host of the workspace with its stored overrides.
func host(ctx context.Context, q queryRower, workspaceID, hostID string) (Host, string, error) {
	h := Host{WorkspaceID: workspaceID}
	var raw string
	err := q.QueryRowContext(ctx, `SELECT id, coalesce(folder_id, ''), name, notes, icon, detected_icon, setting_overrides
		FROM hosts WHERE workspace_id = ? AND id = ?`, workspaceID, hostID).
		Scan(&h.ID, &h.FolderID, &h.Name, &h.Notes, &h.Icon, &h.DetectedIcon, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Host{}, "", ErrNotFound
	}
	if err != nil {
		return Host{}, "", fmt.Errorf("reading host: %w", err)
	}
	return h, raw, nil
}

// storedOverrides re-validates host overrides read from the database.
func storedOverrides(raw string) (org.Settings, error) {
	st, err := org.ParseSettings([]byte(raw))
	if err != nil {
		// %v, not %w: corrupt overrides are a server fault, not a refusal.
		return org.Settings{}, fmt.Errorf("%w: %v", org.ErrCorruptSettings, err) //nolint:errorlint // see above
	}
	return st, nil
}

func workspaceExists(ctx context.Context, q queryRower, workspaceID string) error {
	var ok bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM workspaces WHERE id = ?)`,
		workspaceID).Scan(&ok); err != nil {
		return fmt.Errorf("reading workspace: %w", err)
	}
	if !ok {
		return ErrNotFound
	}
	return nil
}

// folderExists checks that folderID, if set, is a folder of the workspace.
func folderExists(ctx context.Context, q queryRower, workspaceID, folderID string) error {
	if folderID == "" {
		return nil
	}
	var ok bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM folders WHERE workspace_id = ? AND id = ?)`,
		workspaceID, folderID).Scan(&ok); err != nil {
		return fmt.Errorf("reading folder: %w", err)
	}
	if !ok {
		return ErrNotFound
	}
	return nil
}

func hostNameFree(ctx context.Context, tx *sql.Tx, workspaceID, hostID, name string) error {
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM hosts
		WHERE workspace_id = ? AND name = ? COLLATE NOCASE AND id <> ?)`,
		workspaceID, name, hostID).Scan(&taken); err != nil {
		return fmt.Errorf("checking host name: %w", err)
	}
	if taken {
		return ErrNameTaken
	}
	return nil
}

// ValidNotes reports whether notes are acceptable host notes.
func ValidNotes(notes string) bool { return validNotes(notes) }

// ValidHostTags reports whether tags are acceptable as a host's own tags.
func ValidHostTags(tags []string) bool { return validHostTags(tags) }
