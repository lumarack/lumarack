package credential

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// MarkUsed records that the workspace's profile, as it was at revision,
// authenticated a connection at the given time (T3.1b). A login that was
// changed meanwhile proved nothing about the present one, so it stays
// unmarked (T160). It writes no audit event: the connection's
// event names the profile. A profile not in the workspace is ErrNotFound.
func (s *Service) MarkUsed(ctx context.Context, workspaceID, profileID string, revision int, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE credential_profiles SET last_used_at = ? WHERE workspace_id = ? AND id = ? AND revision = ?`,
		at.UTC().Format(time.RFC3339Nano), workspaceID, profileID, revision)
	if err != nil {
		return fmt.Errorf("marking profile used: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("marking profile used: %w", err)
	} else if n == 0 {
		_, err := profile(ctx, s.db, workspaceID, profileID)
		return err
	}
	return nil
}

// ProfileNames returns the names of the workspace's profiles among ids. An
// ID with no profile in the workspace is absent from the map.
func (s *Service) ProfileNames(ctx context.Context, workspaceID string, ids ...string) (map[string]string, error) {
	out := make(map[string]string, len(ids))
	for _, id := range ids {
		if _, done := out[id]; done || id == "" {
			continue
		}
		var name string
		err := s.db.QueryRowContext(ctx, `SELECT name FROM credential_profiles WHERE workspace_id = ? AND id = ?`,
			workspaceID, id).Scan(&name)
		if err == nil {
			out[id] = name
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("reading profile name: %w", err)
		}
	}
	return out, nil
}

// MaxUsageItems is how many folders and how many hosts Usage lists.
const MaxUsageItems = 1000

// UsageItem is a folder or host that names a profile.
type UsageItem struct {
	ID   string
	Name string
}

// Usage lists the folders whose settings and the hosts whose overrides
// name a profile directly, by name, at most MaxUsageItems of each, with
// the totals. Hosts that only inherit the profile are not listed.
type Usage struct {
	Folders     []UsageItem
	Hosts       []UsageItem
	FolderTotal int
	HostTotal   int
}

// Usage returns where the workspace's profile is set.
func (s *Service) Usage(ctx context.Context, workspaceID, profileID string) (Usage, error) {
	if _, err := profile(ctx, s.db, workspaceID, profileID); err != nil {
		return Usage{}, err
	}
	var u Usage
	var err error
	u.FolderTotal, u.HostTotal, err = references(ctx, s.db, workspaceID, profileID)
	if err != nil {
		return Usage{}, err
	}
	if u.Folders, err = s.usageItems(ctx, `SELECT id, name FROM folders WHERE workspace_id = ?1 AND
		(json_extract(settings, '$.ssh_credential_profile') = ?2 OR json_extract(settings, '$.bmc_credential_profile') = ?2)
		ORDER BY name COLLATE NOCASE, id LIMIT ?3`, workspaceID, profileID); err != nil {
		return Usage{}, err
	}
	if u.Hosts, err = s.usageItems(ctx, `SELECT id, name FROM hosts WHERE workspace_id = ?1 AND
		(json_extract(setting_overrides, '$.ssh_credential_profile') = ?2 OR json_extract(setting_overrides, '$.bmc_credential_profile') = ?2 OR
		id IN (SELECT host_id FROM remote_endpoints WHERE workspace_id = ?1 AND credential_profile = ?2))
		ORDER BY name COLLATE NOCASE, id LIMIT ?3`, workspaceID, profileID); err != nil {
		return Usage{}, err
	}
	return u, nil
}

func (s *Service) usageItems(ctx context.Context, query, workspaceID, profileID string) ([]UsageItem, error) {
	rows, err := s.db.QueryContext(ctx, query, workspaceID, profileID, MaxUsageItems)
	if err != nil {
		return nil, fmt.Errorf("listing profile usage: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []UsageItem{}
	for rows.Next() {
		var it UsageItem
		if err := rows.Scan(&it.ID, &it.Name); err != nil {
			return nil, fmt.Errorf("listing profile usage: %w", err)
		}
		out = append(out, it)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing profile usage: %w", err)
	}
	return out, nil
}
