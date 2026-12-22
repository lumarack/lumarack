package inventory

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// Bounds on tags.
const (
	// MaxHostTags is how many tags of its own one host may have.
	MaxHostTags = 64
	// MaxTags is how many distinct tags one workspace may hold.
	MaxTags = 10000
)

// Errors for refused tag changes. Each is audited as a failure.
var (
	ErrInvalidTags = errors.New("tags must be at most 64 distinct key:value tags")
	ErrTooManyTags = errors.New("the workspace already holds the maximum number of tags")
)

// ActionHostTags is the audit action for replacing a host's tags.
const ActionHostTags = "host.tags"

// Tag is a tag of the workspace with the number of hosts that carry it as
// their own tag.
type Tag struct {
	Key   string
	Value string
	Hosts int
}

// HostTags are a host's effective tags: its own tags, and the resolved
// default_tags of its overrides or nearest folder with their source.
type HostTags struct {
	Own       []string
	Inherited org.Resolved[[]string]
}

// compareTags orders "key:value" tags by key, then value, as SQL's
// ORDER BY key, value does.
func compareTags(a, b string) int {
	ak, av, _ := strings.Cut(a, ":")
	bk, bv, _ := strings.Cut(b, ":")
	return cmp.Or(strings.Compare(ak, bk), strings.Compare(av, bv))
}

// validHostTags checks a host's own tags with the rules of default_tags:
// at most MaxHostTags, each a valid key:value tag, no duplicates.
func validHostTags(tags []string) bool {
	if len(tags) > MaxHostTags {
		return false
	}
	seen := make(map[string]bool, len(tags))
	for _, t := range tags {
		if !org.ValidTag(t) || seen[t] {
			return false
		}
		seen[t] = true
	}
	return true
}

// SetHostTags replaces a host's own tags. Tags are created on demand and a
// tag no host carries any more is deleted in the same transaction. The
// event lists the added and removed tags. It returns the host's tags in
// key, value order.
func (s *Service) SetHostTags(ctx context.Context, actorID, workspaceID, hostID string, tags []string) ([]string, error) {
	var own []string
	ev := newEvent(ActionHostTags, actorID, workspaceID, "host:"+auditID(hostID))
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := org.AuthorizeHostEdit(ctx, s.authz, actorID, workspaceID, hostID, ErrNotFound); err != nil {
			return err
		}
		var err error
		own, err = setHostTags(ctx, tx, workspaceID, hostID, tags, ev.Details)
		return err
	})
	if err != nil {
		return nil, err
	}
	return own, nil
}

// changeHostTags changes a host's own tags as they are inside the
// transaction, so that a tag added meanwhile is not lost. It checks and
// audits as SetHostTags does.
func (s *Service) changeHostTags(ctx context.Context, actorID, workspaceID, hostID string,
	change func([]string) []string) error {
	ev := newEvent(ActionHostTags, actorID, workspaceID, "host:"+auditID(hostID))
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := org.AuthorizeHostEdit(ctx, s.authz, actorID, workspaceID, hostID, ErrNotFound); err != nil {
			return err
		}
		tags, err := ownTags(ctx, tx, workspaceID, hostID)
		if err != nil {
			return err
		}
		_, err = setHostTags(ctx, tx, workspaceID, hostID, change(tags), ev.Details)
		return err
	})
}

// SetHostTagsTx is SetHostTags inside tx (T6.1b): the same checks, and its
// event appended in tx with details added. A refusal is returned, not
// audited.
func (s *Service) SetHostTagsTx(ctx context.Context, tx *sql.Tx, actorID, workspaceID, hostID string, tags []string,
	details map[string]any) ([]string, error) {
	ev := newEvent(ActionHostTags, actorID, workspaceID, "host:"+auditID(hostID))
	maps.Copy(ev.Details, details)
	own, err := setHostTags(ctx, tx, workspaceID, hostID, tags, ev.Details)
	if err != nil {
		return nil, err
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return nil, err
	}
	return own, nil
}

func setHostTags(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, tags []string, details map[string]any) ([]string, error) {
	if !validHostTags(tags) {
		return nil, ErrInvalidTags
	}
	h, _, err := host(ctx, tx, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	current, err := ownTags(ctx, tx, workspaceID, h.ID)
	if err != nil {
		return nil, err
	}
	added := []string{}
	for _, t := range tags {
		if !slices.Contains(current, t) {
			added = append(added, t)
		}
	}
	removed := []string{}
	for _, t := range current {
		if !slices.Contains(tags, t) {
			removed = append(removed, t)
		}
	}
	slices.SortFunc(added, compareTags)
	tagChangeDetails(details, added, removed)
	for _, t := range removed {
		key, value, _ := strings.Cut(t, ":")
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_tags WHERE workspace_id = ?1 AND host_id = ?2
			AND tag_id = (SELECT id FROM tags WHERE workspace_id = ?1 AND key = ?3 AND value = ?4)`,
			workspaceID, h.ID, key, value); err != nil {
			return nil, fmt.Errorf("removing tag: %w", err)
		}
	}
	if err := addTags(ctx, tx, workspaceID, h.ID, added); err != nil {
		return nil, err
	}
	if _, err := deleteUnusedTags(ctx, tx, workspaceID); err != nil {
		return nil, err
	}
	own := append([]string{}, tags...)
	slices.SortFunc(own, compareTags)
	return own, nil
}

// maxTagDetailsBytes bounds the tags listed in a host.tags event, as JSON,
// below the audit log's limit on details.
const maxTagDetailsBytes = 3 << 10

// tagChangeDetails records the counts of added and removed tags and lists
// them while their JSON fits in maxTagDetailsBytes; "truncated" says that
// the lists were cut.
func tagChangeDetails(details map[string]any, added, removed []string) {
	details["added_count"], details["removed_count"] = len(added), len(removed)
	budget := maxTagDetailsBytes
	take := func(tags []string) []string {
		out := []string{}
		for _, t := range tags {
			data, _ := json.Marshal(t) // a string, cannot fail
			if len(data)+1 > budget {
				details["truncated"] = true
				break
			}
			budget -= len(data) + 1
			out = append(out, t)
		}
		return out
	}
	details["added"] = take(added)
	details["removed"] = take(removed)
}

// addTags gives a host the tags in added, creating the tags the workspace
// does not hold yet within MaxTags.
func addTags(ctx context.Context, tx *sql.Tx, workspaceID, hostID string, added []string) error {
	if len(added) == 0 {
		return nil
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM tags WHERE workspace_id = ?`,
		workspaceID).Scan(&count); err != nil {
		return fmt.Errorf("counting tags: %w", err)
	}
	for _, t := range added {
		key, value, _ := strings.Cut(t, ":")
		var tagID string
		err := tx.QueryRowContext(ctx, `SELECT id FROM tags WHERE workspace_id = ? AND key = ? AND value = ?`,
			workspaceID, key, value).Scan(&tagID)
		if errors.Is(err, sql.ErrNoRows) {
			if count >= MaxTags {
				return ErrTooManyTags
			}
			tagID = id.New()
			if _, err := tx.ExecContext(ctx, `INSERT INTO tags (id, workspace_id, key, value) VALUES (?, ?, ?, ?)`,
				tagID, workspaceID, key, value); err != nil {
				return fmt.Errorf("creating tag: %w", err)
			}
			count++
		} else if err != nil {
			return fmt.Errorf("reading tag: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO host_tags (workspace_id, host_id, tag_id) VALUES (?, ?, ?)`,
			workspaceID, hostID, tagID); err != nil {
			return fmt.Errorf("adding tag: %w", err)
		}
	}
	return nil
}

// deleteUnusedTags deletes the workspace's tags that no host carries, so
// that tags never block a workspace delete. It returns how many it deleted.
func deleteUnusedTags(ctx context.Context, tx *sql.Tx, workspaceID string) (int64, error) {
	res, err := tx.ExecContext(ctx, `DELETE FROM tags WHERE workspace_id = ?1 AND NOT EXISTS
		(SELECT 1 FROM host_tags WHERE workspace_id = ?1 AND tag_id = tags.id)`, workspaceID)
	if err != nil {
		return 0, fmt.Errorf("deleting unused tags: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("deleting unused tags: %w", err)
	}
	return n, nil
}

// ownTags returns a host's own tags in key, value order.
func ownTags(ctx context.Context, q org.Querier, workspaceID, hostID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT t.key || ':' || t.value FROM host_tags ht
		JOIN tags t ON t.workspace_id = ht.workspace_id AND t.id = ht.tag_id
		WHERE ht.workspace_id = ? AND ht.host_id = ? ORDER BY t.key, t.value`, workspaceID, hostID)
	if err != nil {
		return nil, fmt.Errorf("reading host tags: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, fmt.Errorf("reading host tags: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading host tags: %w", err)
	}
	return out, nil
}

// tagsQuery lists the tags of a workspace (?1) with the number of hosts
// that carry each as their own tag, at most ?2. Unless every host is
// visible (?3), only hosts in a visible folder count, and a tag no visible
// host carries is left out (T10.1). The visible folders are hostsQuery's,
// by the same walk: down from the top-level folders, at most org.MaxDepth
// (?5) levels, a folder visible when it is granted (?4, a JSON array) or
// its parent is visible.
const tagsQuery = `WITH RECURSIVE tree (id, depth, visible) AS (
		SELECT f.id, 1, f.id IN (SELECT value FROM json_each(?4))
		FROM folders f WHERE f.workspace_id = ?1 AND f.parent_id IS NULL
		UNION ALL
		SELECT f.id, t.depth + 1, t.visible OR f.id IN (SELECT value FROM json_each(?4))
		FROM folders f JOIN tree t ON f.parent_id = t.id
		WHERE f.workspace_id = ?1 AND t.depth < ?5)
	SELECT t.key, t.value, count(h.id) FROM tags t
	LEFT JOIN host_tags ht ON ht.workspace_id = t.workspace_id AND ht.tag_id = t.id
	LEFT JOIN hosts h ON h.workspace_id = ht.workspace_id AND h.id = ht.host_id
		AND (?3 = 1 OR h.folder_id IN (SELECT id FROM tree WHERE visible))
	WHERE t.workspace_id = ?1 GROUP BY t.id HAVING ?3 = 1 OR count(h.id) > 0
	ORDER BY t.key, t.value LIMIT ?2`

// Tags returns the tags of vis's workspace in key, value order with the
// number of hosts that carry each as their own tag. Inherited default tags
// are folder settings, not tags of the workspace, and are not counted. For
// a member who sees part of the workspace, only the hosts vis shows count,
// and only tags one of them carries are listed. The zero VisibleSet lists
// nothing.
func (s *Service) Tags(ctx context.Context, vis rbac.VisibleSet) ([]Tag, error) {
	all, roots := visibleArgs(vis)
	rows, err := s.db.QueryContext(ctx, tagsQuery, vis.WorkspaceID(), MaxTags, all, roots, org.MaxDepth)
	if err != nil {
		return nil, fmt.Errorf("listing tags: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Tag{}
	for rows.Next() {
		var t Tag
		if err := rows.Scan(&t.Key, &t.Value, &t.Hosts); err != nil {
			return nil, fmt.Errorf("listing tags: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing tags: %w", err)
	}
	return out, nil
}
