package inventory

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Page sizes of the host list.
const (
	// MaxPage is the most hosts one page of the host list holds.
	MaxPage = 1000
	// DefaultPage is the page size when the query sets none.
	DefaultPage = 200
)

// ErrInvalidPage means a host list cursor was not one the list gave, the
// limit is out of range, or both a folder and Unfiled were asked for.
var ErrInvalidPage = errors.New("page cursor or limit is not valid")

// maxCursorBytes bounds a cursor: a name, an ID and the encoding.
const maxCursorBytes = 512

// HostView is a host with its resolved environment and effective tags.
type HostView struct {
	Host
	Environment org.Resolved[string]
	Tags        HostTags
	// Endpoints is how the host can be reached, in the order Host lists
	// them, so that a client opens the right thing without reading each
	// host (only the host lists set it).
	Endpoints []EndpointRef
}

// EndpointRef is what a host list says about an endpoint: no driver and no
// pinned fingerprint.
type EndpointRef struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// HostQuery selects a page of the host list. FolderID limits it to the
// hosts directly in that folder, and Unfiled to the hosts outside any
// folder; at most one of them is set. Cursor is the Next of the previous
// page; Limit is 1 to MaxPage, 0 for DefaultPage.
type HostQuery struct {
	FolderID string
	Unfiled  bool
	Cursor   string
	Limit    int
}

// HostPage is one page of the host list. Next is the cursor of the next
// page, empty on the last one.
type HostPage struct {
	Hosts []HostView
	Next  string
}

// cursor is where a page of hosts starts: after the host with this name
// and ID, in the list's order.
type cursor struct {
	Name string `json:"n"`
	ID   string `json:"i"`
}

func encodeCursor(h Host) string {
	data, _ := json.Marshal(cursor{Name: h.Name, ID: h.ID}) // strings only, cannot fail
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeCursor(v string) (cursor, error) {
	var c cursor
	if len(v) > maxCursorBytes {
		return c, ErrInvalidPage
	}
	data, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || json.Unmarshal(data, &c) != nil || c.ID == "" {
		return c, ErrInvalidPage
	}
	return c, nil
}

// inherited returns the SQL columns of the CTE "tree" for one inherited
// setting: its value as JSON, and the ID of the folder that sets it. A
// folder sets a key when its value is present and not JSON null, as
// org.DecodeSettings reads it. key is a constant of this file.
func inherited(key string) (top, child string) {
	set := `coalesce(json_type(%[1]s.settings, '$.` + key + `'), 'null') <> 'null'`
	val := `%[1]s.settings -> '$.` + key + `'`
	top = fmt.Sprintf(`CASE WHEN `+set+` THEN `+val+` END, CASE WHEN `+set+` THEN %[1]s.id END`, "f")
	child = fmt.Sprintf(`CASE WHEN `+set+` THEN `+val+` ELSE t.`+key+` END, `+
		`CASE WHEN `+set+` THEN %[1]s.id ELSE t.`+key+`_src END`, "f")
	return top, child
}

// hostsQueryParams is how many parameters hostsQuery uses itself: the
// workspace (?1), org.MaxDepth (?2), the folder (?3), the cursor's name and
// ID (?4, ?5), the limit (?6), whether only unfiled hosts are listed (?7),
// whether every host is visible (?8) and otherwise the granted folders as a
// JSON array (?9) (T10.1).
const hostsQueryParams = 9

// hostsQuery lists hosts with their resolved environment and default tags
// from one recursive walk down the workspace's folder tree, bounded by
// org.MaxDepth, and their own tags. Every table filters on the workspace
// (?1). Folders the walk does not reach (a cycle, or deeper than MaxDepth)
// leave their hosts without a tree row, reported as corrupt. extra, if not
// empty, is a further condition on the hosts row h and its folder's tree
// row t, built from constants only (Filter.compile).
//
// The walk also marks each folder visible (T10.1): a granted folder (?9)
// and everything below it, which is rbac.VisibleSet.Covers in SQL. Unless
// every host is visible (?8), only hosts in a visible folder are listed; a
// host in no folder, or in a folder the walk does not reach, is not.
func hostsQuery(extra string) string {
	envTop, envChild := inherited("environment")
	tagsTop, tagsChild := inherited("default_tags")
	if extra != "" {
		extra = " AND " + extra
	}
	return `WITH RECURSIVE tree (id, depth, path, visible, environment, environment_src, default_tags, default_tags_src) AS (
			SELECT f.id, 1, f.name, ` + grantedSQL + `, ` + envTop + `, ` + tagsTop + `
			FROM folders f WHERE f.workspace_id = ?1 AND f.parent_id IS NULL
			UNION ALL
			SELECT f.id, t.depth + 1, t.path || ' / ' || f.name, t.visible OR ` + grantedSQL + `, ` + envChild + `, ` + tagsChild + `
			FROM folders f JOIN tree t ON f.parent_id = t.id
			WHERE f.workspace_id = ?1 AND t.depth < ?2)
		SELECT h.id, coalesce(h.folder_id, ''), h.name, h.icon, h.detected_icon, h.folder_id IS NULL OR t.id IS NOT NULL,
			h.setting_overrides -> '$.environment', t.environment, t.environment_src,
			h.setting_overrides -> '$.default_tags', t.default_tags, t.default_tags_src,
			(SELECT json_group_array(tag) FROM (SELECT g.key || ':' || g.value AS tag FROM host_tags ht
				JOIN tags g ON g.workspace_id = ht.workspace_id AND g.id = ht.tag_id
				WHERE ht.workspace_id = ?1 AND ht.host_id = h.id ORDER BY g.key, g.value)),
			-- endpoints has no workspace_id: h, filtered below, scopes it (T12).
			(SELECT json_group_array(json_object('id', e.id, 'kind', e.kind, 'address', e.address, 'port', e.port))
				FROM (SELECT id, kind, address, port FROM endpoints WHERE host_id = h.id
					UNION ALL SELECT id, kind, address, port FROM remote_endpoints
					WHERE workspace_id = ?1 AND host_id = h.id ORDER BY kind, address, id) e)
		FROM hosts h LEFT JOIN tree t ON t.id = h.folder_id
		WHERE h.workspace_id = ?1 AND (?3 = '' OR h.folder_id = ?3) AND (?7 = 0 OR h.folder_id IS NULL)
			AND (?8 = 1 OR coalesce(t.visible, 0) = 1)
			AND (?4 IS NULL OR h.name > ?4 COLLATE NOCASE OR (h.name = ?4 COLLATE NOCASE AND h.id > ?5))` + extra + `
		ORDER BY h.name COLLATE NOCASE, h.id LIMIT ?6`
}

// grantedSQL is true for a folder row f that the member was granted
// (?9, a JSON array of folder IDs).
const grantedSQL = `f.id IN (SELECT value FROM json_each(?9))`

var hostListQuery = hostsQuery("")

// visibleArgs are hostsQuery's visibility parameters (?8, ?9) for vis.
func visibleArgs(vis rbac.VisibleSet) (all int, roots string) {
	if vis.All() {
		return 1, "[]"
	}
	data, _ := json.Marshal(append([]string{}, vis.Roots()...)) // strings only, cannot fail
	return 0, string(data)
}

// Hosts returns a page of the hosts of vis's workspace that vis shows,
// ordered by name ignoring ASCII case, with their resolved environment and
// effective tags. The sources of inherited values carry the folder ID but
// no path; Host gives the path. The zero VisibleSet lists nothing.
func (s *Service) Hosts(ctx context.Context, vis rbac.VisibleSet, q HostQuery) (HostPage, error) {
	return s.hostPage(ctx, vis, q, hostListQuery, nil)
}

// VisibleHostIDs returns the IDs of every host vis shows in its workspace
// (T10.1b2b). Redfish Statuses filters its cache by it, so the status table
// and the host list share one rule. It pages through Hosts with vis, so a
// listed host is one the same visible set would list.
func (s *Service) VisibleHostIDs(ctx context.Context, vis rbac.VisibleSet) (map[string]bool, error) {
	ids := map[string]bool{}
	q := HostQuery{Limit: MaxPage}
	for {
		page, err := s.Hosts(ctx, vis, q)
		if err != nil {
			return nil, err
		}
		for _, h := range page.Hosts {
			ids[h.ID] = true
		}
		if page.Next == "" {
			return ids, nil
		}
		q.Cursor = page.Next
	}
}

// hostPage runs query, a hostsQuery, for one page of q in vis's workspace,
// limited to the hosts vis shows; extra are the arguments of its further
// condition, numbered after hostsQueryParams.
func (s *Service) hostPage(ctx context.Context, vis rbac.VisibleSet, q HostQuery, query string, extra []any) (HostPage, error) {
	workspaceID := vis.WorkspaceID()
	if q.Limit == 0 {
		q.Limit = DefaultPage
	}
	if q.Limit < 0 || q.Limit > MaxPage || (q.Unfiled && q.FolderID != "") {
		return HostPage{}, ErrInvalidPage
	}
	var after any
	var afterID string
	if q.Cursor != "" {
		c, err := decodeCursor(q.Cursor)
		if err != nil {
			return HostPage{}, err
		}
		after, afterID = c.Name, c.ID
	}
	// One more than the page, to know whether a next page exists.
	all, roots := visibleArgs(vis)
	args := append([]any{workspaceID, org.MaxDepth, q.FolderID, after, afterID, q.Limit + 1, q.Unfiled, all, roots}, extra...)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return HostPage{}, fmt.Errorf("listing hosts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	page := HostPage{Hosts: []HostView{}}
	for rows.Next() {
		v, err := scanHostView(rows, workspaceID)
		if err != nil {
			return HostPage{}, err
		}
		page.Hosts = append(page.Hosts, v)
	}
	if err := rows.Err(); err != nil {
		return HostPage{}, fmt.Errorf("listing hosts: %w", err)
	}
	if len(page.Hosts) > q.Limit {
		page.Hosts = page.Hosts[:q.Limit]
		page.Next = encodeCursor(page.Hosts[q.Limit-1].Host)
	}
	return page, nil
}

func scanHostView(rows *sql.Rows, workspaceID string) (HostView, error) {
	v := HostView{Host: Host{WorkspaceID: workspaceID}}
	var inTree bool
	var hostEnv, treeEnv, envSrc, hostTags, treeTags, tagsSrc sql.NullString
	var own, eps string
	if err := rows.Scan(&v.ID, &v.FolderID, &v.Name, &v.Icon, &v.DetectedIcon, &inTree, &hostEnv, &treeEnv, &envSrc,
		&hostTags, &treeTags, &tagsSrc, &own, &eps); err != nil {
		return HostView{}, fmt.Errorf("listing hosts: %w", err)
	}
	if !inTree {
		return HostView{}, org.ErrCorrupt
	}
	var err error
	if v.Environment, err = resolvedValue[string](hostEnv, treeEnv, envSrc, func(e string) bool {
		return slices.Contains(org.Environments, e)
	}); err != nil {
		return HostView{}, err
	}
	if v.Tags.Inherited, err = resolvedValue[[]string](hostTags, treeTags, tagsSrc, func(tags []string) bool {
		return org.Settings{DefaultTags: &tags}.Validate() == nil
	}); err != nil {
		return HostView{}, err
	}
	if err := json.Unmarshal([]byte(own), &v.Tags.Own); err != nil {
		return HostView{}, fmt.Errorf("listing hosts: %w", err)
	}
	if err := json.Unmarshal([]byte(eps), &v.Endpoints); err != nil {
		return HostView{}, fmt.Errorf("listing hosts: %w", err)
	}
	return v, nil
}

// resolvedValue resolves one setting from the host's override and the
// nearest folder's value, both JSON as stored (NULL or "null" when not
// set), and re-validates the value read with valid.
func resolvedValue[T any](host, folder, folderID sql.NullString, valid func(T) bool) (org.Resolved[T], error) {
	raw, src := host, org.Source{Kind: org.SourceHost}
	if !raw.Valid || raw.String == "null" {
		raw, src = folder, org.Source{Kind: org.SourceFolder, FolderID: folderID.String}
	}
	if !raw.Valid || raw.String == "null" {
		return org.Resolved[T]{Source: org.Source{Kind: org.SourceDefault}}, nil
	}
	var v T
	if err := json.Unmarshal([]byte(raw.String), &v); err != nil || !valid(v) {
		return org.Resolved[T]{}, org.ErrCorruptSettings
	}
	return org.Resolved[T]{Value: &v, Source: src}, nil
}
