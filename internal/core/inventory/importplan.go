package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// ErrInvalidPlan means an import plan refers to a folder or host it does
// not create first. The planner never builds one; it is a server fault.
var ErrInvalidPlan = errors.New("import plan is not consistent")

// ImportRef names a folder or host of an import: one the plan creates, by
// its 1-based position in ImportPlan.Folders or Hosts (New), or an
// existing one by ID. The zero value is none.
type ImportRef struct {
	ID  string
	New int
}

// ImportFolder is a folder an import creates, under Parent (none for the
// import's top level when the target is the workspace root). Settings, if
// set, are its own settings; JumpHost then replaces their jump host.
type ImportFolder struct {
	Parent   ImportRef
	Name     string
	Settings *org.Settings
	JumpHost ImportRef
}

// ImportHost is a host an import creates. Settings are its overrides
// without a jump host; JumpHost sets that. An import never sets a
// credential profile: the planner leaves those fields nil.
type ImportHost struct {
	Folder    ImportRef
	Name      string
	Notes     string
	Tags      []string
	Endpoints []NewEndpoint
	Settings  org.Settings
	JumpHost  ImportRef
}

// ImportPlan is an all-or-nothing import (T6.1b): folders first, parents
// before children, then hosts, then the settings that may name a host of
// the plan as jump host. ImportID is recorded in every object's event.
type ImportPlan struct {
	ImportID string
	Folders  []ImportFolder
	Hosts    []ImportHost
}

// ApplyImport writes p in one transaction with every object's event and,
// last, done. Edit is authorized inside the transaction. Any refusal
// rolls everything back and is returned unaudited: the caller writes the
// import's failure event.
func (s *Service) ApplyImport(ctx context.Context, actorID, workspaceID string, p ImportPlan, done audit.Event) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.authz.Authorize(ctx, actorID, rbac.PermEdit, workspaceID); err != nil {
		return err
	}
	details := map[string]any{"via": "import", "import": auditID(p.ImportID)}
	folders := make([]string, 0, len(p.Folders))
	ref := func(r ImportRef, ids []string) (string, error) {
		if r.New == 0 {
			return r.ID, nil
		}
		if r.New < 0 || r.New > len(ids) {
			return "", ErrInvalidPlan
		}
		return ids[r.New-1], nil
	}
	for _, f := range p.Folders {
		parent, err := ref(f.Parent, folders)
		if err != nil {
			return err
		}
		nf, err := org.CreateFolderTx(ctx, tx, s.audit, actorID, workspaceID, org.NewFolder{ParentID: parent, Name: f.Name}, details)
		if err != nil {
			return err
		}
		folders = append(folders, nf.ID)
	}
	hosts := make([]string, 0, len(p.Hosts))
	for _, h := range p.Hosts {
		folder, err := ref(h.Folder, folders)
		if err != nil {
			return err
		}
		nh, err := s.CreateHostTx(ctx, tx, actorID, workspaceID, NewHost{FolderID: folder, Name: h.Name, Notes: h.Notes}, details)
		if err != nil {
			return err
		}
		for _, e := range h.Endpoints {
			if _, err := s.CreateEndpointTx(ctx, tx, actorID, workspaceID, nh.ID, e, details); err != nil {
				return err
			}
		}
		if len(h.Tags) > 0 {
			if _, err := s.SetHostTagsTx(ctx, tx, actorID, workspaceID, nh.ID, h.Tags, details); err != nil {
				return err
			}
		}
		hosts = append(hosts, nh.ID)
	}
	for i, h := range p.Hosts {
		jump, err := ref(h.JumpHost, hosts)
		if err != nil {
			return err
		}
		st := h.Settings
		if jump != "" {
			st.JumpHost = &jump
		}
		if st == (org.Settings{}) {
			continue
		}
		if err := s.SetHostSettingsTx(ctx, tx, actorID, workspaceID, hosts[i], st, details); err != nil {
			return err
		}
	}
	for i, f := range p.Folders {
		if f.Settings == nil {
			continue
		}
		jump, err := ref(f.JumpHost, hosts)
		if err != nil {
			return err
		}
		st := *f.Settings
		if jump != "" {
			st.JumpHost = &jump
		}
		if err := org.SetFolderSettingsTx(ctx, tx, s.audit, s.authz, actorID, workspaceID, folders[i], st, details); err != nil {
			return err
		}
	}
	if err := s.audit.AppendTx(ctx, tx, done); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// HostRecord is a host as an export carries it: its own overrides, own
// tags in key, value order, and endpoints without IDs or pins.
type HostRecord struct {
	Host
	Overrides org.Settings
	Tags      []string
	Endpoints []NewEndpoint
}

// HostRecords returns a page of the workspace's hosts as records, ordered
// by name ignoring ASCII case. after is the Next of the previous page;
// limit is 1 to MaxPage. Corrupt stored overrides fail the read.
func (s *Service) HostRecords(ctx context.Context, workspaceID, after string, limit int) ([]HostRecord, string, error) {
	if limit < 1 || limit > MaxPage {
		return nil, "", ErrInvalidPage
	}
	var c cursor
	var name any
	if after != "" {
		var err error
		if c, err = decodeCursor(after); err != nil {
			return nil, "", err
		}
		name = c.Name
	}
	rows, err := s.db.QueryContext(ctx, `SELECT h.id, coalesce(h.folder_id, ''), h.name, h.notes, h.setting_overrides,
			(SELECT json_group_array(tag) FROM (SELECT g.key || ':' || g.value AS tag FROM host_tags ht
				JOIN tags g ON g.workspace_id = ht.workspace_id AND g.id = ht.tag_id
				WHERE ht.workspace_id = ?1 AND ht.host_id = h.id ORDER BY g.key, g.value)),
			(SELECT json_group_array(json_array(kind, address, port, driver, via, username, domain))
				FROM (SELECT kind, address, port, driver, '' AS via, '' AS username, '' AS domain
				FROM endpoints WHERE host_id = h.id
				UNION ALL SELECT kind, address, port, '', via, username, domain FROM remote_endpoints
				WHERE workspace_id = ?1 AND host_id = h.id ORDER BY kind, address, port, driver))
		FROM hosts h WHERE h.workspace_id = ?1
			AND (?2 IS NULL OR h.name > ?2 COLLATE NOCASE OR (h.name = ?2 COLLATE NOCASE AND h.id > ?3))
		ORDER BY h.name COLLATE NOCASE, h.id LIMIT ?4`, workspaceID, name, c.ID, limit+1)
	if err != nil {
		return nil, "", fmt.Errorf("listing hosts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []HostRecord{}
	for rows.Next() {
		r := HostRecord{Host: Host{WorkspaceID: workspaceID}}
		var raw, tags, eps string
		if err := rows.Scan(&r.ID, &r.FolderID, &r.Name, &r.Notes, &raw, &tags, &eps); err != nil {
			return nil, "", fmt.Errorf("listing hosts: %w", err)
		}
		if r.Overrides, err = storedOverrides(raw); err != nil {
			return nil, "", err
		}
		if err := json.Unmarshal([]byte(tags), &r.Tags); err != nil {
			return nil, "", fmt.Errorf("reading host tags: %w", err)
		}
		var list [][7]any
		if err := json.Unmarshal([]byte(eps), &list); err != nil {
			return nil, "", fmt.Errorf("reading endpoints: %w", err)
		}
		for _, e := range list {
			kind, _ := e[0].(string)
			addr, _ := e[1].(string)
			port, _ := e[2].(float64)
			driver, _ := e[3].(string)
			via, _ := e[4].(string)
			user, _ := e[5].(string)
			domain, _ := e[6].(string)
			r.Endpoints = append(r.Endpoints, NewEndpoint{Kind: kind, Address: addr, Port: int(port), Driver: driver,
				Remote: Remote{Via: via, Username: user, Domain: domain}})
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("listing hosts: %w", err)
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = encodeCursor(out[limit-1].Host)
	}
	return out, next, nil
}
