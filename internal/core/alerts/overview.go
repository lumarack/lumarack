package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/redfish"
)

// HostRow is a host on the overview of all hosts (R0.17, T206).
type HostRow struct {
	ID, Name, FolderID, Environment string
	// EndpointID is its first SSH endpoint, or "".
	EndpointID string
	// Chosen: it is checked for alerts. Checked is when it last was, and Seen
	// when that last worked.
	Chosen        bool
	Checked, Seen time.Time
	// Stale: the last check that worked is too old to say anything about now.
	Stale bool
	// Reason is a constant word for why it could not be checked, or "".
	Reason   string
	Findings map[Kind]Finding
	Problems []Problem
	// Hardware is the worst state its BMCs gave, "" without any, and
	// HardwareAt when.
	Hardware      string
	HardwareAt    time.Time
	HardwareStale bool
}

// Problem is an open or past problem of a host.
type Problem struct {
	Kind    Kind
	Detail  string
	Started time.Time
	Ended   time.Time
	// HostID and HostName are set in the history.
	HostID, HostName string
	EndReason        string
}

// Overview is every host the caller may see, with what is known about it.
type Overview struct {
	Hosts []HostRow
	// Enabled and the rest are the workspace's alerts.
	Enabled      bool
	PausedReason string
	PausedSince  time.Time
	LastRound    time.Time
	// More: the workspace has more hosts than one page takes.
	More bool
	Now  time.Time
}

// maxOverview bounds the hosts of one overview.
const maxOverview = 5000

// Overview reads what is known: nothing is asked of a host for it. It lists
// what vis shows. What exactly is wrong, which can name a service or a disk, is
// for those who may see the server tools of the host.
func (s *Service) Overview(ctx context.Context, actorID, ws string, vis rbac.VisibleSet) (Overview, error) {
	o := Overview{Hosts: []HostRow{}, Now: s.cfg.Now()}
	st, err := settings(ctx, s.cfg.DB, ws)
	if err != nil {
		return o, err
	}
	o.Enabled, o.PausedReason, o.PausedSince, o.LastRound = st.Enabled, st.PausedReason, st.PausedSince, st.LastRound
	if o.Enabled && o.PausedReason == "" && !st.LastRound.IsZero() && o.Now.Sub(st.LastRound) > longGap {
		o.PausedReason, o.PausedSince = PausedStopped, st.LastRound
	}
	chosen, err := s.chosen(ctx, ws)
	if err != nil {
		return o, err
	}
	at := map[string]bool{}
	for _, h := range chosen[:min(len(chosen), MaxHosts)] {
		at[h.id] = true
	}
	checks, err := s.checks(ctx, ws)
	if err != nil {
		return o, err
	}
	problems, err := s.problems(ctx, ws, true, 20*MaxHosts)
	if err != nil {
		return o, err
	}
	open := map[string][]Problem{}
	for _, p := range problems {
		open[p.HostID] = append(open[p.HostID], p)
	}
	bmcs := map[string][]redfish.Row{}
	if s.cfg.BMCs != nil {
		rows, err := s.cfg.BMCs.Statuses(ctx, ws, vis)
		if err != nil {
			return o, fmt.Errorf("reading the hardware states: %w", err)
		}
		for _, r := range rows {
			bmcs[r.HostID] = append(bmcs[r.HostID], r)
		}
	}
	all := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermViewServerTools, ws) == nil
	q := inventory.HostQuery{Limit: inventory.MaxPage}
	for {
		page, err := s.cfg.Inventory.Hosts(ctx, vis, q)
		if err != nil {
			return o, fmt.Errorf("listing hosts: %w", err)
		}
		for _, h := range page.Hosts {
			if len(o.Hosts) == maxOverview {
				o.More = true
				return o, nil
			}
			r := HostRow{ID: h.ID, Name: h.Name, FolderID: h.FolderID, Chosen: at[h.ID], Findings: map[Kind]Finding{}, Problems: []Problem{}}
			if h.Environment.Value != nil {
				r.Environment = *h.Environment.Value
			}
			for _, e := range h.Endpoints {
				if e.Kind == "ssh" {
					r.EndpointID = e.ID
					break
				}
			}
			if c, ok := checks[h.ID]; ok && r.Chosen {
				r.Checked, r.Seen, r.Reason, r.Findings = c.checked, c.seen, c.reason, c.findings
				r.Problems = append(r.Problems, open[h.ID]...)
				// While nothing is checked, an old "fine" is no news.
				r.Stale = c.seen.IsZero() || o.Now.Sub(c.seen) > longGap || !st.Enabled || o.PausedReason != ""
			}
			if !all && (vis.All() || rbac.CheckHost(ctx, s.cfg.Authz, actorID, rbac.PermViewServerTools, ws, h.ID) != nil) {
				r.hide()
			}
			r.hardware(bmcs[h.ID])
			o.Hosts = append(o.Hosts, r)
		}
		if page.Next == "" {
			return o, nil
		}
		q.Cursor = page.Next
	}
}

// hide takes the details away and leaves which alert it is.
func (r *HostRow) hide() {
	findings := make(map[Kind]Finding, len(r.Findings))
	for k, f := range r.Findings {
		f.Detail = ""
		findings[k] = f
	}
	r.Findings = findings
	for i := range r.Problems {
		r.Problems[i].Detail = ""
	}
}

func (r *HostRow) hardware(rows []redfish.Row) {
	rank := map[string]int{"OK": 1, "Unknown": 2, "": 2, "Warning": 3, "Critical": 4}
	for _, x := range rows {
		h := x.Health
		if x.CollectedAt.IsZero() {
			h = "Unknown"
		}
		if r.Hardware == "" || rank[h] > rank[r.Hardware] {
			r.Hardware, r.HardwareAt, r.HardwareStale = h, x.CollectedAt, x.Stale
			if h == "" {
				r.Hardware = "Unknown"
			}
		}
	}
}

type checkRow struct {
	checked, seen time.Time
	reason        string
	findings      map[Kind]Finding
}

func (s *Service) checks(ctx context.Context, ws string) (map[string]checkRow, error) {
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT host_id, coalesce(checked_at, ''), coalesce(ok_at, ''), reason, results FROM alert_hosts WHERE workspace_id = ?`, ws)
	if err != nil {
		return nil, fmt.Errorf("reading the checks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]checkRow{}
	for rows.Next() {
		var id, checked, seen, results string
		c := checkRow{findings: map[Kind]Finding{}}
		if err := rows.Scan(&id, &checked, &seen, &c.reason, &results); err != nil {
			return nil, fmt.Errorf("reading the checks: %w", err)
		}
		if err := json.Unmarshal([]byte(results), &c.findings); err != nil {
			return nil, fmt.Errorf("reading the checks: %w", err)
		}
		c.checked, c.seen = when(checked), when(seen)
		out[id] = c
	}
	return out, rows.Err()
}

func (s *Service) problems(ctx context.Context, ws string, open bool, limit int) ([]Problem, error) {
	where := ""
	if open {
		where = " AND p.ended_at IS NULL"
	}
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT p.host_id, h.name, p.kind, p.detail, p.started_at, coalesce(p.ended_at, ''), p.end_reason FROM alert_problems p
		JOIN hosts h ON h.id = p.host_id AND h.workspace_id = p.workspace_id WHERE p.workspace_id = ?`+where+` ORDER BY p.started_at DESC, p.id LIMIT ?`, ws, limit)
	if err != nil {
		return nil, fmt.Errorf("listing problems: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Problem{}
	for rows.Next() {
		var p Problem
		var from, to string
		if err := rows.Scan(&p.HostID, &p.HostName, &p.Kind, &p.Detail, &from, &to, &p.EndReason); err != nil {
			return nil, fmt.Errorf("listing problems: %w", err)
		}
		p.Started, p.Ended = when(from), when(to)
		out = append(out, p)
	}
	return out, rows.Err()
}

// maxHistory bounds the past problems on the alerts page.
const maxHistory = 200

// History lists the last problems, open ones included, for workspace admins.
func (s *Service) History(ctx context.Context, actorID, ws string) ([]Problem, error) {
	if err := s.mayManage(ctx, actorID, ws); err != nil {
		return nil, err
	}
	return s.problems(ctx, ws, false, maxHistory)
}
