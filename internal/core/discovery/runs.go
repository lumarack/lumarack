package discovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// Run statuses besides Scan's done, cancelled and timed_out.
const (
	StatusRunning     = "running"
	StatusFailed      = "failed"
	StatusInterrupted = "interrupted"
)

// Run is one scan: its progress and, from Run, its rows.
type Run struct {
	ID, CIDR, Status, CreatedBy    string
	StartedAt, FinishedAt          time.Time
	Total, Scanned, Skipped, Found int
	Rows                           []ResultRow
}

// ResultRow is a result row, marked when its address is already an
// endpoint address of the workspace (read at each request).
type ResultRow struct {
	Row
	InInventory bool `json:"in_inventory"`
}

// liveRun is a running scan's state, in memory (T5.3 Decision 6).
type liveRun struct {
	id, ws, user, cidr string
	started            time.Time
	total, skipped     int
	cancel             context.CancelFunc

	mu       sync.Mutex
	progress Progress
	rows     []Row
}

func (lr *liveRun) view() Run {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	r := Run{ID: lr.id, CIDR: lr.cidr, Status: StatusRunning, CreatedBy: lr.user, StartedAt: lr.started,
		Total: lr.total, Scanned: lr.progress.Scanned, Skipped: lr.skipped, Found: lr.progress.Found}
	for _, row := range lr.rows {
		r.Rows = append(r.Rows, ResultRow{Row: row})
	}
	return r
}

// liveProber fingerprints each answer as it comes, so a running scan
// shows its rows so far.
type liveProber struct {
	Prober
	lr *liveRun
}

func (p liveProber) Probe(ctx context.Context, a netip.Addr, g Gate) (Evidence, error) {
	ev, err := p.Prober.Probe(ctx, a, g)
	if err == nil {
		if row, ok := Fingerprint(a, ev); ok {
			p.lr.mu.Lock()
			p.lr.rows = append(p.lr.rows, row)
			p.lr.mu.Unlock()
		}
	}
	return ev, err
}

// planReason is the audit reason of a Plan error.
func planReason(err error) string {
	switch {
	case errors.Is(err, ErrTooLarge):
		return "too_large"
	case errors.Is(err, ErrOutOfRange):
		return "out_of_range"
	case errors.Is(err, ErrNoRanges):
		return "no_ranges"
	case errors.Is(err, ErrNoAddresses):
		return "no_addresses"
	}
	return "invalid"
}

// Start plans a scan of cidr inside the workspace's allowed ranges and
// runs it in the background, for a user with edit (T5.3 item 10). One scan
// runs per workspace, two per instance, and a user starts at most ten an
// hour. Every attempt is audited as discovery.scan, with the canonical
// CIDR and counts only.
func (s *Service) Start(ctx context.Context, actorID, workspaceID, cidr string) (Run, error) {
	ev := event(ActionScan, actorID, workspaceID, "discovery_run:")
	if p, err := ParseCIDR(cidr); err == nil {
		ev.Details["cidr"] = p.String()
	}
	if reason, err := s.authorize(ctx, actorID, workspaceID, rbac.PermEdit, &ev); err != nil {
		return Run{}, s.refused(ctx, ev, reason, err)
	}
	ranges, err := s.ranges(ctx, workspaceID)
	if err != nil {
		return Run{}, s.record(ctx, ev, "error", err)
	}
	allowed := make([]netip.Prefix, 0, len(ranges))
	for _, r := range ranges {
		allowed = append(allowed, r.CIDR)
	}
	own, err := s.cfg.Own()
	if err != nil {
		// Without the server's addresses, its own services and its
		// subnets' broadcast addresses could not be skipped.
		return Run{}, s.record(ctx, ev, "error", fmt.Errorf("reading the server's addresses: %w", err))
	}
	pl, err := NewPlan(cidr, allowed, own)
	if err != nil {
		return Run{}, s.refused(ctx, ev, planReason(err), err)
	}
	skipped := 0
	for _, n := range pl.Skipped {
		skipped += n
	}
	ev.Details["total"], ev.Details["skipped"] = pl.Total, skipped
	lr := &liveRun{id: id.New(), ws: workspaceID, user: actorID, cidr: pl.Prefix.String(),
		started: s.cfg.Now().UTC(), total: pl.Total, skipped: skipped}
	ev.Target += lr.id
	sctx, cancel := context.WithCancel(s.base)
	lr.cancel = cancel
	if reason, err := s.admit(lr); err != nil {
		cancel()
		return Run{}, s.refused(ctx, ev, reason, err)
	}
	if err := s.insert(ctx, lr, ev); err != nil {
		cancel()
		s.mu.Lock()
		delete(s.live, lr.id)
		s.mu.Unlock()
		s.wg.Done()
		return Run{}, err
	}
	go s.run(sctx, lr, pl)
	return lr.view(), nil
}

// admit takes a scan slot for lr, or returns the refusal.
func (s *Service) admit(lr *liveRun) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "closing", ErrClosing
	}
	for _, o := range s.live {
		if o.ws == lr.ws {
			return "busy", ErrBusy
		}
	}
	if len(s.live) >= instanceScans {
		return "instance_busy", ErrRateLimited
	}
	now := s.cfg.Now()
	for u, ts := range s.starts {
		ts = slices.DeleteFunc(ts, func(t time.Time) bool { return now.Sub(t) >= userWindow })
		if len(ts) == 0 {
			delete(s.starts, u)
		} else {
			s.starts[u] = ts
		}
	}
	if len(s.starts[lr.user]) >= userStarts {
		return "rate_limited", ErrRateLimited
	}
	s.starts[lr.user] = append(s.starts[lr.user], now)
	s.live[lr.id] = lr
	s.wg.Add(1)
	return "", nil
}

// insert writes the running row and the start event in one transaction,
// and applies retention to the workspace.
func (s *Service) insert(ctx context.Context, lr *liveRun, ev audit.Event) error {
	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return s.record(ctx, ev, "error", fmt.Errorf("starting transaction: %w", err))
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_runs (id, workspace_id, cidr, status, created_by,
		started_at, total, skipped) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, lr.id, lr.ws, lr.cidr, StatusRunning, lr.user,
		stamp(lr.started), lr.total, lr.skipped); err != nil {
		_ = tx.Rollback()
		return s.record(ctx, ev, "error", fmt.Errorf("writing run: %w", err))
	}
	if err := s.pruneIn(ctx, tx, lr.ws); err != nil {
		_ = tx.Rollback()
		return s.record(ctx, ev, "error", err)
	}
	ev.Result = "success"
	return s.commit(ctx, tx, ev)
}

// run scans and writes the final row and discovery.scan.end, also when
// the service is closing, before freeing the slot.
func (s *Service) run(ctx context.Context, lr *liveRun, pl Plan) {
	defer s.wg.Done()
	defer lr.cancel()
	res := Scan(ctx, pl, liveProber{Prober: s.cfg.Prober, lr: lr}, s.cfg.Limits, []Gate{s.cfg.Shared},
		func(p Progress) {
			lr.mu.Lock()
			lr.progress = p
			lr.mu.Unlock()
		})
	if err := s.finish(lr, res, s.base.Err() != nil); err != nil {
		s.cfg.Logger.Error("writing discovery run", "run", lr.id, "err", err)
		s.failed(lr)
	}
	s.mu.Lock()
	delete(s.live, lr.id)
	s.mu.Unlock()
}

// finish stores res: at most 1 MiB of rows, else the run fails with none.
func (s *Service) finish(lr *liveRun, res Result, shutdown bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()
	rows := res.Rows
	if rows == nil {
		rows = []Row{}
	}
	body, err := json.Marshal(rows)
	if err != nil || len(body) > maxResults {
		res.Status, res.Found, body = StatusFailed, 0, []byte("[]")
	}
	now := s.cfg.Now().UTC()
	ev := event(ActionScanEnd, lr.user, lr.ws, "discovery_run:"+lr.id)
	ev.Result = "success"
	ev.Details["status"], ev.Details["total"], ev.Details["scanned"], ev.Details["skipped"], ev.Details["found"] =
		res.Status, res.Total, res.Scanned, lr.skipped, res.Found
	ev.Details["duration_ms"] = now.Sub(lr.started).Milliseconds()
	if shutdown {
		ev.Details["reason"] = "shutdown"
	}
	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE discovery_runs SET status = ?, finished_at = ?, scanned = ?, found = ?,
		results = ? WHERE id = ? AND workspace_id = ?`, res.Status, stamp(now), res.Scanned, res.Found, string(body),
		lr.id, lr.ws); err != nil {
		return fmt.Errorf("writing run: %w", err)
	}
	return s.commit(ctx, tx, ev)
}

// failed marks the run failed without rows after its final write failed,
// so it does not read as running until the next start, and records the
// end. Errors are only logged: nothing more can be done.
func (s *Service) failed(lr *liveRun) {
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()
	if _, err := s.cfg.DB.ExecContext(ctx, `UPDATE discovery_runs SET status = ?, finished_at = ?, results = '[]'
		WHERE id = ? AND workspace_id = ?`, StatusFailed, stamp(s.cfg.Now()), lr.id, lr.ws); err != nil {
		s.cfg.Logger.Error("marking discovery run failed", "run", lr.id, "err", err)
	}
	ev := event(ActionScanEnd, lr.user, lr.ws, "discovery_run:"+lr.id)
	ev.Details["status"] = StatusFailed
	if err := s.record(ctx, ev, "error", nil); err != nil {
		s.cfg.Logger.Error("auditing discovery run end", "run", lr.id, "err", err)
	}
}

// Cancel stops a running scan of the workspace, for a user with edit. The
// run ends cancelled with its partial rows. Audited as discovery.cancel.
func (s *Service) Cancel(ctx context.Context, actorID, workspaceID, runID string) error {
	ev := event(ActionCancel, actorID, workspaceID, "discovery_run:")
	if validID(runID) {
		ev.Target += runID
	}
	if reason, err := s.authorize(ctx, actorID, workspaceID, rbac.PermEdit, &ev); err != nil {
		return s.refused(ctx, ev, reason, err)
	}
	s.mu.Lock()
	lr := s.live[runID]
	s.mu.Unlock()
	if lr == nil || lr.ws != workspaceID {
		if _, err := s.stored(ctx, workspaceID, runID, false); err == nil {
			return s.refused(ctx, ev, "not_running", ErrNotRunning)
		}
		return s.refused(ctx, ev, "not_found", ErrNotFound)
	}
	lr.cancel()
	ev.Result = "success"
	return s.record(ctx, ev, "", nil)
}

// Run returns one run of the workspace with its rows, live while it runs,
// for a user with edit. Rows already in inventory are marked.
func (s *Service) Run(ctx context.Context, actorID, workspaceID, runID string) (Run, error) {
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermEdit, workspaceID); err != nil {
		return Run{}, err
	}
	run, err := s.find(ctx, workspaceID, runID)
	if err != nil {
		return Run{}, err
	}
	have, err := s.cfg.Inventory.EndpointAddresses(ctx, workspaceID)
	if err != nil {
		return Run{}, err
	}
	for i := range run.Rows {
		a, err := netip.ParseAddr(run.Rows[i].Address)
		run.Rows[i].InInventory = err == nil && have[a]
	}
	return run, nil
}

// find returns the live or stored run with its rows.
func (s *Service) find(ctx context.Context, workspaceID, runID string) (Run, error) {
	s.mu.Lock()
	lr := s.live[runID]
	s.mu.Unlock()
	if lr != nil && lr.ws == workspaceID {
		return lr.view(), nil
	}
	return s.stored(ctx, workspaceID, runID, true)
}

const runColumns = `id, cidr, status, created_by, started_at, finished_at, total, scanned, skipped, found`

func scanRun(sc interface{ Scan(...any) error }, extra ...any) (Run, error) {
	var r Run
	var started, finished sql.NullString
	err := sc.Scan(append([]any{&r.ID, &r.CIDR, &r.Status, &r.CreatedBy, &started, &finished, &r.Total, &r.Scanned,
		&r.Skipped, &r.Found}, extra...)...)
	r.StartedAt, r.FinishedAt = parseStamp(started), parseStamp(finished)
	return r, err
}

// stored reads a run of the workspace from the database (T12).
func (s *Service) stored(ctx context.Context, workspaceID, runID string, withRows bool) (Run, error) {
	if !validID(runID) {
		return Run{}, ErrNotFound
	}
	var body string
	r, err := scanRun(s.cfg.DB.QueryRowContext(ctx, `SELECT `+runColumns+`, results FROM discovery_runs
		WHERE id = ? AND workspace_id = ?`, runID, workspaceID), &body)
	if errors.Is(err, sql.ErrNoRows) {
		return Run{}, ErrNotFound
	}
	if err != nil {
		return Run{}, fmt.Errorf("reading run: %w", err)
	}
	if withRows {
		var rows []Row
		if err := json.Unmarshal([]byte(body), &rows); err != nil {
			return Run{}, fmt.Errorf("reading run results: %w", err)
		}
		r.Rows = make([]ResultRow, 0, len(rows))
		for _, row := range rows {
			r.Rows = append(r.Rows, ResultRow{Row: row})
		}
	}
	return r, nil
}

// Runs lists the workspace's runs, newest first, without rows, for a user
// with edit.
func (s *Service) Runs(ctx context.Context, actorID, workspaceID string) ([]Run, error) {
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermEdit, workspaceID); err != nil {
		return nil, err
	}
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT `+runColumns+` FROM discovery_runs WHERE workspace_id = ?
		ORDER BY started_at DESC, id DESC LIMIT ?`, workspaceID, keepRuns)
	if err != nil {
		return nil, fmt.Errorf("listing runs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Run{}
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, fmt.Errorf("listing runs: %w", err)
		}
		s.mu.Lock()
		lr := s.live[r.ID]
		s.mu.Unlock()
		if lr != nil && lr.ws == workspaceID {
			r = lr.view()
			r.Rows = nil
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// prune deletes finished runs beyond the newest 20 per workspace or older
// than 30 days (T5.3 Decision 6), in workspaceID, or in every workspace
// for the daily sweep when it is "".
func (s *Service) prune(ctx context.Context, workspaceID string) error {
	return s.pruneIn(ctx, s.cfg.DB, workspaceID)
}

func (s *Service) pruneIn(ctx context.Context, db execer, workspaceID string) error {
	if _, err := db.ExecContext(ctx, `DELETE FROM discovery_runs AS d WHERE d.status != 'running'
		AND (?1 = '' OR d.workspace_id = ?1)
		AND (d.started_at IS NULL OR d.started_at < ?2 OR d.id NOT IN (SELECT r.id FROM discovery_runs r
			WHERE r.workspace_id = d.workspace_id ORDER BY r.started_at DESC, r.id DESC LIMIT ?3))`,
		workspaceID, stamp(s.cfg.Now().Add(-keepFor)), keepRuns); err != nil {
		return fmt.Errorf("pruning runs: %w", err)
	}
	return nil
}
