package discovery

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

// roles is a fake Authorizer: "user/ws" → role. admin holds edit and
// manage_workspace, operator edit only, viewer neither.
type roles map[string]string

func (r roles) Authorize(_ context.Context, user string, perm rbac.Permission, ws string) error {
	role, ok := r[user+"/"+ws]
	switch {
	case !ok:
		return rbac.ErrNotMember
	case role == "admin", role == "operator" && perm == rbac.PermEdit:
		return nil
	}
	return rbac.ErrForbidden
}

// tableProber answers from a fixed table; with block set, each probe waits
// on it or on its context.
type tableProber struct {
	block chan struct{}
}

const sshBanner = "SSH-2.0-OpenSSH_9.6 secret-banner"

func (p *tableProber) Probe(ctx context.Context, a netip.Addr, _ Gate) (Evidence, error) {
	if p.block != nil {
		select {
		case <-p.block:
		case <-ctx.Done():
			return Evidence{}, ctx.Err()
		}
	}
	switch a.As4()[3] {
	case 10:
		return Evidence{Open: []int{22}, SSHBanner: sshBanner}, nil
	case 20, 40:
		return Evidence{Open: []int{443}, HTTPS: &HTTPAnswer{Status: 200, Title: "iDRAC"},
			Redfish: &RedfishRoot{Vendor: "Dell", RedfishVersion: "1.11.0"}}, nil
	case 30:
		return Evidence{Open: []int{80}, HTTP: &HTTPAnswer{Status: 200, Title: "<img src=x onerror=alert(1)>"}}, nil
	}
	return Evidence{}, errors.New("silent")
}

type env struct {
	*Service
	db     *store.DB
	inv    *inventory.Service
	org    *org.Service
	a, b   string
	prober *tableProber
	ownErr bool // set before any scan starts
	mu     sync.Mutex
	now    time.Time
}

func (e *env) clock() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.now
}

func (e *env) advance(d time.Duration) {
	e.mu.Lock()
	e.now = e.now.Add(d)
	e.mu.Unlock()
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	log := audit.New(db.DB)
	e := &env{db: db, prober: &tableProber{}, now: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
	// One map, filled once the workspaces exist: org asks it too, for the
	// folder a test creates (T10.1b1b).
	authz := roles{}
	e.org = org.New(db.DB, log, authz)
	for _, name := range []string{"A", "B"} {
		w, err := e.org.CreateWorkspace(t.Context(), "root", name, "")
		if err != nil {
			t.Fatal(err)
		}
		if name == "A" {
			e.a = w.ID
		} else {
			e.b = w.ID
		}
	}
	for k, v := range map[string]string{"admin/" + e.a: "admin", "ops/" + e.a: "operator", "viewer/" + e.a: "viewer",
		"ops/" + e.b: "operator", "admin/" + e.b: "admin"} {
		authz[k] = v
	}
	e.inv = inventory.New(db.DB, log, authz)
	e.Service = New(Config{DB: db.DB, Audit: log, Authz: authz, Inventory: e.inv, Prober: e.prober, Now: e.clock,
		Own: func() ([]netip.Prefix, error) {
			if e.ownErr {
				return nil, errors.New("no interfaces")
			}
			return []netip.Prefix{netip.MustParsePrefix("10.0.0.5/24")}, nil
		}})
	t.Cleanup(func() { _ = e.Close(context.Background()) })
	return e
}

type ev struct {
	user, ws, target, result string
	details                  string
}

func (e *env) events(t *testing.T, action string) []ev {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT COALESCE(user_id, ''), COALESCE(workspace_id, ''), target,
		result, details FROM audit_events WHERE action = ? ORDER BY seq`, action)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []ev
	for rows.Next() {
		var x ev
		if err := rows.Scan(&x.user, &x.ws, &x.target, &x.result, &x.details); err != nil {
			t.Fatal(err)
		}
		out = append(out, x)
	}
	return out
}

func (e *env) last(t *testing.T, action string) ev {
	t.Helper()
	all := e.events(t, action)
	if len(all) == 0 {
		t.Fatalf("no %s event", action)
	}
	return all[len(all)-1]
}

func (e *env) allow(t *testing.T, ws, cidr string) {
	t.Helper()
	if _, err := e.AddRange(t.Context(), "admin", ws, cidr); err != nil {
		t.Fatal(err)
	}
}

// wait polls the run until it is no longer running.
func (e *env) wait(t *testing.T, ws, id string) Run {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		r, err := e.Run(t.Context(), "ops", ws, id)
		if err != nil {
			t.Fatal(err)
		}
		if r.Status != StatusRunning {
			return r // stored: the final row and event are written
		}
		if time.Now().After(deadline) {
			t.Fatalf("run %s still running", id)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestRanges: operators and admins read ranges, only admins change them;
// ranges are canonical and bounded; every change and refusal is audited
// (T5.3 items 9 and 12, T33).
func TestRanges(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if _, err := e.Ranges(ctx, "viewer", e.a); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer reads: %v", err)
	}
	if _, err := e.AddRange(ctx, "ops", e.a, "10.0.0.0/24"); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("operator adds: %v", err)
	}
	if x := e.last(t, ActionRangeAdd); x.result != "failure" || !strings.Contains(x.details, `"reason":"forbidden"`) ||
		!strings.Contains(x.details, `"cidr":"10.0.0.0/24"`) || x.user != "ops" || x.ws != e.a {
		t.Fatalf("refusal event %+v", x)
	}
	e.allow(t, e.a, "10.0.0.0/24")
	if x := e.last(t, ActionRangeAdd); x.result != "success" || x.target != "workspace:"+e.a {
		t.Fatalf("add event %+v", x)
	}
	if _, err := e.AddRange(ctx, "admin", e.a, "10.0.0.0/24"); !errors.Is(err, ErrRangeExists) {
		t.Fatalf("duplicate: %v", err)
	}
	for _, bad := range []string{"0.0.0.0/0", "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4",
		"10.0.0.5/24", "10.0.0.0/7", "fe80::/10", "::ffff:0:0/96", "2001:db8::/16", "ff00::/8", "host.example",
		"10.0.0.0/24,10.0.1.0/24", "fe80::%eth0/64", ""} {
		if _, err := e.AddRange(ctx, "admin", e.a, bad); !errors.Is(err, ErrInvalidRange) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	got, err := e.Ranges(ctx, "ops", e.a)
	if err != nil || len(got) != 1 || got[0].CIDR.String() != "10.0.0.0/24" || got[0].CreatedBy != "admin" {
		t.Fatalf("ranges %+v %v", got, err)
	}
	if got, _ := e.Ranges(ctx, "ops", e.b); len(got) != 0 {
		t.Fatalf("workspace b sees %+v", got)
	}
	for i := 1; i < MaxRanges; i++ {
		e.allow(t, e.a, fmt.Sprintf("10.1.%d.0/24", i))
	}
	if _, err := e.AddRange(ctx, "admin", e.a, "10.2.0.0/24"); !errors.Is(err, ErrTooManyRanges) {
		t.Fatalf("33rd range: %v", err)
	}
	if err := e.RemoveRange(ctx, "ops", e.a, "10.0.0.0/24"); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("operator removes: %v", err)
	}
	if err := e.RemoveRange(ctx, "admin", e.b, "10.0.0.0/24"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("remove from b: %v", err)
	}
	if err := e.RemoveRange(ctx, "admin", e.a, "10.0.0.0/24"); err != nil {
		t.Fatal(err)
	}
	if x := e.last(t, ActionRangeRemove); x.result != "success" || !strings.Contains(x.details, `"cidr":"10.0.0.0/24"`) {
		t.Fatalf("remove event %+v", x)
	}
}

// TestStartRefusals: no range, a CIDR outside every range, too large,
// only refused addresses and a user without edit are refused and audited
// as discovery.scan with a constant reason (T33).
func TestStartRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	check := func(user, ws, cidr string, want error, reason string) {
		t.Helper()
		if _, err := e.Start(ctx, user, ws, cidr); !errors.Is(err, want) {
			t.Fatalf("%s %s: %v, want %v", user, cidr, err, want)
		}
		if x := e.last(t, ActionScan); x.result != "failure" || !strings.Contains(x.details, `"reason":"`+reason+`"`) {
			t.Fatalf("%s: event %+v", cidr, x)
		}
	}
	check("ops", e.a, "10.0.0.0/28", ErrNoRanges, "no_ranges")
	e.allow(t, e.a, "10.0.0.0/24")
	check("ops", e.a, "10.0.1.0/28", ErrOutOfRange, "out_of_range")
	check("ops", e.a, "10.0.0.0/21", ErrTooLarge, "too_large")
	check("ops", e.a, "10.0.0.5/32", ErrNoAddresses, "no_addresses") // the server's own address
	check("ops", e.a, "10.0.0.5/24", ErrInvalidCIDR, "invalid")
	check("viewer", e.a, "10.0.0.0/28", rbac.ErrForbidden, "forbidden")
	check("ops", e.b, "10.0.0.0/28", ErrNoRanges, "no_ranges") // a's ranges do not reach b
	e.ownErr = true
	if _, err := e.Start(ctx, "ops", e.a, "10.0.0.0/28"); err == nil {
		t.Fatal("scan started without the server's addresses")
	}
	if x := e.last(t, ActionScan); !strings.Contains(x.details, `"reason":"error"`) {
		t.Fatalf("no-interfaces event %+v", x)
	}
	e.ownErr = false
	if _, err := e.Start(ctx, "stranger", e.a, "10.0.0.0/28"); !errors.Is(err, rbac.ErrNotMember) {
		t.Fatalf("stranger: %v", err)
	}
	if x := e.last(t, ActionScan); x.ws != "" || !strings.Contains(x.details, `"requested_workspace":"`+e.a+`"`) {
		t.Fatalf("not-member event %+v", x)
	}
	// Refusals with the same reason are written once a minute.
	n := len(e.events(t, ActionScan))
	if _, err := e.Start(ctx, "ops", e.a, "10.0.1.0/28"); !errors.Is(err, ErrOutOfRange) {
		t.Fatal(err)
	}
	if len(e.events(t, ActionScan)) != n {
		t.Fatal("repeated refusal written again within a minute")
	}
}

// TestScan: a scan runs in the background, stores its rows, marks those
// in inventory at read time, lists without rows, and audits start and
// end with counts only, never device text (T5.3 items 10 and 12).
func TestScan(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.allow(t, e.a, "10.0.0.0/24")
	run, err := e.Start(ctx, "ops", e.a, "10.0.0.0/26")
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != StatusRunning || run.Total != 61 || run.Skipped != 3 || run.CIDR != "10.0.0.0/26" {
		t.Fatalf("started %+v", run) // network, broadcast and own .5 skipped
	}
	got := e.wait(t, e.a, run.ID)
	if got.Status != StatusDone || got.Scanned != 61 || got.Found != 4 || len(got.Rows) != 4 {
		t.Fatalf("done %+v", got)
	}
	if r := got.Rows[1]; r.Address != "10.0.0.20" || r.Type != TypeBMC || r.Suggest.Driver != "idrac" || r.InInventory {
		t.Fatalf("row %+v", r)
	}
	h, err := e.inv.CreateHost(ctx, "ops", e.a, inventory.NewHost{Name: "bmc"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.inv.CreateEndpoint(ctx, "ops", e.a, h.ID, inventory.NewEndpoint{Kind: "bmc", Address: "10.0.0.20"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Run(ctx, "ops", e.a, run.ID); !got.Rows[1].InInventory || got.Rows[0].InInventory {
		t.Fatalf("in inventory %+v", got.Rows)
	}
	list, err := e.Runs(ctx, "admin", e.a)
	if err != nil || len(list) != 1 || list[0].Rows != nil || list[0].Found != 4 || list[0].FinishedAt.IsZero() {
		t.Fatalf("runs %+v %v", list, err)
	}
	// Workspace scoping (T12) and edit for reads.
	if _, err := e.Run(ctx, "ops", e.b, run.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("run through b: %v", err)
	}
	if l, _ := e.Runs(ctx, "ops", e.b); len(l) != 0 {
		t.Fatalf("b lists %+v", l)
	}
	if _, err := e.Run(ctx, "viewer", e.a, run.ID); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	start, end := e.last(t, ActionScan), e.last(t, ActionScanEnd)
	if start.result != "success" || start.target != "discovery_run:"+run.ID ||
		!strings.Contains(start.details, `"cidr":"10.0.0.0/26"`) || !strings.Contains(start.details, `"total":61`) {
		t.Fatalf("start event %+v", start)
	}
	if end.user != "ops" || !strings.Contains(end.details, `"status":"done"`) || !strings.Contains(end.details, `"found":4`) {
		t.Fatalf("end event %+v", end)
	}
	var n int
	if err := e.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE details LIKE '%OpenSSH%'
		OR details LIKE '%iDRAC%' OR details LIKE '%img%' OR details LIKE '%Dell%'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("device text in %d events (%v)", n, err)
	}
}

// TestScanLimits: one scan per workspace (busy), two per instance and ten
// starts per user an hour (rate limited).
func TestScanLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.allow(t, e.a, "10.0.0.0/24")
	e.allow(t, e.b, "10.0.0.0/24")
	e.prober.block = make(chan struct{})
	_, err := e.Start(ctx, "ops", e.a, "10.0.0.0/28")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Start(ctx, "admin", e.a, "10.0.0.16/28"); !errors.Is(err, ErrBusy) {
		t.Fatalf("second in a: %v", err)
	}
	if _, err := e.Start(ctx, "ops", e.b, "10.0.0.0/28"); err != nil {
		t.Fatal(err)
	}
	ws3, err := e.org.CreateWorkspace(ctx, "root", "C", "")
	if err != nil {
		t.Fatal(err)
	}
	e.cfg.Authz.(roles)["ops/"+ws3.ID], e.cfg.Authz.(roles)["admin/"+ws3.ID] = "admin", "admin"
	e.allow(t, ws3.ID, "10.0.0.0/24")
	if _, err := e.Start(ctx, "ops", ws3.ID, "10.0.0.0/28"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("third scan on the instance: %v", err)
	}
	close(e.prober.block)
	for _, ws := range []string{e.b, e.a} {
		list, _ := e.Runs(ctx, "ops", ws)
		e.wait(t, ws, list[0].ID)
	}
	e.prober.block = nil // no scan runs now
	// ops has started 2; 8 more pass, the 11th waits for the hour.
	for i := range 8 {
		r, err := e.Start(ctx, "ops", e.a, "10.0.0.0/28")
		if err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
		e.wait(t, e.a, r.ID)
	}
	if _, err := e.Start(ctx, "ops", e.a, "10.0.0.0/28"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("11th start: %v", err)
	}
	e.advance(time.Hour)
	if _, err := e.Start(ctx, "ops", e.a, "10.0.0.0/28"); err != nil {
		t.Fatalf("after an hour: %v", err)
	}
}

// TestCancelAndClose: cancel ends a run cancelled with partial results and
// is audited; another workspace's run is not found; Close cancels scans
// and writes their final rows and events; a later process marks a run
// left running as interrupted.
func TestCancelAndClose(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.allow(t, e.a, "10.0.0.0/24")
	e.allow(t, e.b, "10.0.0.0/24")
	e.prober.block = make(chan struct{})
	run, err := e.Start(ctx, "ops", e.a, "10.0.0.0/28")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Cancel(ctx, "ops", e.b, run.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cancel through b: %v", err)
	}
	if err := e.Cancel(ctx, "viewer", e.a, run.ID); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer cancels: %v", err)
	}
	if err := e.Cancel(ctx, "admin", e.a, run.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.wait(t, e.a, run.ID); got.Status != StatusCancelled {
		t.Fatalf("after cancel %+v", got)
	}
	if x := e.last(t, ActionCancel); x.result != "success" || x.user != "admin" || x.target != "discovery_run:"+run.ID {
		t.Fatalf("cancel event %+v", x)
	}
	if err := e.Cancel(ctx, "admin", e.a, run.ID); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("cancel twice: %v", err)
	}

	run, err = e.Start(ctx, "ops", e.b, "10.0.0.0/28")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := e.db.QueryRowContext(ctx, `SELECT status FROM discovery_runs WHERE id = ?`, run.ID).Scan(&status); err != nil ||
		status != StatusCancelled {
		t.Fatalf("after close: %q %v", status, err)
	}
	if x := e.last(t, ActionScanEnd); x.target != "discovery_run:"+run.ID || !strings.Contains(x.details, `"reason":"shutdown"`) {
		t.Fatalf("end event %+v", x)
	}
	if _, err := e.Start(ctx, "ops", e.a, "10.0.0.0/28"); !errors.Is(err, ErrClosing) {
		t.Fatalf("start after close: %v", err)
	}

	if _, err := e.db.ExecContext(ctx, `INSERT INTO discovery_runs (id, workspace_id, cidr, status, started_at)
		VALUES ('left', ?, '10.0.0.0/28', 'running', '2026-12-04T09:00:00.000000000Z')`, e.a); err != nil {
		t.Fatal(err)
	}
	if n, err := e.MarkInterrupted(ctx); err != nil || n != 1 {
		t.Fatalf("marked %d %v", n, err)
	}
	if got, err := e.stored(ctx, e.a, "left", false); err != nil || got.Status != StatusInterrupted {
		t.Fatalf("left run %+v %v", got, err)
	}
}

// TestRetention keeps the newest 20 runs per workspace and none older
// than 30 days, at each start and in the daily sweep.
func TestRetention(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.allow(t, e.a, "10.0.0.0/24")
	insert := func(ws, id string, at time.Time) {
		if _, err := e.db.ExecContext(ctx, `INSERT INTO discovery_runs (id, workspace_id, cidr, status, started_at)
			VALUES (?, ?, '10.0.0.0/28', 'done', ?)`, id, ws, stamp(at)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 25 {
		insert(e.a, fmt.Sprintf("a%02d", i), e.now.Add(-time.Duration(25-i)*time.Hour))
	}
	insert(e.b, "b-old", e.now.Add(-31*24*time.Hour))
	insert(e.b, "b-new", e.now.Add(-29*24*time.Hour))
	if _, err := e.Start(ctx, "ops", e.a, "10.0.0.0/28"); err != nil {
		t.Fatal(err)
	}
	count := func(q string, args ...any) int {
		var n int
		if err := e.db.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT count(*) FROM discovery_runs WHERE workspace_id = ?`, e.a); n != 20 {
		t.Fatalf("a keeps %d runs", n)
	}
	if n := count(`SELECT count(*) FROM discovery_runs WHERE id IN ('a00', 'a05')`); n != 0 {
		t.Fatal("oldest runs kept")
	}
	if n := count(`SELECT count(*) FROM discovery_runs WHERE workspace_id = ?`, e.b); n != 2 {
		t.Fatalf("start in a pruned b: %d", n)
	}
	if err := e.prune(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM discovery_runs WHERE id = 'b-old'`); n != 0 {
		t.Fatal("31-day-old run kept by the sweep")
	}
	if n := count(`SELECT count(*) FROM discovery_runs WHERE id = 'b-new'`); n != 1 {
		t.Fatal("29-day-old run dropped")
	}
}

// TestAdd: the one-click add creates a host and the suggested endpoint
// from the stored row only, suffixes clashing names, skips addresses in
// inventory, assigns no profile and makes no pin (T5.3 Decision 7, T31,
// T44, T45).
func TestAdd(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.allow(t, e.a, "10.0.0.0/24")
	run, err := e.Start(ctx, "ops", e.a, "10.0.0.0/26")
	if err != nil {
		t.Fatal(err)
	}
	e.wait(t, e.a, run.ID)
	f, err := e.org.CreateFolder(ctx, "admin", e.a, org.NewFolder{Name: "DC1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.inv.CreateHost(ctx, "ops", e.a, inventory.NewHost{Name: "10.0.0.10"}); err != nil {
		t.Fatal(err)
	}
	h, _ := e.inv.CreateHost(ctx, "ops", e.a, inventory.NewHost{Name: "old"})
	if _, err := e.inv.CreateEndpoint(ctx, "ops", e.a, h.ID, inventory.NewEndpoint{Kind: "bmc", Address: "10.0.0.40"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Add(ctx, "ops", e.a, run.ID, "nope", []AddItem{{Address: "10.0.0.20"}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing folder: %v", err)
	}
	if x := e.last(t, ActionAdd); x.result != "failure" || !strings.Contains(x.details, `"reason":"folder_not_found"`) {
		t.Fatalf("missing folder event %+v", x)
	}
	items := []AddItem{{Address: "10.0.0.20", Name: "r1-bmc"}, {Address: "10.0.0.10"}, {Address: "10.0.0.40"},
		{Address: "10.0.0.30"}, {Address: "10.0.0.7"}, {Address: "010.0.0.20"}, {Address: "10.0.0.20"}}
	res, err := e.Add(ctx, "ops", e.a, run.ID, f.ID, items)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{OutcomeAdded, OutcomeAdded, OutcomeExists, OutcomeInvalid, OutcomeNotInRun, OutcomeInvalid, OutcomeExists}
	for i, r := range res {
		if r.Outcome != want[i] {
			t.Errorf("item %d %+v, want %s", i, r, want[i])
		}
	}
	for _, tc := range []struct{ host, name, kind, driver string }{
		{res[0].HostID, "r1-bmc", "bmc", "idrac"}, {res[1].HostID, "10.0.0.10-2", "ssh", ""}} {
		v, eps, err := e.inv.Host(ctx, e.a, tc.host)
		if err != nil || v.Name != tc.name || v.FolderID != f.ID || len(eps) != 1 || eps[0].Kind != tc.kind ||
			eps[0].Driver != tc.driver || eps[0].Port != map[string]int{"bmc": 443, "ssh": 22}[tc.kind] {
			t.Fatalf("host %+v %+v %v", v, eps, err)
		}
		if own, _, err := e.inv.HostSettings(ctx, e.a, tc.host); err != nil || own != (org.Settings{}) {
			t.Fatalf("host settings %+v %v", own, err)
		}
	}
	var pins int
	if err := e.db.QueryRowContext(ctx, `SELECT count(*) FROM tls_pins`).Scan(&pins); err != nil || pins != 0 {
		t.Fatalf("pins %d %v", pins, err)
	}
	if x := e.last(t, ActionAdd); x.result != "success" || x.target != "discovery_run:"+run.ID ||
		!strings.Contains(x.details, `"added":2`) || !strings.Contains(x.details, `"exists":2`) ||
		!strings.Contains(x.details, `"folder":"`+f.ID+`"`) {
		t.Fatalf("add event %+v", x)
	}
	// Refusals: viewer, bad sizes, another workspace's run, a missing
	// folder, a running run.
	if _, err := e.Add(ctx, "viewer", e.a, run.ID, "", items); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	if _, err := e.Add(ctx, "ops", e.a, run.ID, "", nil); !errors.Is(err, ErrInvalidAdd) {
		t.Fatalf("empty: %v", err)
	}
	if _, err := e.Add(ctx, "ops", e.a, run.ID, "", make([]AddItem, MaxAddItems+1)); !errors.Is(err, ErrInvalidAdd) {
		t.Fatalf("too many: %v", err)
	}
	if _, err := e.Add(ctx, "ops", e.b, run.ID, "", items); !errors.Is(err, ErrNotFound) {
		t.Fatalf("through b: %v", err)
	}
	e.prober.block = make(chan struct{})
	running, err := e.Start(ctx, "ops", e.a, "10.0.0.64/28")
	if err == nil {
		_, err = e.Add(ctx, "ops", e.a, running.ID, "", items)
	}
	if !errors.Is(err, ErrRunning) {
		t.Fatalf("running: %v", err)
	}
	close(e.prober.block)
}
