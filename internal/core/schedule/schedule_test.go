package schedule

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault/vaulttest"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/fleet"
	"github.com/lumarack/lumarack/internal/core/notify"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

type fakeAuthz struct{ admins, runners map[string]bool }

func (a *fakeAuthz) Authorize(_ context.Context, u string, p rbac.Permission, _ string) error {
	if a.admins[u] || p == rbac.PermRunFleet && a.runners[u] {
		return nil
	}
	return rbac.ErrForbidden
}

type fakeUsers map[string]bool

func (f fakeUsers) Unattended(_ context.Context, u string) error {
	if f[u] {
		return auth.ErrInactive
	}
	return nil
}

type fakeRuns struct {
	frozen  fleet.Frozen
	err     error
	started []fleet.Frozen
	callers []fleet.Caller
	db      *sql.DB
	ws      string
}

func (f *fakeRuns) Freeze(_ context.Context, _ fleet.Caller, _, previewID string, cf fleet.Confirm) (fleet.Frozen, error) {
	if previewID != "p1" {
		return fleet.Frozen{}, fleet.ErrPreviewNotFound
	}
	if f.frozen.Prod && cf.Environment != "prod" {
		return fleet.Frozen{}, fleet.ErrConfirmProd
	}
	return f.frozen, nil
}

func (f *fakeRuns) StartFrozen(ctx context.Context, c fleet.Caller, _ string, x fleet.Frozen) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	f.started, f.callers = append(f.started, x), append(f.callers, c)
	id := "run-" + strconv.Itoa(len(f.started))
	_, err := f.db.ExecContext(ctx, `INSERT INTO secrets (id, ciphertext, nonce, created_at) VALUES (?1, x'00', zeroblob(12), '2026-01-01T00:00:00Z')`, "cmd-"+id)
	if err == nil {
		_, err = f.db.ExecContext(ctx, `INSERT INTO fleet_runs (id, workspace_id, user_id, username, command_secret, command_sha256, command_bytes, targets_sha256, host_count,
			concurrency, timeout_ms, confirmed_environment, confirmed_destructive, started_at, status, schedule_id)
			VALUES (?, ?, ?, '', ?, ?, 1, ?, 1, 1, 60000, 0, 0, '2026-01-01T00:00:00.000000000Z', 'running', ?)`, id, f.ws, c.UserID, "cmd-"+id, strings.Repeat("0", 64), strings.Repeat("0", 64), c.ScheduleID)
	}
	return id, err
}

type fakeOutbox struct{ said []string }

func (o *fakeOutbox) EnqueueTx(_ context.Context, _ *sql.Tx, _ string, i notify.Item, _ string, _ time.Time) error {
	o.said = append(o.said, i.What)
	return nil
}

type env struct {
	t     *testing.T
	s     *Service
	db    *store.DB
	ws    string
	now   time.Time
	runs  *fakeRuns
	authz *fakeAuthz
	users fakeUsers
	out   *fakeOutbox
	v     *vault.Service
}

var ann = fleet.Caller{UserID: "ann", Username: "ann", SessionKey: "s1"}

func newEnv(t *testing.T) *env {
	t.Helper()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, db: db, now: time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC), users: fakeUsers{}, out: &fakeOutbox{}, v: vault.New(db.DB),
		authz: &fakeAuthz{admins: map[string]bool{"root": true}, runners: map[string]bool{"ann": true, "bob": true}}}
	if err := e.v.Initialize(t.Context(), vault.InitOptions{Key: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}
	log := audit.New(db.DB)
	w, err := org.New(db.DB, log, e.authz).CreateWorkspace(t.Context(), "root", "A", "")
	if err != nil {
		t.Fatal(err)
	}
	e.ws = w.ID
	e.exec(`INSERT INTO users (id, username) VALUES ('ann', 'ann'), ('bob', 'bob'), ('root', 'root')`)
	e.exec(`INSERT INTO hosts (id, workspace_id, name) VALUES ('h1', ?1, 'web-01'), ('h2', ?1, 'web-02')`, e.ws)
	e.runs = &fakeRuns{db: db.DB, ws: e.ws, frozen: fleet.Frozen{Command: "secret-tool --token abc", Options: fleet.Options{Concurrency: 2, Timeout: time.Minute},
		Hosts: []fleet.Target{{HostID: "h1", HostName: "web-01", EndpointID: "e1", Address: "10.0.0.1", Port: 22}}}}
	e.s = New(Config{DB: db.DB, Audit: log, Authz: e.authz, Users: e.users, Runs: e.runs, Vault: e.v, Outbox: e.out, Now: func() time.Time { return e.now }})
	return e
}

func (e *env) exec(q string, args ...any) {
	e.t.Helper()
	if _, err := e.db.ExecContext(e.t.Context(), q, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) count(q string, args ...any) (n int) {
	e.t.Helper()
	if err := e.db.QueryRowContext(e.t.Context(), q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

var nightly = Timing{Name: "backup", Cron: "0 2 * * *", Zone: "UTC", Notify: true}

func (e *env) make(tm Timing) Schedule {
	e.t.Helper()
	if err := e.s.AllowHosts(e.t.Context(), "root", e.ws, []string{"h1"}, true); err != nil {
		e.t.Fatal(err)
	}
	x, err := e.s.Save(e.t.Context(), ann, e.ws, "", "p1", tm, fleet.Confirm{Environment: "prod"})
	if err != nil {
		e.t.Fatal(err)
	}
	return x
}

func (e *env) get(id string) (Schedule, []Entry) {
	e.t.Helper()
	x, log, err := e.s.Get(e.t.Context(), "ann", e.ws, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return x, log
}

func (e *env) at(h, m int) {
	e.now = time.Date(e.now.Year(), e.now.Month(), e.now.Day(), h, m, 0, 0, time.UTC)
	e.s.Tick(e.t.Context())
}

func (e *env) over(run string, bad int) {
	e.exec(`UPDATE fleet_runs SET status = 'complete' WHERE id = ?`, run)
	e.s.Ended(e.t.Context(), fleet.Ended{WorkspaceID: e.ws, ScheduleID: e.runs.callers[len(e.runs.callers)-1].ScheduleID, RunID: run, Status: fleet.StatusComplete, Hosts: 1, Bad: bad})
}

func TestSave(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	save := func(c fleet.Caller, id, preview string, tm Timing, cf fleet.Confirm) error {
		_, err := e.s.Save(ctx, c, e.ws, id, preview, tm, cf)
		return err
	}
	var hosts *NotAllowedError
	if err := save(ann, "", "p1", nightly, fleet.Confirm{}); !errors.Is(err, ErrNotAllowed) || !errors.As(err, &hosts) || hosts.Hosts[0] != "web-01" {
		t.Fatalf("on a host nobody allowed: %v", err)
	}
	if err := e.s.AllowHosts(ctx, "ann", e.ws, []string{"h1"}, true); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("a user allowed a host: %v", err)
	}
	x := e.make(nightly)
	vaulttest.Owns(t, e.db.DB, e.v, StoredSecrets, 1)
	if x.Next != time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC) || x.Command != "secret-tool --token abc" || x.State != Active || len(x.Hosts) != 1 {
		t.Errorf("%+v", x)
	}
	for name, tc := range map[string]struct {
		cron, zone string
		want       error
	}{"every minute": {"* * * * *", "UTC", ErrTooOften}, "two close minutes": {"0,5 3 * * *", "UTC", ErrTooOften}, "never": {"0 0 31 2 *", "UTC", ErrTime},
		"at the start": {"@reboot", "UTC", ErrTime}, "nonsense": {"x", "UTC", ErrTime}, "no zone": {"0 2 * * *", "", ErrTime}, "the local zone": {"0 2 * * *", "Local", ErrTime},
		"an unknown zone": {"0 2 * * *", "Mars/Base", ErrTime}} {
		if err := save(ann, "", "p1", Timing{Name: "x", Cron: tc.cron, Zone: tc.zone}, fleet.Confirm{}); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := save(fleet.Caller{UserID: "eve"}, "", "p1", nightly, fleet.Confirm{}); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("without run_fleet: %v", err)
	}
	if err := save(ann, "", "p2", nightly, fleet.Confirm{}); !errors.Is(err, fleet.ErrPreviewNotFound) {
		t.Errorf("without a preview: %v", err)
	}
	// Another user does not see it; an admin does, but cannot change what runs.
	if err := save(fleet.Caller{UserID: "bob"}, x.ID, "", nightly, fleet.Confirm{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("another user: %v", err)
	}
	if l, err := e.s.List(ctx, "bob", e.ws); err != nil || len(l) != 0 {
		t.Errorf("another user lists %+v, %v", l, err)
	}
	if err := save(fleet.Caller{UserID: "root"}, x.ID, "", nightly, fleet.Confirm{}); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("an admin changed it: %v", err)
	}
	if err := e.s.Resume(ctx, fleet.Caller{UserID: "root"}, e.ws, x.ID, fleet.Confirm{}); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("an admin resumed it: %v", err)
	}
	// The command is in the vault only.
	if n := e.count(`SELECT (SELECT count(*) FROM audit_events WHERE details LIKE '%token abc%') + (SELECT count(*) FROM run_schedules WHERE name || cron || manifest LIKE '%token abc%')`); n != 0 {
		t.Error("the command is in the clear")
	}
	if err := e.s.Delete(ctx, "root", e.ws, x.ID); err != nil || e.count(`SELECT count(*) FROM secrets`) != 0 {
		t.Errorf("delete: %v", err)
	}
}

// TestProd: a schedule on prod asks for the word at each change (T207).
func TestProd(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.runs.frozen.Prod = true
	x := e.make(nightly)
	if _, err := e.s.Save(ctx, ann, e.ws, x.ID, "", nightly, fleet.Confirm{}); !errors.Is(err, ErrProd) {
		t.Errorf("change: %v", err)
	}
	if _, err := e.s.RunNow(ctx, ann, e.ws, x.ID, fleet.Confirm{}); !errors.Is(err, ErrProd) {
		t.Errorf("run now: %v", err)
	}
	if err := e.s.Pause(ctx, "ann", e.ws, x.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Resume(ctx, ann, e.ws, x.ID, fleet.Confirm{}); !errors.Is(err, ErrProd) {
		t.Errorf("resume: %v", err)
	}
	later := nightly
	later.Cron = "0 3 * * *"
	if y, err := e.s.Save(ctx, ann, e.ws, x.ID, "", later, fleet.Confirm{Environment: "prod"}); err != nil || y.State != Paused || !y.Next.IsZero() {
		t.Errorf("a new time turned it on: %+v, %v", y, err)
	}
	if err := e.s.Resume(ctx, ann, e.ws, x.ID, fleet.Confirm{Environment: "prod"}); err != nil {
		t.Error(err)
	}
}

func TestRuns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x := e.make(nightly)
	e.at(1, 59)
	if len(e.runs.started) != 0 {
		t.Fatal("too early")
	}
	e.at(2, 0)
	e.at(2, 1)
	if len(e.runs.started) != 1 || e.runs.started[0].Command != "secret-tool --token abc" || e.runs.started[0].Hosts[0].Address != "10.0.0.1" || e.runs.callers[0].UserID != "ann" {
		t.Fatalf("started %+v", e.runs.started)
	}
	e.over("run-1", 1)
	y, log := e.get(x.ID)
	if len(log) != 1 || log[0].Result != "failed" || log[0].RunID != "run-1" || !y.Next.Equal(time.Date(2026, 12, 26, 2, 0, 0, 0, time.UTC)) {
		t.Errorf("%+v, %+v", y, log)
	}
	if len(e.out.said) != 1 || e.out.said[0] != `"backup" failed` {
		t.Errorf("said %q", e.out.said)
	}
	// The next night Lumarack was closed: not made up in the morning.
	e.now = e.now.Add(24 * time.Hour)
	e.at(8, 0)
	if _, log := e.get(x.ID); len(e.runs.started) != 1 || log[0].Result != Missed {
		t.Errorf("%d runs, %+v", len(e.runs.started), log)
	}
	// A run that is not over when the next one is due.
	e.now = e.now.Add(24 * time.Hour)
	e.at(2, 0)
	e.now = e.now.Add(24 * time.Hour)
	e.at(2, 0)
	if _, log := e.get(x.ID); len(e.runs.started) != 2 || log[0].Result != StillRuns {
		t.Errorf("%d runs, %+v", len(e.runs.started), log)
	}
	if _, err := e.s.RunNow(t.Context(), ann, e.ws, x.ID, fleet.Confirm{}); !errors.Is(err, ErrRunning) {
		t.Errorf("run now beside it: %v", err)
	}
	e.over("run-2", 0)
	if n, err := e.s.RunNow(t.Context(), ann, e.ws, x.ID, fleet.Confirm{}); err != nil || n != "run-3" {
		t.Errorf("run now: %q, %v", n, err)
	}
}

// TestWaits: without a free place a run waits, half an hour at most.
func TestWaits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x := e.make(nightly)
	e.runs.err = fleet.ErrRunning
	e.at(2, 0)
	e.at(2, 20)
	if _, log := e.get(x.ID); len(log) != 0 {
		t.Fatalf("%+v", log)
	}
	e.runs.err = nil
	e.at(2, 25)
	if len(e.runs.started) != 1 {
		t.Fatal("it did not run once there was room")
	}
	e.over("run-1", 0)
	e.runs.err = fleet.ErrRunning
	e.now = e.now.Add(24 * time.Hour)
	e.at(2, 0)
	e.at(2, 31)
	if _, log := e.get(x.ID); log[0].Result != NoRoom {
		t.Errorf("%+v", log)
	}
}

// TestStops: what lets a schedule run is asked each time, and losing it stops
// the schedule where everybody sees it (T207).
func TestStops(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		lose func(*env)
		want string
	}{
		"the right":       {func(e *env) { e.authz.runners["ann"] = false }, OwnerLost},
		"the account":     {func(e *env) { e.users["ann"] = true }, OwnerLost},
		"the admin's yes": {func(e *env) { _ = e.s.AllowHosts(e.t.Context(), "root", e.ws, []string{"h1"}, false) }, NotAllowed},
		"the runbook":     {func(e *env) { e.runs.err = fleet.ErrFrozenChanged }, Changed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			x := e.make(nightly)
			tc.lose(e)
			e.at(2, 0)
			e.now = e.now.Add(24 * time.Hour)
			e.at(2, 0)
			var state, reason string
			if err := e.db.QueryRowContext(t.Context(), `SELECT state, reason FROM run_schedules WHERE id = ?`, x.ID).Scan(&state, &reason); err != nil {
				t.Fatal(err)
			}
			if state != string(Stopped) || reason != tc.want || len(e.runs.started) != 0 || len(e.out.said) != 1 {
				t.Errorf("%s %s, %d runs, said %q", state, reason, len(e.runs.started), e.out.said)
			}
			if tc.want != Changed {
				return
			}
			e.runs.err = nil
			if err := e.s.Resume(t.Context(), ann, e.ws, x.ID, fleet.Confirm{}); !errors.Is(err, ErrConfirmAgain) {
				t.Errorf("resumed what nobody confirmed: %v", err)
			}
			if _, err := e.s.Save(t.Context(), ann, e.ws, x.ID, "", nightly, fleet.Confirm{}); !errors.Is(err, ErrConfirmAgain) {
				t.Errorf("a new time turned it on: %v", err)
			}
			if y, err := e.s.Save(t.Context(), ann, e.ws, x.ID, "p1", nightly, fleet.Confirm{}); err != nil || y.State != Active {
				t.Errorf("after a new preview: %+v, %v", y, err)
			}
		})
	}
}

// TestClaim: a due time is taken before anything starts, so it runs once
// whatever happens then, and not at all when it was paused meanwhile.
func TestClaim(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x := e.make(nightly)
	e.now = time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC)
	read, _ := e.get(x.ID)
	if err := e.s.Pause(t.Context(), "root", e.ws, x.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.s.due(t.Context(), read, e.now); err != nil || len(e.runs.started) != 0 {
		t.Fatalf("a paused schedule ran: %v", err)
	}
	if err := e.s.Resume(t.Context(), ann, e.ws, x.ID, fleet.Confirm{}); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(24 * time.Hour)
	read, _ = e.get(x.ID)
	for range 2 { // the second Lumarack read the same
		if err := e.s.due(t.Context(), read, e.now); err != nil {
			t.Fatal(err)
		}
	}
	if len(e.runs.started) != 1 {
		t.Errorf("%d runs for one time", len(e.runs.started))
	}
	// A crash right after the claim: the time counts as cut off, not as due.
	e.over("run-1", 0)
	e.now = e.now.Add(24 * time.Hour)
	read, _ = e.get(x.ID)
	next, _ := following(read, e.now)
	if n, err := e.s.claim(t.Context(), read, next); err != nil || n == 0 {
		t.Fatal(err)
	}
	if err := e.s.Recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.s.Tick(t.Context())
	if _, log := e.get(x.ID); len(e.runs.started) != 1 || log[0].Result != "cancelled" {
		t.Errorf("%d runs, %+v", len(e.runs.started), log[0])
	}
	// A database that came from a backup runs nothing by itself.
	tx, err := e.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(Restored(t.Context(), tx), tx.Commit()); err != nil {
		t.Fatal(err)
	}
	if y, _ := e.get(x.ID); y.State != Stopped || y.Reason != IsRestored {
		t.Errorf("after a restore: %+v", y)
	}
	if err := e.s.Resume(t.Context(), ann, e.ws, x.ID, fleet.Confirm{}); err != nil {
		t.Error(err)
	}
}

// TestClockChange: a schedule does not end where the clock change brings two
// of its times together, and they stay a quarter of an hour apart (T208).
func TestClockChange(t *testing.T) {
	t.Parallel()
	x := Schedule{Name: "x", Cron: "5 1-5 * * *", Zone: "Europe/Berlin"}
	if _, _, _, err := (Timing{Name: "x", Cron: x.Cron, Zone: x.Zone}).check(time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	for _, day := range []time.Time{time.Date(2027, 3, 27, 12, 0, 0, 0, time.UTC), time.Date(2027, 10, 30, 12, 0, 0, 0, time.UTC)} {
		x.Next = day
		for n := 0; n < 12; n++ {
			v, err := following(x, x.Next)
			if err != nil || when(v).Sub(x.Next) < MinGap {
				t.Fatalf("after %v: %q, %v", x.Next, v, err)
			}
			x.Next = when(v)
		}
	}
	if _, err := following(Schedule{Cron: x.Cron, Zone: "Gone/Zone"}, x.Next); err == nil {
		t.Error("an unknown zone")
	}
}

// TestDestructive: whoever starts a destructive command by hand says so again.
func TestDestructive(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.runs.frozen.Destructive = true
	x := e.make(nightly)
	if _, err := e.s.RunNow(t.Context(), ann, e.ws, x.ID, fleet.Confirm{}); !errors.Is(err, fleet.ErrConfirmDestruct) {
		t.Errorf("run now: %v", err)
	}
	if _, err := e.s.RunNow(t.Context(), ann, e.ws, x.ID, fleet.Confirm{Destructive: true}); err != nil || !e.runs.callers[0].ByHand {
		t.Errorf("run now: %v", err)
	}
	if err := e.s.Pause(t.Context(), "ann", e.ws, x.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Resume(t.Context(), ann, e.ws, x.ID, fleet.Confirm{}); !errors.Is(err, fleet.ErrConfirmDestruct) {
		t.Errorf("resume: %v", err)
	}
}

// TestSaveTwice: two changes at once leave no command behind in the vault.
func TestSaveTwice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x := e.make(nightly)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { _, _ = e.s.Save(t.Context(), ann, e.ws, x.ID, "p1", nightly, fleet.Confirm{}) })
	}
	wg.Wait()
	vaulttest.Owns(t, e.db.DB, e.v, StoredSecrets, 1)
}

// TestReadError: a passing trouble with the database costs one run, not the
// schedule.
func TestReadError(t *testing.T) {
	t.Parallel()
	if lost(errors.New("database is locked")) != Failed || lost(rbac.ErrNotMember) != OwnerLost || lost(nil) != "" {
		t.Error("a read error counts as a lost right")
	}
}

// TestSessionEndsRun: a run under way ends once its schedule or owner is gone.
func TestSessionEndsRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x := e.make(nightly)
	e.at(2, 0)
	session := e.runs.callers[0].Session
	if err := session(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Pause(t.Context(), "root", e.ws, x.ID); err != nil {
		t.Fatal(err)
	}
	if err := session(t.Context()); err != nil {
		t.Errorf("pausing cut the run: %v", err)
	}
	e.users["ann"] = true
	if session(t.Context()) == nil {
		t.Error("the run goes on without its owner")
	}
	delete(e.users, "ann")
	if err := e.s.Delete(t.Context(), "ann", e.ws, x.ID); err != nil {
		t.Fatal(err)
	}
	if session(t.Context()) == nil {
		t.Error("the run goes on without its schedule")
	}
}

func TestExplain(t *testing.T) {
	t.Parallel()
	words, next, err := Explain(Timing{Cron: "30 2 * * *", Zone: "Europe/Berlin"}, time.Date(2026, 3, 28, 12, 0, 0, 0, time.UTC))
	if err != nil || words == "" || len(next) != 5 {
		t.Fatalf("%q, %v, %v", words, next, err)
	}
	// 02:30 does not exist on the day the clock goes forward: it still runs once.
	if next[0].Day() != 29 || next[1].Day() != 30 {
		t.Errorf("%v", next)
	}
}
