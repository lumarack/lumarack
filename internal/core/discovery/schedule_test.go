package discovery

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// schedEnv is an env whose schedules have no jitter, with a prober that
// can be swapped between runs.
func schedEnv(t *testing.T) (*env, *swapProber) {
	t.Helper()
	e := newEnv(t)
	e.cfg.Jitter = func() time.Duration { return 0 }
	sp := &swapProber{p: e.prober}
	e.cfg.Prober = sp
	return e, sp
}

type swapProber struct {
	mu sync.Mutex
	p  Prober
}

func (s *swapProber) set(p Prober) {
	s.mu.Lock()
	s.p = p
	s.mu.Unlock()
}

func (s *swapProber) Probe(ctx context.Context, a netip.Addr, g Gate) (Evidence, error) {
	s.mu.Lock()
	p := s.p
	s.mu.Unlock()
	return p.Probe(ctx, a, g)
}

// changedProber answers like tableProber, but .20's certificate changed
// and .50 is new.
type changedProber struct{ tableProber }

func (p *changedProber) Probe(ctx context.Context, a netip.Addr, g Gate) (Evidence, error) {
	switch a.As4()[3] {
	case 20:
		return Evidence{Open: []int{443}, HTTPS: &HTTPAnswer{Status: 200, Title: "iDRAC"},
			Redfish: &RedfishRoot{Vendor: "Dell", RedfishVersion: "1.11.0"},
			TLS:     &TLSInfo{Fingerprint: "AA:BB", KeyType: "RSA", Version: "TLS 1.2"}}, nil
	case 50:
		return Evidence{Open: []int{22}, SSHBanner: "SSH-2.0-dropbear"}, nil
	}
	return p.tableProber.Probe(ctx, a, g)
}

func (e *env) roles() roles { return e.cfg.Authz.(roles) }

func (e *env) sched(t *testing.T, ws, id string) Schedule {
	t.Helper()
	list, err := e.Schedules(t.Context(), "ops", ws)
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range list {
		if sc.ID == id {
			return sc
		}
	}
	t.Fatalf("no schedule %s", id)
	return Schedule{}
}

var daily1030 = ScheduleInput{CIDR: "10.0.0.0/26", Frequency: FrequencyDaily, Time: "10:30"}

// TestParseScheduleInput: daily or weekly, a weekday 0 to 6, HH:MM, and a
// canonical CIDR; nothing else.
func TestParseScheduleInput(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in     ScheduleInput
		minute int
		ok     bool
	}{
		{ScheduleInput{CIDR: "10.0.0.0/24", Frequency: "daily", Time: "00:00"}, 0, true},
		{ScheduleInput{CIDR: "10.0.0.0/24", Frequency: "daily", Weekday: 9, Time: "23:59"}, 1439, true},
		{ScheduleInput{CIDR: "10.0.0.0/24", Frequency: "weekly", Weekday: 6, Time: "02:30"}, 150, true},
		{ScheduleInput{CIDR: "10.0.0.0/24", Frequency: "weekly", Weekday: 7, Time: "02:30"}, 0, false},
		{ScheduleInput{CIDR: "10.0.0.0/24", Frequency: "weekly", Weekday: -1, Time: "02:30"}, 0, false},
		{ScheduleInput{CIDR: "10.0.0.0/24", Frequency: "hourly", Time: "02:30"}, 0, false},
		{ScheduleInput{CIDR: "10.0.0.0/24", Frequency: "daily", Time: "24:00"}, 0, false},
		{ScheduleInput{CIDR: "10.0.0.0/24", Frequency: "daily", Time: "2:30"}, 0, false},
		{ScheduleInput{CIDR: "10.0.0.0/24", Frequency: "daily", Time: "+1:30"}, 0, false},
		{ScheduleInput{CIDR: "10.0.0.0/24", Frequency: "daily", Time: "02:60"}, 0, false},
		{ScheduleInput{CIDR: "10.0.0.0/24", Frequency: "daily", Time: "0 * * *"}, 0, false},
		{ScheduleInput{CIDR: "10.0.0.5/24", Frequency: "daily", Time: "02:30"}, 0, false},
	} {
		_, _, wd, minute, err := parseInput(tc.in)
		if (err == nil) != tc.ok || tc.ok && minute != tc.minute {
			t.Errorf("%+v: minute %d err %v", tc.in, minute, err)
		}
		if tc.ok && tc.in.Frequency == FrequencyDaily && wd != 0 {
			t.Errorf("%+v: daily weekday %d", tc.in, wd)
		}
	}
}

// TestNextRun: the next slot at least a minute ahead and an hour after the
// last run, on the weekday for weekly schedules, jitter applied and within
// five minutes.
func TestNextRun(t *testing.T) {
	t.Parallel()
	fri := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC) // a Friday
	for _, tc := range []struct {
		name      string
		freq      string
		wd, min   int
		now, last time.Time
		j         time.Duration
		want      time.Time
	}{
		{"later today", FrequencyDaily, 0, 630, fri, time.Time{}, 0, time.Date(2026, 12, 4, 10, 30, 0, 0, time.UTC)},
		{"passed today", FrequencyDaily, 0, 540, fri, time.Time{}, 0, time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)},
		{"within lead", FrequencyDaily, 0, 600, fri, time.Time{}, 0, time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)},
		{"jitter early", FrequencyDaily, 0, 630, fri, time.Time{}, -5 * time.Minute,
			time.Date(2026, 12, 4, 10, 25, 0, 0, time.UTC)},
		{"jitter into the past", FrequencyDaily, 0, 603, fri, time.Time{}, -5 * time.Minute,
			time.Date(2026, 12, 5, 9, 58, 0, 0, time.UTC)},
		{"min gap", FrequencyDaily, 0, 630, fri, fri.Add(-10 * time.Minute), 0,
			time.Date(2026, 12, 5, 10, 30, 0, 0, time.UTC)},
		{"weekly Monday", FrequencyWeekly, 1, 120, fri, time.Time{}, 0, time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC)},
		{"weekly today later", FrequencyWeekly, 5, 720, fri, time.Time{}, 0, time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)},
		{"weekly today passed", FrequencyWeekly, 5, 60, fri, time.Time{}, 0, time.Date(2026, 12, 11, 1, 0, 0, 0, time.UTC)},
	} {
		if got := nextRun(tc.freq, tc.wd, tc.min, tc.now, tc.last, tc.j); !got.Equal(tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	for range 200 {
		if j := jitter(); j < -maxJitter || j > maxJitter {
			t.Fatalf("jitter %v", j)
		}
	}
}

// TestScheduleWrites: only workspace admins create, change, pause, resume
// and delete schedules; edit members read them; the range is checked at
// save; at most four; every write and refusal is audited; another
// workspace's schedule is not found (T9.8 Decisions 1 and 2; T12, T18,
// T33).
func TestScheduleWrites(t *testing.T) {
	t.Parallel()
	e, _ := schedEnv(t)
	ctx := t.Context()

	if _, err := e.CreateSchedule(ctx, "admin", e.a, daily1030); !errors.Is(err, ErrNoRanges) {
		t.Fatalf("no ranges: %v", err)
	}
	e.allow(t, e.a, "10.0.0.0/24")
	for _, user := range []string{"ops", "viewer"} {
		if _, err := e.CreateSchedule(ctx, user, e.a, daily1030); !errors.Is(err, rbac.ErrForbidden) {
			t.Fatalf("%s creates: %v", user, err)
		}
	}
	if _, err := e.CreateSchedule(ctx, "nobody", e.a, daily1030); !errors.Is(err, rbac.ErrNotMember) {
		t.Fatalf("non-member creates: %v", err)
	}
	if got := e.last(t, ActionScheduleCreate); got.result != "failure" || !strings.Contains(got.details, "not_member") {
		t.Fatalf("refusal event %+v", got)
	}
	for _, tc := range []struct {
		in   ScheduleInput
		want error
	}{
		{ScheduleInput{CIDR: "10.0.1.0/24", Frequency: "daily", Time: "10:30"}, ErrOutOfRange},
		{ScheduleInput{CIDR: "10.0.0.0/21", Frequency: "daily", Time: "10:30"}, ErrTooLarge},
		{ScheduleInput{CIDR: "10.0.0.0/24", Frequency: "daily", Time: "25:00"}, ErrInvalidSchedule},
	} {
		if _, err := e.CreateSchedule(ctx, "admin", e.a, tc.in); !errors.Is(err, tc.want) {
			t.Errorf("%+v: %v, want %v", tc.in, err, tc.want)
		}
	}
	sc, err := e.CreateSchedule(ctx, "admin", e.a, daily1030)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 4, 10, 30, 0, 0, time.UTC); !sc.NextRunAt.Equal(want) || sc.CreatedBy != "admin" {
		t.Fatalf("created %+v", sc)
	}
	got := e.last(t, ActionScheduleCreate)
	if got.result != "success" || got.user != "admin" || got.target != "discovery_schedule:"+sc.ID ||
		!strings.Contains(got.details, `"cidr":"10.0.0.0/26"`) || !strings.Contains(got.details, `"time":"10:30"`) {
		t.Fatalf("create event %+v", got)
	}
	for i := 1; i < MaxSchedules; i++ {
		if _, err := e.CreateSchedule(ctx, "admin", e.a, daily1030); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.CreateSchedule(ctx, "admin", e.a, daily1030); !errors.Is(err, ErrTooManySchedules) {
		t.Fatalf("fifth: %v", err)
	}

	// Operators read; B's admin sees none of A's and cannot touch them.
	if list, err := e.Schedules(ctx, "ops", e.a); err != nil || len(list) != MaxSchedules {
		t.Fatalf("ops list %d %v", len(list), err)
	}
	if _, err := e.Schedules(ctx, "viewer", e.a); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer list: %v", err)
	}
	if list, err := e.Schedules(ctx, "admin", e.b); err != nil || len(list) != 0 {
		t.Fatalf("B list %d %v", len(list), err)
	}
	weekly := ScheduleInput{CIDR: "10.0.0.64/26", Frequency: FrequencyWeekly, Weekday: 1, Time: "02:00"}
	if _, err := e.UpdateSchedule(ctx, "admin", e.b, sc.ID, weekly); err == nil {
		t.Fatal("updated A's schedule through B")
	}
	if err := e.PauseSchedule(ctx, "admin", e.b, sc.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("paused A's schedule through B: %v", err)
	}
	if err := e.DeleteSchedule(ctx, "admin", e.b, sc.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted A's schedule through B: %v", err)
	}
	if err := e.PauseSchedule(ctx, "ops", e.a, sc.ID); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("ops pauses: %v", err)
	}

	// Update: rechecked, and the updater becomes the creator.
	e.roles()["admin2/"+e.a] = "admin"
	if _, err := e.UpdateSchedule(ctx, "admin2", e.a, sc.ID,
		ScheduleInput{CIDR: "10.9.0.0/26", Frequency: "daily", Time: "01:00"}); !errors.Is(err, ErrOutOfRange) {
		t.Fatalf("update out of range: %v", err)
	}
	up, err := e.UpdateSchedule(ctx, "admin2", e.a, sc.ID, weekly)
	if err != nil {
		t.Fatal(err)
	}
	if up.CreatedBy != "admin2" || !up.NextRunAt.Equal(time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC)) {
		t.Fatalf("updated %+v", up)
	}
	if got := e.last(t, ActionScheduleUpdate); got.result != "success" ||
		!strings.Contains(got.details, `"previous_creator":"admin"`) {
		t.Fatalf("update event %+v", got)
	}

	// Pause, pause again, resume, delete.
	if err := e.PauseSchedule(ctx, "admin", e.a, sc.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.PauseSchedule(ctx, "admin", e.a, sc.ID); !errors.Is(err, ErrScheduleState) {
		t.Fatalf("pause twice: %v", err)
	}
	if p := e.sched(t, e.a, sc.ID); !p.Paused || p.PauseReason != PausedByAdmin || !p.NextRunAt.IsZero() {
		t.Fatalf("paused %+v", p)
	}
	res, err := e.ResumeSchedule(ctx, "admin", e.a, sc.ID)
	if err != nil || res.Paused || res.CreatedBy != "admin" {
		t.Fatalf("resumed %+v %v", res, err)
	}
	if err := e.DeleteSchedule(ctx, "admin", e.a, sc.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.DeleteSchedule(ctx, "admin", e.a, sc.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
	for _, action := range []string{ActionSchedulePause, ActionScheduleResume, ActionScheduleDelete} {
		if got := e.events(t, action); len(got) == 0 {
			t.Errorf("no %s event", action)
		}
	}
}

// TestScheduledRun: a due schedule runs an ordinary scan with no user,
// audited with trigger schedule, its ID and creator; the first run has no
// baseline; the next marks new and changed addresses, which the badge
// counts until the run is opened; nothing is added to the inventory
// (T9.8 Decisions 4 to 6).
func TestScheduledRun(t *testing.T) {
	t.Parallel()
	e, sp := schedEnv(t)
	ctx := t.Context()
	e.allow(t, e.a, "10.0.0.0/24")
	sc, err := e.CreateSchedule(ctx, "admin", e.a, daily1030)
	if err != nil {
		t.Fatal(err)
	}
	e.tick(ctx) // not due yet
	if runs, _ := e.Runs(ctx, "ops", e.a); len(runs) != 0 {
		t.Fatalf("ran early: %d", len(runs))
	}
	e.advance(30 * time.Minute)
	e.tick(ctx)
	first := e.sched(t, e.a, sc.ID)
	if first.LastRunID == "" || !first.NextRunAt.Equal(time.Date(2026, 12, 5, 10, 30, 0, 0, time.UTC)) {
		t.Fatalf("after run %+v", first)
	}
	r := e.wait(t, e.a, first.LastRunID)
	if r.Status != StatusDone || r.Trigger != TriggerSchedule || r.ScheduleID != sc.ID ||
		r.ScheduleCreator != "admin" || r.CreatedBy != "" || r.Baseline || r.Found != 4 || r.New != 0 || !r.Seen {
		t.Fatalf("first run %+v", r)
	}
	for _, action := range []string{ActionScan, ActionScanEnd} {
		got := e.last(t, action)
		if got.user != "" || got.ws != e.a || !strings.Contains(got.details, `"trigger":"schedule"`) ||
			!strings.Contains(got.details, `"schedule_id":"`+sc.ID+`"`) ||
			!strings.Contains(got.details, `"schedule_creator":"admin"`) || strings.Contains(got.details, "secret-banner") {
			t.Fatalf("%s event %+v", action, got)
		}
	}
	e.tick(ctx) // ran already: nothing more today
	if runs, _ := e.Runs(ctx, "ops", e.a); len(runs) != 1 {
		t.Fatalf("ran twice: %d", len(runs))
	}

	sp.set(&changedProber{})
	e.advance(24 * time.Hour)
	e.tick(ctx)
	second := e.sched(t, e.a, sc.ID)
	r = e.wait(t, e.a, second.LastRunID)
	if !r.Baseline || r.New != 1 || r.Changed != 1 || r.Seen {
		t.Fatalf("second run %+v", r)
	}
	marks := map[string]string{}
	for _, row := range r.Rows {
		switch {
		case row.New:
			marks[row.Address] = "new"
		case row.Changed:
			marks[row.Address] = "changed"
		}
	}
	if len(marks) != 2 || marks["10.0.0.50"] != "new" || marks["10.0.0.20"] != "changed" {
		t.Fatalf("marks %v", marks)
	}
	if got := e.last(t, ActionScanEnd); !strings.Contains(got.details, `"new":1`) ||
		!strings.Contains(got.details, `"changed":1`) {
		t.Fatalf("end event %+v", got)
	}
	if n, err := e.Unseen(ctx, "ops", e.a); err != nil || n != 2 {
		t.Fatalf("unseen %d %v", n, err)
	}
	if n, err := e.Unseen(ctx, "ops", e.b); err != nil || n != 0 {
		t.Fatalf("B unseen %d %v", n, err)
	}
	if _, err := e.Unseen(ctx, "viewer", e.a); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer unseen: %v", err)
	}
	if err := e.MarkSeen(ctx, "ops", e.b, r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("seen through B: %v", err)
	}
	if err := e.MarkSeen(ctx, "ops", e.a, r.ID); err != nil {
		t.Fatal(err)
	}
	if n, _ := e.Unseen(ctx, "ops", e.a); n != 0 {
		t.Fatalf("unseen after open %d", n)
	}
	if have, _ := e.inv.EndpointAddresses(ctx, e.a); len(have) != 0 {
		t.Fatalf("inventory changed: %v", have)
	}

	// A new CIDR drops the baseline: the next run marks nothing.
	if _, err := e.UpdateSchedule(ctx, "admin", e.a, sc.ID,
		ScheduleInput{CIDR: "10.0.0.0/25", Frequency: FrequencyDaily, Time: "10:30"}); err != nil {
		t.Fatal(err)
	}
	e.advance(24 * time.Hour)
	e.tick(ctx)
	r = e.wait(t, e.a, e.sched(t, e.a, sc.ID).LastRunID)
	if r.Baseline || r.New != 0 {
		t.Fatalf("after CIDR change %+v", r)
	}
}

// TestScheduleSkips: a range removed skips the run as outside_ranges and
// shows the schedule blocked, audited once a day; a run missed while the
// server was down is skipped, not caught up; a busy slot waits up to 30
// minutes, then skips (T9.8 Decisions 2 and 3).
func TestScheduleSkips(t *testing.T) {
	t.Parallel()
	e, _ := schedEnv(t)
	ctx := t.Context()
	e.allow(t, e.a, "10.0.0.0/24")
	sc, err := e.CreateSchedule(ctx, "admin", e.a, daily1030)
	if err != nil {
		t.Fatal(err)
	}

	// Range removed.
	if err := e.RemoveRange(ctx, "admin", e.a, "10.0.0.0/24"); err != nil {
		t.Fatal(err)
	}
	if !e.sched(t, e.a, sc.ID).Blocked {
		t.Fatal("not blocked")
	}
	e.advance(30 * time.Minute)
	e.tick(ctx)
	got := e.sched(t, e.a, sc.ID)
	if got.LastSkip != SkipOutsideRanges || got.LastRunID != "" ||
		!got.NextRunAt.Equal(time.Date(2026, 12, 5, 10, 30, 0, 0, time.UTC)) {
		t.Fatalf("after skip %+v", got)
	}
	ev := e.last(t, ActionScheduleSkip)
	if ev.user != "" || ev.result != "failure" || !strings.Contains(ev.details, `"reason":"outside_ranges"`) ||
		!strings.Contains(ev.details, `"schedule_creator":"admin"`) {
		t.Fatalf("skip event %+v", ev)
	}
	// A second skip within 24 hours of the first is not audited again;
	// one after them is.
	if _, err := e.db.ExecContext(ctx, `UPDATE discovery_schedules SET next_run_at = ? WHERE id = ?`,
		stamp(e.clock().Add(time.Hour)), sc.ID); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Hour)
	e.tick(ctx)
	if got := e.sched(t, e.a, sc.ID); got.LastSkipAt != e.clock() {
		t.Fatalf("second skip %+v", got)
	}
	if n := len(e.events(t, ActionScheduleSkip)); n != 1 {
		t.Fatalf("skip events %d", n)
	}
	e.advance(24 * time.Hour)
	e.tick(ctx)
	if n := len(e.events(t, ActionScheduleSkip)); n != 2 {
		t.Fatalf("skip events %d", n)
	}
	if runs, _ := e.Runs(ctx, "ops", e.a); len(runs) != 0 {
		t.Fatalf("ran outside ranges: %d", len(runs))
	}

	// Missed: the server was down past the run time.
	e.allow(t, e.a, "10.0.0.0/24")
	next := e.sched(t, e.a, sc.ID).NextRunAt
	e.mu.Lock()
	e.now = next.Add(3 * time.Hour)
	e.mu.Unlock()
	e.tick(ctx)
	got = e.sched(t, e.a, sc.ID)
	if got.LastSkip != SkipMissed || got.LastRunID != "" || !got.NextRunAt.After(e.clock()) {
		t.Fatalf("missed %+v", got)
	}

	// Busy: a user scan holds the workspace's slot.
	e.mu.Lock()
	e.now = got.NextRunAt
	e.mu.Unlock()
	block := make(chan struct{})
	e.prober.block = block
	run, err := e.Start(ctx, "ops", e.a, "10.0.0.0/28")
	if err != nil {
		t.Fatal(err)
	}
	e.tick(ctx)
	e.advance(20 * time.Minute)
	e.tick(ctx)
	got = e.sched(t, e.a, sc.ID)
	if got.LastSkip != SkipMissed || got.LastRunID != "" || !got.NextRunAt.Equal(e.clock().Add(-20*time.Minute)) {
		t.Fatalf("waiting %+v", got)
	}
	e.advance(11 * time.Minute)
	e.tick(ctx)
	got = e.sched(t, e.a, sc.ID)
	if got.LastSkip != SkipBusy || got.LastRunID != "" || !got.NextRunAt.After(e.clock()) {
		t.Fatalf("busy %+v", got)
	}
	close(block)
	e.wait(t, e.a, run.ID)
}

// TestScheduleBusyThenRuns: a run waiting on a busy slot starts once the
// slot frees within 30 minutes.
func TestScheduleBusyThenRuns(t *testing.T) {
	t.Parallel()
	e, _ := schedEnv(t)
	ctx := t.Context()
	e.allow(t, e.a, "10.0.0.0/24")
	sc, err := e.CreateSchedule(ctx, "admin", e.a, daily1030)
	if err != nil {
		t.Fatal(err)
	}
	block := make(chan struct{})
	e.prober.block = block
	run, err := e.Start(ctx, "ops", e.a, "10.0.0.0/28")
	if err != nil {
		t.Fatal(err)
	}
	e.advance(30 * time.Minute)
	e.tick(ctx)
	if got := e.sched(t, e.a, sc.ID); got.LastRunID != "" {
		t.Fatalf("ran while busy %+v", got)
	}
	close(block)
	e.wait(t, e.a, run.ID)
	e.advance(10 * time.Minute)
	e.tick(ctx)
	got := e.sched(t, e.a, sc.ID)
	if got.LastRunID == "" || got.LastSkip != "" {
		t.Fatalf("after slot freed %+v", got)
	}
	e.wait(t, e.a, got.LastRunID)
}

// TestScheduleCreatorRevoked: a run whose creator is no longer a
// workspace admin pauses the schedule instead, audited with reason
// creator_revoked; an admin's resume makes them the creator (T9.8
// Decision 1).
func TestScheduleCreatorRevoked(t *testing.T) {
	t.Parallel()
	e, _ := schedEnv(t)
	ctx := t.Context()
	e.allow(t, e.a, "10.0.0.0/24")
	e.roles()["boss/"+e.a] = "admin"
	sc, err := e.CreateSchedule(ctx, "boss", e.a, daily1030)
	if err != nil {
		t.Fatal(err)
	}
	e.roles()["boss/"+e.a] = "operator" // demoted
	e.advance(30 * time.Minute)
	e.tick(ctx)
	got := e.sched(t, e.a, sc.ID)
	if !got.Paused || got.PauseReason != CreatorRevoked || got.LastRunID != "" || !got.NextRunAt.IsZero() {
		t.Fatalf("after demotion %+v", got)
	}
	ev := e.last(t, ActionSchedulePause)
	if ev.user != "" || !strings.Contains(ev.details, `"pause_reason":"creator_revoked"`) ||
		!strings.Contains(ev.details, `"schedule_creator":"boss"`) {
		t.Fatalf("pause event %+v", ev)
	}
	if runs, _ := e.Runs(ctx, "ops", e.a); len(runs) != 0 {
		t.Fatalf("ran for a demoted creator: %d", len(runs))
	}
	if _, err := e.ResumeSchedule(ctx, "boss", e.a, sc.ID); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("demoted resumes: %v", err)
	}
	delete(e.roles(), "boss/"+e.a) // removed from the workspace
	res, err := e.ResumeSchedule(ctx, "admin", e.a, sc.ID)
	if err != nil || res.CreatedBy != "admin" {
		t.Fatalf("resume %+v %v", res, err)
	}
	if got := e.last(t, ActionScheduleResume); !strings.Contains(got.details, `"previous_creator":"boss"`) {
		t.Fatalf("resume event %+v", got)
	}
	e.advance(24 * time.Hour)
	e.tick(ctx)
	got = e.sched(t, e.a, sc.ID)
	if got.LastRunID == "" {
		t.Fatalf("after resume %+v", got)
	}
	e.wait(t, e.a, got.LastRunID)
}

// TestScheduleLimitAndReady: a workspace's scheduled runs stop at 24 a
// day, user starts are not spent, and nothing runs while not ready (the
// locked desktop); a time missed while locked is skipped.
func TestScheduleLimitAndReady(t *testing.T) {
	t.Parallel()
	e, _ := schedEnv(t)
	ctx := t.Context()
	e.allow(t, e.a, "10.0.0.0/24")
	sc, err := e.CreateSchedule(ctx, "admin", e.a, daily1030)
	if err != nil {
		t.Fatal(err)
	}
	ready := false
	e.cfg.Ready = func(context.Context) bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return ready
	}
	e.advance(30 * time.Minute)
	e.tick(ctx)
	if got := e.sched(t, e.a, sc.ID); got.LastRunID != "" || got.LastSkip != "" {
		t.Fatalf("ran while locked %+v", got)
	}
	e.advance(time.Hour)
	e.mu.Lock()
	ready = true
	e.mu.Unlock()
	e.tick(ctx)
	if got := e.sched(t, e.a, sc.ID); got.LastSkip != SkipMissed || got.LastRunID != "" {
		t.Fatalf("after unlock %+v", got)
	}

	next := e.sched(t, e.a, sc.ID).NextRunAt
	e.mu.Lock()
	e.now = next
	e.mu.Unlock()
	e.Service.mu.Lock()
	ts := make([]time.Time, scheduledPerDay)
	for i := range ts {
		ts[i] = next.Add(-time.Hour)
	}
	e.scheduled[e.a] = ts
	e.Service.mu.Unlock()
	e.tick(ctx)
	if got := e.sched(t, e.a, sc.ID); got.LastSkip != SkipLimit || got.LastRunID != "" {
		t.Fatalf("over the daily limit %+v", got)
	}
	e.Service.mu.Lock()
	n := len(e.starts)
	e.Service.mu.Unlock()
	if n != 0 {
		t.Fatalf("user starts spent: %d", n)
	}
}

// TestScheduledRunShutdown: closing the service mid-run ends the scheduled
// run cancelled with reason shutdown, its events still naming the
// schedule, and stops the loop.
func TestScheduledRunShutdown(t *testing.T) {
	t.Parallel()
	e, _ := schedEnv(t)
	ctx := t.Context()
	e.allow(t, e.a, "10.0.0.0/24")
	sc, err := e.CreateSchedule(ctx, "admin", e.a, daily1030)
	if err != nil {
		t.Fatal(err)
	}
	e.prober.block = make(chan struct{})
	e.advance(30 * time.Minute)
	e.StartSchedules()
	deadline := time.Now().Add(10 * time.Second)
	for e.sched(t, e.a, sc.ID).LastRunID == "" {
		if time.Now().After(deadline) {
			t.Fatal("the loop did not run the schedule")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := e.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := e.last(t, ActionScanEnd)
	if !strings.Contains(got.details, `"reason":"shutdown"`) || !strings.Contains(got.details, `"trigger":"schedule"`) {
		t.Fatalf("end event %+v", got)
	}
	e.StartSchedules() // after Close: no loop
}

// dueNow reads the schedule as the tick would.
func (e *env) dueNow(t *testing.T, ws, id string) Schedule {
	t.Helper()
	sc, err := e.schedule(t.Context(), e.db.DB, ws, id)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

// TestScheduleClaimIsAtomic: a pause, a change of creator or a run that
// lands between the tick's read and the start leaves nothing started, so a
// run never follows a pause and never runs twice for one time (review M1).
func TestScheduleClaimIsAtomic(t *testing.T) {
	t.Parallel()
	e, _ := schedEnv(t)
	ctx := t.Context()
	e.allow(t, e.a, "10.0.0.0/24")
	e.roles()["admin2/"+e.a] = "admin"
	sc, err := e.CreateSchedule(ctx, "admin", e.a, daily1030)
	if err != nil {
		t.Fatal(err)
	}
	e.advance(30 * time.Minute)
	stale := e.dueNow(t, e.a, sc.ID)
	if err := e.PauseSchedule(ctx, "admin", e.a, sc.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.due(ctx, stale, e.clock()); err != nil {
		t.Fatal(err)
	}
	if runs, _ := e.Runs(ctx, "ops", e.a); len(runs) != 0 {
		t.Fatalf("ran after a pause: %d", len(runs))
	}

	// Resumed by another admin: the old read names the old creator.
	if _, err := e.ResumeSchedule(ctx, "admin2", e.a, sc.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(ctx, `UPDATE discovery_schedules SET next_run_at = ? WHERE id = ?`,
		stale.next, sc.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.due(ctx, stale, e.clock()); err != nil {
		t.Fatal(err)
	}
	if runs, _ := e.Runs(ctx, "ops", e.a); len(runs) != 0 {
		t.Fatalf("ran for a replaced creator: %d", len(runs))
	}

	// The same read twice: one run only.
	fresh := e.dueNow(t, e.a, sc.ID)
	if err := e.due(ctx, fresh, e.clock()); err != nil {
		t.Fatal(err)
	}
	id := e.sched(t, e.a, sc.ID).LastRunID
	e.wait(t, e.a, id)
	if err := e.due(ctx, fresh, e.clock()); err != nil {
		t.Fatal(err)
	}
	if runs, _ := e.Runs(ctx, "ops", e.a); len(runs) != 1 {
		t.Fatalf("ran twice for one time: %d", len(runs))
	}
}

// TestScheduleRecreateKeepsGap: deleting and re-creating a schedule of the
// same CIDR does not run it again within the hour (review L4).
func TestScheduleRecreateKeepsGap(t *testing.T) {
	t.Parallel()
	e, _ := schedEnv(t)
	ctx := t.Context()
	e.allow(t, e.a, "10.0.0.0/24")
	sc, err := e.CreateSchedule(ctx, "admin", e.a, daily1030)
	if err != nil {
		t.Fatal(err)
	}
	e.advance(30 * time.Minute)
	e.tick(ctx)
	e.wait(t, e.a, e.sched(t, e.a, sc.ID).LastRunID)
	if err := e.DeleteSchedule(ctx, "admin", e.a, sc.ID); err != nil {
		t.Fatal(err)
	}
	again, err := e.CreateSchedule(ctx, "admin", e.a, ScheduleInput{CIDR: daily1030.CIDR, Frequency: "daily", Time: "10:35"})
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 5, 10, 35, 0, 0, time.UTC); !again.NextRunAt.Equal(want) {
		t.Fatalf("re-created next run %v, want %v", again.NextRunAt, want)
	}
}

// TestScheduledRunStopsWhenLocked: a scheduled run in flight is cancelled
// at the first tick after the desktop locks (review L5).
func TestScheduledRunStopsWhenLocked(t *testing.T) {
	t.Parallel()
	e, _ := schedEnv(t)
	ctx := t.Context()
	e.allow(t, e.a, "10.0.0.0/24")
	sc, err := e.CreateSchedule(ctx, "admin", e.a, daily1030)
	if err != nil {
		t.Fatal(err)
	}
	var locked atomic.Bool
	e.cfg.Ready = func(context.Context) bool { return !locked.Load() }
	e.prober.block = make(chan struct{})
	e.advance(30 * time.Minute)
	e.tick(ctx)
	id := e.sched(t, e.a, sc.ID).LastRunID
	if id == "" {
		t.Fatal("did not run")
	}
	locked.Store(true)
	e.tick(ctx)
	if r := e.wait(t, e.a, id); r.Status != StatusCancelled {
		t.Fatalf("after lock %+v", r)
	}
}
