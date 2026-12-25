package schedule

import (
	"errors"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/fleet"
)

var tonight = Timing{Name: "restart", Once: "2026-12-25T03:00", Zone: "Europe/Berlin", Notify: true} // 02:00 UTC

// TestOnce: it runs one time, stays with its history and is off (T216).
func TestOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x := e.make(tonight)
	if x.State != Active || x.Cron != "" || x.Once != tonight.Once || x.Words != "Once, on 2026-12-25 at 03:00" || !x.Next.Equal(time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v", x)
	}
	e.at(1, 59)
	if len(e.runs.started) != 0 {
		t.Fatal("too early")
	}
	e.at(2, 0)
	e.at(2, 1)
	e.now = e.now.Add(24 * time.Hour)
	e.at(2, 0)
	if len(e.runs.started) != 1 {
		t.Fatalf("%d runs", len(e.runs.started))
	}
	if err := e.runs.callers[0].Session(t.Context()); err != nil {
		t.Errorf("being done cut its own run: %v", err)
	}
	e.over("run-1", 0)
	y, log := e.get(x.ID)
	if y.State != Paused || y.Reason != Done || !y.Next.IsZero() || len(log) != 1 || log[0].Result != "ok" || log[0].RunID != "run-1" {
		t.Errorf("%+v, %+v", y, log)
	}
	if err := e.s.Resume(t.Context(), ann, e.ws, x.ID, fleet.Confirm{}); !errors.Is(err, ErrPast) {
		t.Errorf("resumed at a time that is over: %v", err)
	}
	// A new time turns it on again, and so does a repeating one.
	later := tonight
	later.Once = "2026-12-27T03:00"
	if y, err := e.s.Save(t.Context(), ann, e.ws, x.ID, "", later, fleet.Confirm{}); err != nil || y.State != Active || y.Reason != "" || y.Next.IsZero() {
		t.Errorf("a new time: %+v, %v", y, err)
	}
	if y, err := e.s.Save(t.Context(), ann, e.ws, x.ID, "", nightly, fleet.Confirm{}); err != nil || y.Once != "" || y.Cron != nightly.Cron {
		t.Errorf("a repeating time: %+v, %v", y, err)
	}
}

// TestOnceMissed: what was missed is shown and never made up by itself.
func TestOnceMissed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x := e.make(tonight)
	e.at(2, 4)
	e.at(2, 5)
	y, log := e.get(x.ID)
	if len(e.runs.started) != 0 || y.State != Paused || y.Reason != Missed || len(log) != 1 || log[0].Result != Missed || len(e.out.said) != 1 {
		t.Fatalf("%d runs, %+v, %+v, said %q", len(e.runs.started), y, log, e.out.said)
	}
	if n, err := e.s.RunNow(t.Context(), ann, e.ws, x.ID, fleet.Confirm{}); err != nil || n != "run-1" {
		t.Fatalf("run now: %q, %v", n, err)
	}
	if y, _ := e.get(x.ID); y.Reason != Done || y.State != Paused {
		t.Errorf("after run now: %+v", y)
	}
	// With the vault sealed at that time, too.
	e = newEnv(t)
	x = e.make(tonight)
	e.v.Seal()
	e.at(2, 0)
	e.at(2, 4)
	var state, reason string
	if err := e.db.QueryRowContext(t.Context(), `SELECT state, reason FROM run_schedules WHERE id = ?`, x.ID).Scan(&state, &reason); err != nil || state != string(Paused) || reason != Missed {
		t.Errorf("sealed: %s %s, %v", state, reason, err)
	}
}

// TestOnceStops: the rules of every schedule hold for its one time (T207).
func TestOnceStops(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x := e.make(tonight)
	e.users["ann"] = true
	e.at(2, 0)
	delete(e.users, "ann")
	if y, _ := e.get(x.ID); y.State != Stopped || y.Reason != OwnerLost || len(e.runs.started) != 0 {
		t.Errorf("without its owner: %+v", y)
	}

	// No free place: it waits, then is left out.
	e = newEnv(t)
	x = e.make(tonight)
	e.runs.err = fleet.ErrRunning
	e.at(2, 0)
	if y, log := e.get(x.ID); y.State != Active || len(log) != 0 {
		t.Fatalf("while it waits: %+v, %+v", y, log)
	}
	e.at(2, 31)
	if y, _ := e.get(x.ID); y.State != Paused || y.Reason != NoRoom {
		t.Errorf("after waiting: %+v", y)
	}

	// A crash after the time was taken does not run it again.
	e = newEnv(t)
	x = e.make(tonight)
	e.now = x.Next
	read, _ := e.get(x.ID)
	if n, err := e.s.claim(t.Context(), read, ""); err != nil || n == 0 {
		t.Fatal(err)
	}
	if err := e.s.Recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.s.Tick(t.Context())
	if y, log := e.get(x.ID); len(e.runs.started) != 0 || y.State != Paused || y.Reason != Failed || log[0].Result != "cancelled" || len(e.out.said) != 1 {
		t.Errorf("after a crash: %+v, %+v", y, log)
	}
}

// TestOnceCutOff: a run that had begun when the program ended did run (T216).
func TestOnceCutOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	x := e.make(tonight)
	e.now = x.Next
	read, _ := e.get(x.ID)
	if _, err := e.s.claim(t.Context(), read, ""); err != nil {
		t.Fatal(err)
	}
	if _, why, err := e.s.launch(t.Context(), read, false); why != "" || err != nil {
		t.Fatal(why, err)
	}
	e.exec(`UPDATE fleet_runs SET started_at = '2026-12-25T02:00:00.500000000Z', status = 'cancelled'`)
	if err := e.s.Recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	if y, _ := e.get(x.ID); y.Reason != Done || len(e.out.said) != 0 {
		t.Errorf("%+v, said %q", y, e.out.said)
	}
}

// TestOnceDestructive: a new time for one that ran turns it on, so it asks.
func TestOnceDestructive(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.runs.frozen.Destructive = true
	x := e.make(tonight)
	e.at(2, 0)
	e.over("run-1", 0)
	later := tonight
	later.Once = "2026-12-27T03:00"
	if _, err := e.s.Save(t.Context(), ann, e.ws, x.ID, "", later, fleet.Confirm{}); !errors.Is(err, fleet.ErrConfirmDestruct) {
		t.Errorf("without a word: %v", err)
	}
	if _, err := e.s.Save(t.Context(), ann, e.ws, x.ID, "", later, fleet.Confirm{Destructive: true}); err != nil {
		t.Error(err)
	}
	// Paused by a person before its time, it stays off.
	if err := e.s.Pause(t.Context(), "ann", e.ws, x.ID); err != nil {
		t.Fatal(err)
	}
	if y, err := e.s.Save(t.Context(), ann, e.ws, x.ID, "", later, fleet.Confirm{}); err != nil || y.State != Paused {
		t.Errorf("a pause ended by a new time: %+v, %v", y, err)
	}
}

func TestOnceTime(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		once, cron, zone, want string
		err                    error
	}{
		"a zone":                     {"2026-03-02T04:00", "", "Europe/Berlin", "2026-03-02T03:00:00Z", nil},
		"the same day":               {"2026-03-01T13:01", "", "Europe/Berlin", "2026-03-01T12:01:00Z", nil},
		"this minute":                {"2026-03-01T13:00", "", "Europe/Berlin", "", ErrPast},
		"the past":                   {"2025-03-02T04:00", "", "Europe/Berlin", "", ErrPast},
		"left out by the clock":      {"2026-03-29T02:30", "", "Europe/Berlin", "", ErrTime},
		"twice by the clock":         {"2026-10-25T02:30", "", "Europe/Berlin", "2026-10-25T00:30:00Z", nil},
		"twice, half an hour":        {"2026-04-05T01:45", "", "Australia/Lord_Howe", "2026-04-04T14:45:00Z", nil},
		"no such day":                {"2026-02-30T04:00", "", "UTC", "", ErrTime},
		"seconds":                    {"2026-03-02T04:00:00", "", "UTC", "", ErrTime},
		"another zone inside":        {"2026-03-02T04:0Z", "", "UTC", "", ErrTime},
		"too far away":               {"2036-03-02T04:00", "", "UTC", "", ErrTime},
		"with a cron line beside":    {"2026-03-02T04:00", "0 4 * * *", "UTC", "", ErrTime},
		"the zone of this computer":  {"2026-03-02T04:00", "", "Local", "", ErrTime},
		"a zone that does not exist": {"2026-03-02T04:00", "", "Mars/Base", "", ErrTime},
	} {
		words, next, err := Explain(Timing{Once: tc.once, Cron: tc.cron, Zone: tc.zone}, now)
		if !errors.Is(err, tc.err) || err == nil && (len(next) != 1 || next[0].UTC().Format(time.RFC3339) != tc.want || words == "") {
			t.Errorf("%s: %q, %v, %v", name, words, next, err)
		}
	}
}
