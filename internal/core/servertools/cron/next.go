package cron

import (
	"math/bits"
	"time"
)

// Notes of a run at a clock change.
const (
	// NoteSkipped: the time does not exist that day, so cron runs the job
	// right after the change.
	NoteSkipped = "skipped"
	// NoteTwice: the time comes twice that day and the job runs both times.
	NoteTwice = "twice"
	// NoteFirst: the time comes twice that day; the job runs the first time.
	NoteFirst = "first"
)

// Run is one time a job will run.
type Run struct {
	At   time.Time
	Note string
}

// maxDays is how far Next looks: 29 February on a given weekday can be 40
// years away (over 2100), any other date is nearer.
const maxDays = 41 * 366

// Next returns the next n runs after now in loc, the server's time zone.
// None means that the schedule names a date that never comes. Reboot
// schedules have no times.
//
// When the clock changes, it follows Vixie cron and cronie: a job at fixed
// times (neither the minute nor the hour begins with "*") runs once, also
// when its time is skipped or comes twice; the others follow the clock.
func (s Schedule) Next(now time.Time, loc *time.Location, n int) []Run {
	if s.Reboot || s.Minute == 0 || s.Hour == 0 || !s.possible() {
		return nil
	}
	now = now.In(loc)
	var out []Run
	y, m, d := now.Date()
	minutes, hours := values(s.Minute), values(s.Hour)
	for i := range maxDays {
		// Noon always exists and is on the right day.
		day := time.Date(y, m, d+i, 12, 0, 0, 0, time.UTC)
		if !s.matchesDay(int(day.Month()), day.Day(), int(day.Weekday())) {
			continue
		}
		var today []Run
		for _, h := range hours {
			for _, mnt := range minutes {
				today = append(today, s.at(day, h, mnt, loc)...)
			}
		}
		// A repeated hour puts later minutes before earlier ones.
		sortRuns(today)
		for _, r := range today {
			if !r.At.After(now) || len(out) > 0 && !r.At.After(out[len(out)-1].At) {
				continue
			}
			if out = append(out, r); len(out) == n {
				return out
			}
		}
	}
	return out
}

func sortRuns(rs []Run) {
	for i := 1; i < len(rs); i++ { // nearly sorted
		for j := i; j > 0 && rs[j].At.Before(rs[j-1].At); j-- {
			rs[j], rs[j-1] = rs[j-1], rs[j]
		}
	}
}

// at returns when the wall clock of loc shows h:mnt on day: once, not at all
// or twice.
func (s Schedule) at(day time.Time, h, mnt int, loc *time.Location) []Run {
	wall := time.Date(day.Year(), day.Month(), day.Day(), h, mnt, 0, 0, time.UTC)
	_, before := wall.Add(-24 * time.Hour).In(loc).Zone()
	_, after := wall.Add(24 * time.Hour).In(loc).Zone()
	shows := func(off int) (time.Time, bool) {
		t := wall.Add(-time.Duration(off) * time.Second).In(loc)
		_, have := t.Zone()
		return t, have == off
	}
	first, ok1 := shows(before)
	if before == after {
		return []Run{{At: first}}
	}
	second, ok2 := shows(after)
	fixed := !s.minuteStar && !s.hourStar
	switch {
	case ok1 && ok2 && fixed:
		return []Run{{At: first, Note: NoteFirst}}
	case ok1 && ok2:
		return []Run{{At: first, Note: NoteTwice}, {At: second, Note: NoteTwice}}
	case ok1:
		return []Run{{At: first}}
	case ok2:
		return []Run{{At: second}}
	case !fixed:
		return nil
	}
	// The clock jumps over it: the run comes at the end of the gap. first,
	// read with the offset from before, is just after the change.
	start, _ := first.ZoneBounds()
	return []Run{{At: start, Note: NoteSkipped}}
}

// possible reports whether any date fits.
func (s Schedule) possible() bool {
	if s.Month == 0 {
		return false
	}
	if s.EitherDay() && s.Dow != 0 {
		return true
	}
	days := map[int]int{2: 29, 4: 30, 6: 30, 9: 30, 11: 30}
	for _, m := range values(s.Month) {
		last, ok := days[m]
		if !ok {
			last = 31
		}
		if s.Dom != 0 && bits.TrailingZeros64(s.Dom) <= last {
			return true
		}
	}
	return false
}

// Never reports whether the job can never run, such as on 30 February.
func (s Schedule) Never() bool { return !s.Reboot && !s.possible() }
