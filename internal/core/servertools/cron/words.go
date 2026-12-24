package cron

import (
	"fmt"
	"math/bits"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	weekdays = [7]string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}
	months   = [13]string{"", "January", "February", "March", "April", "May", "June", "July", "August", "September",
		"October", "November", "December"}
)

// and joins words as a sentence does: "a, b and c".
func and(w []string) string {
	switch len(w) {
	case 0:
		return ""
	case 1:
		return w[0]
	}
	return strings.Join(w[:len(w)-1], ", ") + " and " + w[len(w)-1]
}

// numbers lists values, a long list by its first ones and its last.
func numbers(v []int) string {
	w := make([]string, len(v))
	for i, n := range v {
		w[i] = strconv.Itoa(n)
	}
	if len(w) > 8 {
		return strings.Join(w[:4], ", ") + ", … and " + w[len(w)-1]
	}
	return and(w)
}

// run reports whether v is a run of neighbouring values of at least three.
func run(v []int) bool { return len(v) > 2 && v[len(v)-1]-v[0] == len(v)-1 }

// evenStep returns n when set is 0, n, 2n and so on through all of size, with
// the same distance around the end.
func evenStep(set uint64, size int) int {
	v := values(set)
	if len(v) < 2 || v[0] != 0 || size%len(v) != 0 {
		return 0
	}
	n := size / len(v)
	for i, x := range v {
		if x != i*n {
			return 0
		}
	}
	return n
}

func clock(h, m int) string { return fmt.Sprintf("%02d:%02d", h, m) }

// Words says when the schedule runs, as a sentence without its full stop:
// "Every Monday at 02:30".
func (s Schedule) Words() string {
	if s.Reboot {
		return "Each time the server starts"
	}
	if s.Never() {
		return "Never: this date does not exist"
	}
	times, at := s.times()
	days := s.days()
	switch {
	case at && days == "":
		return "Every day " + times
	case at:
		return days + " " + times
	case days == "":
		return times
	}
	return times + ", " + strings.ToLower(days[:1]) + days[1:]
}

// times says at which times of a day. at means that it reads "at …" and goes
// after the days.
func (s Schedule) times() (words string, at bool) {
	mins, hours := values(s.Minute), values(s.Hour)
	allHours := s.Hour == full(0, 23)
	during := "" // which hours, for something that happens within them
	switch {
	case allHours:
	case run(hours):
		during = " from " + clock(hours[0], 0) + " to " + clock(hours[len(hours)-1], 59)
	case len(hours) == 1:
		during = " from " + clock(hours[0], 0) + " to " + clock(hours[0], 59)
	default:
		during = " in the hours " + numbers(hours)
	}
	if step := evenStep(s.Minute, 60); step == 1 {
		return "Every minute" + during, false
	} else if step > 1 {
		return fmt.Sprintf("Every %d minutes%s", step, during), false
	}
	if len(mins)*len(hours) <= 6 {
		var w []string
		for _, h := range hours {
			for _, m := range mins {
				w = append(w, clock(h, m))
			}
		}
		return "at " + and(w), true
	}
	if len(mins) > 1 {
		return "At the minutes " + numbers(mins) + " of every hour" + during, false
	}
	past := ""
	if mins[0] != 0 {
		past = fmt.Sprintf(" at minute %d", mins[0])
	}
	if allHours {
		return "Every hour" + past, false
	}
	if step := evenStep(s.Hour, 24); step > 1 {
		return fmt.Sprintf("Every %d hours%s, starting at %s", step, past, clock(0, mins[0])), false
	}
	if run(hours) {
		return "Every hour from " + clock(hours[0], mins[0]) + " to " + clock(hours[len(hours)-1], mins[0]), false
	}
	return "At minute " + strconv.Itoa(mins[0]) + " of the hours " + numbers(hours), false
}

// days says on which days, or "" for every day.
func (s Schedule) days() string {
	allDom, allDow, allMonths := s.Dom == full(1, 31), s.Dow == full(0, 6), s.Month == full(1, 12)
	month := " of every month"
	inMonth := ""
	if !allMonths {
		var w []string
		for _, m := range values(s.Month) {
			w = append(w, months[m])
		}
		month, inMonth = " of "+and(w), " in "+and(w)
	}
	dom, dow := "", ""
	if !allDom {
		v := values(s.Dom)
		if len(v) == 1 {
			dom = "On day " + strconv.Itoa(v[0]) + month
			if n := bits.OnesCount64(s.Month); n == 1 {
				dom = "Every year on " + strconv.Itoa(v[0]) + inMonth[len(" in"):]
			}
		} else if run(v) {
			dom = fmt.Sprintf("On the days %d to %d%s", v[0], v[len(v)-1], month)
		} else {
			dom = "On the days " + numbers(v) + month
		}
	}
	if !allDow {
		v := values(s.Dow)
		// A week starts on Monday here.
		if v[0] == 0 {
			v = append(v[1:], 0)
		}
		var w []string
		for _, d := range v {
			w = append(w, weekdays[d])
		}
		switch {
		case s.Dow == full(1, 5):
			dow = "Monday to Friday"
		case len(v) > 2 && (v[len(v)-1]+6)%7-(v[0]+6)%7 == len(v)-1:
			dow = w[0] + " to " + w[len(w)-1]
		default:
			dow = and(w)
		}
	}
	every := "Every " + dow
	if strings.Contains(dow, " to ") {
		every = "Every day from " + dow
	}
	switch {
	case s.EitherDay() && !allDom && !allDow:
		return dom + ", and also " + strings.ToLower(every[:1]) + every[1:] + inMonth
	case s.EitherDay():
		// One of the two is every day, which is enough.
		if allMonths {
			return ""
		}
		return "Every day" + inMonth
	case dom != "" && dow != "":
		return dom + ", but only on a " + strings.ReplaceAll(dow, " and ", " or ")
	case dom != "":
		return dom
	case dow != "":
		return every + inMonth
	case !allMonths:
		return "Every day" + inMonth
	}
	return ""
}

// Warning is a hint at a common mistake. Level is "warn", or "info" for what
// is only good to know.
type Warning struct {
	Code, Level, Text string
}

// Env is what the lines above a job set.
type Env struct {
	// Path: PATH is set.
	Path bool
	// Zone is the value of CRON_TZ.
	Zone string
}

// EnvAt reads the variables that hold for the line at index.
func EnvAt(lines []Line, index int) Env {
	var e Env
	for _, l := range lines[:min(max(index, 0), len(lines))] {
		if l.Kind != Variable {
			continue
		}
		switch l.Name {
		case "PATH":
			e.Path = true
		case "CRON_TZ":
			e.Zone = l.Value
		}
	}
	return e
}

// builtins are words a shell knows without a file.
var builtins = []string{"cd", "test", "[", "echo", "exec", "export", "if", "for", "while", "case", "set", "umask", "ulimit",
	"true", "false", ":", ".", "eval", "wait", "trap", "read", "printf", "command", "exit", "("}

// Warnings names what is easily overlooked in a job.
func (l Line) Warnings(env Env, loc *time.Location, now time.Time) []Warning {
	if l.Kind != Job && l.Kind != Off {
		return nil
	}
	var out []Warning
	warn := func(code, text string) { out = append(out, Warning{code, "warn", text}) }
	info := func(code, text string) { out = append(out, Warning{code, "info", text}) }
	s := l.Schedule
	if s.Never() {
		warn("never", "This date never comes, so the job never runs.")
	}
	if !s.Reboot {
		if s.Minute == full(0, 59) {
			if s.Hour == full(0, 23) {
				warn("every_minute", "This runs every minute, 1,440 times a day. A run that takes longer overlaps with the next one.")
			} else {
				warn("every_minute", "This runs every minute of the chosen hours, not once an hour. Put a minute in the first field to run once.")
			}
		}
		if s.EitherDay() && s.Dom != full(1, 31) && s.Dow != full(0, 6) {
			warn("either_day", "Both a day of the month and a day of the week are set. Cron runs the job when either fits, not only when both do.")
		}
		if parts := strings.FieldsFunc(l.Spec, isSpace); len(parts) == 5 {
			for i, size := range []int{60, 24} {
				rng, step, ok := strings.Cut(parts[i], "/")
				if n, err := strconv.Atoi(step); ok && err == nil && rng == "*" && n > 0 && size%n != 0 {
					info("uneven", fmt.Sprintf("The step %d does not divide %d, so the last gap is shorter: it starts again at 0.", n, size))
				}
			}
		}
	}
	run, _, input := SplitInput(l.Command)
	if input {
		warn("percent", `A "%" without a backslash ends the command: the rest is sent to it as input. Write "\%" for a percent sign, for example in date +\%F.`)
	}
	if strings.HasSuffix(l.Raw, "\r") {
		warn("cr", "The line ends with a Windows line break, which becomes part of the command.")
	}
	word := firstWord(run)
	switch {
	case word == "" || slices.Contains(builtins, word) || strings.HasPrefix(word, "(") || strings.HasPrefix(word, "$"):
	case strings.Contains(word, "/") && !path.IsAbs(word) && !strings.HasPrefix(word, "~/"):
		warn("relative", "The path is relative. Cron starts in the home directory, so write the full path, beginning with /.")
	case !strings.Contains(word, "/") && !env.Path:
		info("path", fmt.Sprintf("Cron finds %q only in /usr/bin and /bin, unless a PATH line stands above. A full path is safer.", clip(word)))
	}
	if len(l.Raw) > MaxLine {
		warn("long", "The line is so long that cron may cut it.")
	}
	if s.changesWithClock(now, loc) {
		info("clock_change", "At this time of day the clock changes for summer or winter time. On those days cron may run the job later, or some versions twice or not at all.")
	}
	return out
}

// firstWord is the program a command starts, after NAME=value words.
func firstWord(cmd string) string {
	for _, w := range strings.Fields(cmd) {
		if name, _, ok := strings.Cut(w, "="); ok && name != "" && !strings.ContainsAny(name, "/$\"'([") {
			continue
		}
		return strings.Trim(w, `"';`)
	}
	return ""
}

// changesWithClock reports whether a fixed time falls into a clock change of
// the coming year.
func (s Schedule) changesWithClock(now time.Time, loc *time.Location) bool {
	if s.Reboot || s.minuteStar || s.hourStar || loc == nil {
		return false
	}
	t := now.In(loc)
	for range 4 {
		_, end := t.ZoneBounds()
		if end.IsZero() || end.Sub(now) > 366*24*time.Hour {
			return false
		}
		_, before := end.Add(-time.Second).Zone()
		_, after := end.Zone()
		// The wall clock from the earlier to the later side of the change.
		from, to := end.Add(-time.Second).Add(time.Second).In(time.FixedZone("", min(before, after))),
			end.In(time.FixedZone("", max(before, after)))
		for w := from; w.Format("15:04") != to.Format("15:04"); w = w.Add(time.Minute) {
			if s.Hour&(1<<uint(w.Hour())) != 0 && s.Minute&(1<<uint(w.Minute())) != 0 { // #nosec G115 -- small
				return true
			}
		}
		t = end
	}
	return false
}
