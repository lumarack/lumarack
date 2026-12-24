// Package cron reads crontabs, says in plain words what their jobs do and
// when they run next, and changes one line at a time (R0.15, T188). It knows
// the syntax of Vixie cron and cronie. A line it does not understand is kept
// and shown as it is, never guessed.
package cron

import (
	"errors"
	"fmt"
	"math/bits"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kind says what a line of a crontab is.
type Kind string

// Kinds. Off is a job behind a comment sign.
const (
	Blank    Kind = "blank"
	Comment  Kind = "comment"
	Variable Kind = "variable"
	Job      Kind = "job"
	Off      Kind = "off"
	// NameLine is a comment that names the job right below it (R0.16).
	NameLine Kind = "name"
	Unknown  Kind = "unknown"
)

const (
	// MaxLine is the longest line that may be written: cron cuts or refuses
	// commands near 1,000 characters.
	MaxLine = 990
	// MaxLines bounds what is read; a longer crontab is not edited.
	MaxLines = 2000
)

// Schedule is when a job runs: a set bit for each minute, hour, day of the
// month, month and day of the week (Sunday is 0).
type Schedule struct {
	// Reboot: once each time cron starts with the system.
	Reboot                        bool
	Minute, Hour, Dom, Month, Dow uint64
	// These fields begin with "*". Cron looks at that sign, not at what the
	// field matches: it decides whether both days must fit or either, and how
	// a job behaves when the clock changes.
	minuteStar, hourStar, domStar, dowStar bool
}

type field struct {
	name     string
	min, max int
	names    []string
	first    int // value of names[0]
}

var fields = [5]field{
	{name: "minute", max: 59},
	{name: "hour", max: 23},
	{name: "day of the month", min: 1, max: 31},
	{name: "month", min: 1, max: 12, first: 1,
		names: []string{"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"}},
	{name: "day of the week", max: 7, names: []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}},
}

var shortcuts = map[string]string{
	"@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *", "@weekly": "0 0 * * 0",
	"@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *",
}

// SyntaxError is a schedule cron would refuse; its text is for the user and
// quotes at most a short part of the field.
type SyntaxError struct{ Msg string }

func (e *SyntaxError) Error() string { return e.Msg }

func bad(format string, args ...any) error { return &SyntaxError{Msg: fmt.Sprintf(format, args...)} }

// full is the set of every value from lo to hi.
func full(lo, hi int) uint64 {
	var s uint64
	for v := lo; v <= hi; v++ {
		s |= 1 << uint(v) // #nosec G115 -- 0 to 59
	}
	return s
}

func (f field) value(s string) (int, error) {
	for i, n := range f.names {
		if strings.EqualFold(s, n) {
			return i + f.first, nil
		}
	}
	if s == "" || len(s) > 2 || strings.Trim(s, "0123456789") != "" {
		return 0, bad("The %s has a value that is not understood: %q.", f.name, clip(s))
	}
	v, _ := strconv.Atoi(s)
	if v < f.min || v > f.max {
		return 0, bad("The %s must be from %d to %d, not %d.", f.name, f.min, f.max, v)
	}
	return v, nil
}

func clip(s string) string {
	if utf8.RuneCountInString(s) > 20 {
		return string([]rune(s)[:20]) + "…"
	}
	return s
}

// parse reads one field: a list of "*", values and ranges, each with an
// optional step.
func (f field) parse(s string) (uint64, error) {
	var set uint64
	for part := range strings.SplitSeq(s, ",") {
		rng, step, hasStep := strings.Cut(part, "/")
		if strings.ContainsRune(rng, '~') {
			return 0, bad("The %s uses a random time (~), which is not supported here.", f.name)
		}
		lo, hi := f.min, f.max
		if rng != "*" {
			from, to, isRange := strings.Cut(rng, "-")
			var err error
			if lo, err = f.value(from); err != nil {
				return 0, err
			}
			hi = lo
			if isRange {
				if hi, err = f.value(to); err != nil {
					return 0, err
				}
				if hi < lo {
					return 0, bad("The %s has a range that goes backwards: %q.", f.name, clip(rng))
				}
			} else if hasStep {
				return 0, bad("The %s has a step without a range: write a range such as %d-%d/2.", f.name, lo, f.max)
			}
		}
		by := 1
		if hasStep {
			n, err := strconv.Atoi(step)
			if err != nil || n < 1 || n > f.max || strings.Trim(step, "0123456789") != "" {
				return 0, bad("The %s has a step that is not understood: %q.", f.name, clip(step))
			}
			by = n
		}
		for v := lo; v <= hi; v += by {
			set |= 1 << uint(v) // #nosec G115 -- 0 to 59
		}
	}
	return set, nil
}

// ParseSchedule reads the time part of a job: five fields or a shortcut such
// as "@daily". Every error is a *SyntaxError.
func ParseSchedule(spec string) (Schedule, error) {
	spec = strings.TrimSpace(spec)
	if strings.HasPrefix(spec, "@") {
		if strings.EqualFold(spec, "@reboot") {
			return Schedule{Reboot: true}, nil
		}
		long, ok := shortcuts[strings.ToLower(spec)]
		if !ok {
			return Schedule{}, bad("The shortcut %q is not known.", clip(spec))
		}
		spec = long
	}
	parts := strings.FieldsFunc(spec, isSpace)
	if len(parts) != 5 {
		return Schedule{}, bad("A schedule has five parts: minute, hour, day of the month, month and day of the week.")
	}
	var sets [5]uint64
	for i, f := range fields {
		var err error
		if sets[i], err = f.parse(parts[i]); err != nil {
			return Schedule{}, err
		}
	}
	s := Schedule{Minute: sets[0], Hour: sets[1], Dom: sets[2], Month: sets[3], Dow: sets[4]}
	if s.Dow&(1<<7) != 0 { // 7 is Sunday, too
		s.Dow = s.Dow&^(1<<7) | 1
	}
	star := func(i int) bool { return parts[i][0] == '*' }
	s.minuteStar, s.hourStar, s.domStar, s.dowStar = star(0), star(1), star(2), star(4)
	return s, nil
}

func isSpace(r rune) bool { return r == ' ' || r == '\t' }

// matchesDay reports whether the job runs on a day of this month with this
// day of the week. When neither day field begins with "*", one that fits is
// enough; otherwise both must.
func (s Schedule) matchesDay(month, dom, dow int) bool {
	if s.Month&(1<<uint(month)) == 0 { // #nosec G115 -- 1 to 12
		return false
	}
	d, w := s.Dom&(1<<uint(dom)) != 0, s.Dow&(1<<uint(dow)) != 0 // #nosec G115 -- small
	if s.EitherDay() {
		return d || w
	}
	return d && w
}

// EitherDay reports whether the day of the month or the day of the week is
// enough.
func (s Schedule) EitherDay() bool { return !s.domStar && !s.dowStar }

func values(set uint64) []int {
	out := make([]int, 0, bits.OnesCount64(set))
	for ; set != 0; set &= set - 1 {
		out = append(out, bits.TrailingZeros64(set))
	}
	return out
}

// Line is one line of a crontab.
type Line struct {
	// Raw is the line without its line feed, byte for byte.
	Raw  string
	Kind Kind
	// Spec, User (system crontabs) and Command are a job's parts as written.
	Spec, User, Command string
	Schedule            Schedule
	// Name and Value are a variable's.
	Name, Value string
	// Problem says why a line is Unknown.
	Problem string
	// Title is a job's name, from the line above it, or a NameLine's.
	Title string
}

// A job's name is kept as a comment right above it, which every cron ignores.
const (
	namePrefix = "# Name: "
	// MaxName is the longest name, in characters.
	MaxName = 80
)

func nameOf(raw string) string {
	name, ok := strings.CutPrefix(raw, namePrefix)
	if !ok {
		return ""
	}
	return strings.TrimSpace(name)
}

// validName checks a name that is to be written.
func validName(name string) bool {
	return name != "" && name == strings.TrimSpace(name) && utf8.ValidString(name) && utf8.RuneCountInString(name) <= MaxName &&
		!strings.ContainsFunc(name, hidden)
}

// hidden reports whether r does not show, or breaks a line.
func hidden(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// Parse splits text into its lines. System crontabs (/etc/crontab and
// /etc/cron.d) name a user before the command.
func Parse(text string, system bool) []Line {
	if text == "" {
		return nil
	}
	raw := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	out := make([]Line, len(raw))
	for i, l := range raw {
		out[i] = ParseLine(l, system)
	}
	for i := 1; i < len(out); i++ {
		if k := out[i].Kind; k != Job && k != Off || out[i-1].Kind != Comment {
			continue
		}
		if name := nameOf(out[i-1].Raw); name != "" {
			out[i-1].Kind, out[i-1].Title, out[i].Title = NameLine, name, name
		}
	}
	return out
}

// ParseLine reads one line.
func ParseLine(raw string, system bool) Line {
	l := Line{Raw: raw}
	s := strings.TrimLeft(raw, " \t")
	switch {
	case strings.TrimRight(s, "\r") == "":
		l.Kind = Blank
		return l
	case s[0] == '#':
		if job := ParseLine(strings.TrimLeft(s, "# \t"), system); job.Kind == Job {
			job.Raw, job.Kind = raw, Off
			return job
		}
		l.Kind = Comment
		return l
	}
	if name, value, ok := variable(s); ok {
		l.Kind, l.Name, l.Value = Variable, name, value
		return l
	}
	spec, rest := splitSpec(s)
	sched, err := ParseSchedule(spec)
	if err != nil {
		l.Kind, l.Problem = Unknown, err.Error()
		return l
	}
	if system {
		user, cmd, _ := cutSpace(rest)
		l.User, rest = user, cmd
		if user == "" || cmd == "" {
			l.Kind, l.Problem, l.User = Unknown, "The user or the command is missing.", ""
			return l
		}
	}
	if strings.TrimRight(rest, " \t\r") == "" {
		l.Kind, l.Problem = Unknown, "The command is missing."
		return l
	}
	l.Kind, l.Spec, l.Command, l.Schedule = Job, spec, rest, sched
	return l
}

// cutSpace splits s at its first run of spaces.
func cutSpace(s string) (first, rest string, ok bool) {
	i := strings.IndexFunc(s, isSpace)
	if i < 0 {
		return s, "", false
	}
	return s[:i], strings.TrimLeft(s[i:], " \t"), true
}

// splitSpec cuts the time part from the rest of a job's line.
func splitSpec(s string) (spec, rest string) {
	n := 5
	if s[0] == '@' {
		n = 1
	}
	rest = s
	for range n {
		var ok bool
		if _, rest, ok = cutSpace(rest); !ok {
			return s, ""
		}
	}
	return strings.TrimRight(s[:len(s)-len(rest)], " \t"), rest
}

// variable reads NAME=value as cron does: a name without spaces, or in
// quotes, then "=".
func variable(s string) (name, value string, ok bool) {
	rest := ""
	if q := s[0]; q == '"' || q == '\'' {
		end := strings.IndexByte(s[1:], q)
		if end < 1 {
			return "", "", false
		}
		name, rest = s[1:1+end], s[2+end:]
	} else {
		i := strings.IndexAny(s, "= \t")
		if i < 1 {
			return "", "", false
		}
		name, rest = s[:i], s[i:]
	}
	rest = strings.TrimLeft(rest, " \t")
	if !strings.HasPrefix(rest, "=") {
		return "", "", false
	}
	value = strings.Trim(rest[1:], " \t\r")
	if n := len(value); n >= 2 && (value[0] == '"' || value[0] == '\'') && value[n-1] == value[0] {
		value = value[1 : n-1]
	}
	return name, value, true
}

// SplitInput separates what the shell runs from what it gets as input: cron
// ends the command at the first "%" without a backslash, and turns every
// later one into a line break.
func SplitInput(command string) (run, input string, has bool) {
	var b strings.Builder
	for i := 0; i < len(command); i++ {
		switch {
		case command[i] == '\\' && i+1 < len(command) && command[i+1] == '%':
			b.WriteByte('%')
			i++
		case command[i] == '%' && !has:
			run, has = b.String(), true
			b.Reset()
		case command[i] == '%':
			b.WriteByte('\n')
		default:
			b.WriteByte(command[i])
		}
	}
	if !has {
		return b.String(), "", false
	}
	return run, b.String(), true
}

// Errors of a change.
var (
	// ErrChanged: the line is not what the user saw.
	ErrChanged = errors.New("the crontab changed meanwhile")
	// ErrInvalidLine: not one line with one job.
	ErrInvalidLine = errors.New("not a valid job line")
	// ErrNotEditable: the crontab holds something that would not survive.
	ErrNotEditable = errors.New("the crontab cannot be edited here")
)

// ValidJob checks a line that is to be written: one job, on one line, with
// nothing in it that does not show.
func ValidJob(line string) (Line, error) {
	if len(line) > MaxLine {
		return Line{}, fmt.Errorf("%w: longer than %d bytes", ErrInvalidLine, MaxLine)
	}
	if !utf8.ValidString(line) {
		return Line{}, fmt.Errorf("%w: not UTF-8", ErrInvalidLine)
	}
	for _, r := range line {
		if r != '\t' && hidden(r) {
			return Line{}, fmt.Errorf("%w: a character that does not show", ErrInvalidLine)
		}
	}
	l := ParseLine(line, false)
	if l.Kind != Job {
		return l, ErrInvalidLine
	}
	return l, nil
}

// Op is a change of one line.
type Op string

// Changes.
const (
	Add     Op = "add"
	Replace Op = "replace"
	Remove  Op = "remove"
	TurnOff Op = "off"
	TurnOn  Op = "on"
)

// Edit changes one line of a user's crontab. Index counts lines from 0 and
// Old is the line as the user saw it; Add uses neither. Name is the job's name
// for Add and Replace: nil keeps what is there, "" takes it away. Remove takes
// the name along with its job.
type Edit struct {
	Op    Op
	Index int
	Old   string
	New   string
	Name  *string
}

// Apply returns text with e done and every other line byte for byte as it
// was; only a missing line feed at the very end is added, which cron needs.
func Apply(text string, e Edit) (string, error) {
	if strings.ContainsRune(text, 0) || !utf8.ValidString(text) || strings.Count(text, "\n") >= MaxLines {
		return "", ErrNotEditable
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	named := ""
	if e.Name != nil && *e.Name != "" {
		if e.Op != Add && e.Op != Replace || !validName(*e.Name) {
			return "", ErrInvalidLine
		}
		named = namePrefix + *e.Name + "\n"
	}
	if e.Op == Add {
		if _, err := ValidJob(e.New); err != nil {
			return "", err
		}
		return text + named + e.New + "\n", nil
	}
	lines := strings.SplitAfter(text, "\n")
	lines = lines[:len(lines)-1] // what follows the last line feed: nothing
	if e.Index < 0 || e.Index >= len(lines) || lines[e.Index] != e.Old+"\n" {
		return "", ErrChanged
	}
	kind := ParseLine(e.Old, false).Kind
	var line string
	switch e.Op {
	case Replace:
		if kind != Job && kind != Off && kind != Unknown {
			return "", ErrInvalidLine
		}
		if _, err := ValidJob(e.New); err != nil {
			return "", err
		}
		line = e.New + "\n"
	case Remove:
		if kind != Job && kind != Off && kind != Unknown {
			return "", ErrInvalidLine
		}
	case TurnOff:
		if kind != Job {
			return "", ErrInvalidLine
		}
		line = "# " + e.Old + "\n"
	case TurnOn:
		if kind != Off {
			return "", ErrInvalidLine
		}
		line = turnOn(e.Old) + "\n"
	default:
		return "", ErrInvalidLine
	}
	lines[e.Index] = line
	if e.Op == Remove || e.Op == Replace && e.Name != nil {
		if i := e.Index - 1; i >= 0 && kind != Unknown && nameOf(strings.TrimSuffix(lines[i], "\n")) != "" {
			lines[i] = named
		} else {
			lines[e.Index] = named + line
		}
	}
	return strings.Join(lines, ""), nil
}

// turnOn takes back what TurnOff did, or every comment sign before a job that
// was commented out by hand.
func turnOn(line string) string {
	if on := strings.TrimPrefix(line, "# "); ParseLine(on, false).Kind == Job {
		return on
	}
	return strings.TrimLeft(line, "# \t")
}
