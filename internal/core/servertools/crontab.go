package servertools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/servertools/cron"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/termtext"
)

// nextRuns is how many runs of a job are shown.
const nextRuns = 5

// JobLine is one line of a crontab, explained.
type JobLine struct {
	Index int
	Kind  cron.Kind
	// Raw is the line byte for byte, which an edit names; Text is the same
	// without what does not show.
	Raw, Text string
	// Name is the job's, from the line above it.
	Name string
	// Last is a job's last run, as far as the journal tells; nil for others.
	Last *LastRun
	// The rest is a job's.
	Spec, User, Command, Input string
	Words                      string
	Runs                       []JobRun
	Warnings                   []cron.Warning
	Problem                    string
}

// JobRun is one run to come: in the server's zone, with a note at a clock
// change.
type JobRun struct {
	At   time.Time
	Zone string
	Note string
}

// Crontab is the login's own crontab.
type Crontab struct {
	User string
	// Allowed: the host lets the login have one.
	Allowed bool
	Lines   []JobLine
	// Hash names this content; an edit gives it back.
	Hash string
	// Editable: false for a crontab that would not survive an edit.
	Editable bool
	// Previous is the content before the last change made here, when it can
	// be brought back, and PreviousHash its name.
	Previous     *string
	PreviousHash string
	Zone         string
	ZoneFixed    bool
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// parts reads the script's framed answer: lines, and pieces that begin with
// their length.
type parts struct {
	s  string
	ok bool
}

func (p *parts) line() string {
	l, rest, ok := strings.Cut(p.s, "\n")
	p.ok = p.ok && ok
	p.s = rest
	return l
}

func (p *parts) part() string {
	n, err := strconv.Atoi(p.line())
	if err != nil || n < 0 || n >= len(p.s) || p.s[n] != '\n' {
		p.ok = false
		return ""
	}
	v := p.s[:n]
	p.s = p.s[n+1:]
	return v
}

// tab is a crontab as read from the host.
type tab struct {
	allowed        bool
	text, previous string
	kept, editable bool
}

func (s *Service) readTab(ctx context.Context, c *conn) (tab, error) {
	res, err := s.run(ctx, c, sshx.ToolCrontabRead, nil, nil)
	if err != nil {
		return tab{}, err
	}
	p := parts{s: string(res.Output) + "\n", ok: true}
	status, message := p.line(), strings.ToLower(p.part())
	if !p.ok {
		return tab{}, sshx.ErrToolOutput
	}
	switch {
	case status == "0":
	case strings.Contains(message, "no crontab for"), strings.Contains(message, "can't open") && strings.Contains(message, "no such file"):
		// None yet (the second is BusyBox's).
	case strings.Contains(message, "not allowed"), strings.Contains(message, "permission"), strings.Contains(message, "denied"):
		return tab{}, nil
	default:
		return tab{}, ErrUnavailable
	}
	if res.Status == 47 || res.Status == 41 { // a NUL, or too large
		return tab{}, ErrNotEditable
	}
	t := tab{allowed: true, text: p.part()}
	t.kept = p.line() == "yes"
	t.previous = p.part()
	if !p.ok || res.Status != 0 {
		return tab{}, sshx.ErrToolOutput
	}
	t.editable = utf8.ValidString(t.text) && strings.Count(t.text, "\n") < cron.MaxLines
	return t, nil
}

// Crontab reads and explains the login's crontab.
func (s *Service) Crontab(ctx context.Context, who Caller) (Crontab, error) {
	var out Crontab
	err := s.with(ctx, who, false, func(c *conn) error {
		if !c.probe.crontab {
			return ErrUnavailable
		}
		if err := s.viewed(ctx, c, "cron"); err != nil {
			return err
		}
		t, err := s.readTab(ctx, c)
		if err != nil {
			return err
		}
		out = s.explainTab(ctx, c, t)
		s.lastRuns(ctx, c, out.Lines)
		return nil
	})
	return out, err
}

func (s *Service) explainTab(ctx context.Context, c *conn, t tab) Crontab {
	out := Crontab{User: c.probe.user, Allowed: t.allowed, Hash: sum(t.text), Editable: t.editable, Zone: c.probe.zone,
		ZoneFixed: c.probe.fixed, Lines: s.explainer(ctx, c).lines(t.text, false)}
	if t.kept && t.previous != t.text && utf8.ValidString(t.previous) && len(t.previous) <= 256<<10 {
		out.Previous, out.PreviousHash = &t.previous, sum(t.previous)
	}
	return out
}

// maxExplained is how many jobs of one answer get their next runs, which take
// the most time to find.
const maxExplained = 300

// explainer explains the lines of one answer. A host chooses what it reads,
// so it does not do the same work twice, and stops at its bounds.
type explainer struct {
	ctx    context.Context
	p      probe
	now    time.Time
	left   int // lines
	jobs   int // jobs whose runs are looked for
	zones  map[string]*time.Location
	timing map[timingKey]timing
}

type timingKey struct{ spec, zone string }

type timing struct {
	words string
	runs  []JobRun
}

func (s *Service) explainer(ctx context.Context, c *conn) *explainer {
	return &explainer{ctx: ctx, p: c.probe, now: s.hostNow(c), left: cron.MaxLines, jobs: maxExplained,
		zones: map[string]*time.Location{}, timing: map[timingKey]timing{}}
}

// lines explains text, as far as the explainer's bounds allow.
func (e *explainer) lines(text string, system bool) []JobLine {
	// Cut before anything is read into lines.
	rest := text
	end := 0
	for range e.left {
		i := strings.IndexByte(rest[end:], '\n')
		if i < 0 {
			end = len(rest)
			break
		}
		end += i + 1
	}
	lines := cron.Parse(rest[:end], system)
	out := make([]JobLine, 0, len(lines))
	var env cron.Env
	for i, l := range lines {
		if e.ctx.Err() != nil {
			break
		}
		if l.Kind == cron.Variable {
			env = cron.EnvAt(lines, i+1)
		}
		j := e.line(l, env)
		j.Index = i
		out = append(out, j)
	}
	e.left -= len(out)
	return out
}

// zone is the time zone a CRON_TZ line names, or nil.
func (e *explainer) zone(name string) *time.Location {
	loc, ok := e.zones[name]
	if !ok {
		if zonePattern.MatchString(name) && name != "Local" {
			loc, _ = time.LoadLocation(name)
		}
		e.zones[name] = loc
	}
	return loc
}

func (e *explainer) line(l cron.Line, env cron.Env) JobLine {
	j := JobLine{Kind: l.Kind, Raw: l.Raw, Text: termtext.Line(l.Raw), Problem: termtext.Line(l.Problem), Name: termtext.Line(l.Title)}
	if l.Kind != cron.Job && l.Kind != cron.Off {
		return j
	}
	loc, zone := e.p.loc, ""
	j.Spec, j.User = l.Spec, termtext.Line(l.User)
	run, input, _ := cron.SplitInput(l.Command)
	j.Command, j.Input = termtext.Line(strings.TrimSpace(run)), termtext.Line(input)
	if env.Zone != "" {
		if !e.p.cronTZ {
			j.Warnings = append(j.Warnings, cron.Warning{Code: "cron_tz", Level: "warn",
				Text: "CRON_TZ stands above, but this host's cron does not know it: the job runs in the server's time zone."})
		} else if named := e.zone(env.Zone); named == nil {
			j.Warnings = append(j.Warnings, cron.Warning{Code: "cron_tz", Level: "warn",
				Text: "CRON_TZ names a time zone that is not known here. The times shown are the server's."})
		} else {
			loc, zone = named, env.Zone
		}
	}
	k := timingKey{l.Spec, zone}
	t, ok := e.timing[k]
	if !ok {
		t.words = l.Schedule.Words()
		if e.jobs > 0 {
			e.jobs--
			for _, r := range l.Schedule.Next(e.now, loc, nextRuns) {
				at := r.At.In(loc)
				name, _ := at.Zone()
				t.runs = append(t.runs, JobRun{At: at, Zone: name, Note: r.Note})
			}
			e.timing[k] = t
		} else if !l.Schedule.Reboot && !l.Schedule.Never() {
			j.Warnings = append(j.Warnings, cron.Warning{Code: "runs_skipped", Level: "info",
				Text: "There are so many jobs that the next runs are shown for the first ones only."})
		}
	}
	j.Words, j.Runs = t.words, t.runs
	j.Warnings = append(j.Warnings, l.Warnings(env, loc, e.now)...)
	return j
}

// CheckJob explains a line the user is writing, for the place of the line at
// index (or the end), without changing anything. An invalid one has a
// Problem.
func (s *Service) CheckJob(ctx context.Context, who Caller, line string) (JobLine, error) {
	if len(line) > 4*cron.MaxLine {
		return JobLine{}, ErrInput
	}
	var out JobLine
	err := s.with(ctx, who, false, func(c *conn) error {
		l, err := cron.ValidJob(line)
		if err != nil {
			out = JobLine{Kind: cron.Unknown, Raw: line, Text: termtext.Line(line), Problem: l.Problem}
			if out.Problem == "" {
				switch {
				case len(line) > cron.MaxLine:
					out.Problem = "The line is longer than cron takes."
				case l.Kind == cron.Comment || l.Kind == cron.Off || l.Kind == cron.Variable:
					out.Problem = "This is not a job. A job begins with its time, such as 30 2 * * 1."
				default:
					out.Problem = "The line holds a character that does not show, or is not one line."
				}
			}
			return nil //nolint:nilerr // the answer says what is wrong
		}
		out = s.explainer(ctx, c).line(l, cron.Env{})
		return nil
	})
	return out, err
}

// EditCrontab changes one line of the crontab that hash names. It reads the
// crontab again, changes only that line and writes it if nobody else did in
// between. It returns the new crontab.
func (s *Service) EditCrontab(ctx context.Context, who Caller, hash string, e cron.Edit, confirm Confirm) (Crontab, error) {
	return s.writeCrontab(ctx, who, string(e.Op), confirm, func(t tab) (string, error) {
		if !t.editable {
			return "", ErrNotEditable
		}
		if sum(t.text) != hash {
			return "", ErrChanged
		}
		next, err := cron.Apply(t.text, e)
		switch {
		case errors.Is(err, cron.ErrChanged):
			return "", ErrChanged
		case errors.Is(err, cron.ErrNotEditable):
			return "", ErrNotEditable
		case err != nil:
			return "", ErrInput
		}
		return next, nil
	})
}

// UndoCrontab brings back the content before the last change made here: the
// one with previousHash, in place of the one hash names. Doing it again takes
// it back.
func (s *Service) UndoCrontab(ctx context.Context, who Caller, hash, previousHash string, confirm Confirm) (Crontab, error) {
	return s.writeCrontab(ctx, who, "undo", confirm, func(t tab) (string, error) {
		if !t.kept || !utf8.ValidString(t.previous) {
			return "", ErrGone
		}
		if sum(t.text) != hash || sum(t.previous) != previousHash {
			return "", ErrChanged
		}
		return t.previous, nil
	})
}

func (s *Service) writeCrontab(ctx context.Context, who Caller, action string, confirm Confirm, next func(tab) (string, error)) (Crontab, error) {
	var out Crontab
	details := map[string]any{"tool": "cron", "action": action, "object": "crontab"}
	err := s.changing(ctx, who, details, func(c *conn) error {
		if !c.probe.crontab {
			return ErrUnavailable
		}
		t, err := s.readTab(ctx, c)
		if err != nil {
			return err
		}
		if !t.allowed {
			return ErrUnavailable
		}
		text, err := next(t)
		if err != nil {
			return err
		}
		if len(text) > 256<<10 {
			return ErrNotEditable
		}
		details["object"] = "crontab:" + c.probe.user
		err = s.change(ctx, c, confirm, details, func(ctx context.Context) error {
			res, err := s.run(ctx, c, sshx.ToolCrontabWrite, []string{sum(t.text), sum(text)}, []byte(text))
			if err != nil {
				return err
			}
			switch res.Status {
			case 0:
				return nil
			case 46:
				return ErrChanged
			case 47:
				return ErrNotEditable
			case 48:
				return ErrNoWayBack
			case 50: // written, but the host shows something else
				return ErrUnknownOutcome
			}
			return ErrFailed
		})
		if err != nil {
			return err
		}
		out = s.explainTab(ctx, c, tab{allowed: true, text: text, previous: t.text, kept: true, editable: true})
		s.lastRuns(ctx, c, out.Lines)
		return nil
	})
	return out, err
}

// SystemFile is a crontab of the system, shown only.
type SystemFile struct {
	Path     string
	Readable bool
	Lines    []JobLine
	Cut      bool
}

// SystemCron is what the system's cron runs.
type SystemCron struct {
	Files []SystemFile
	// Scripts are the files in /etc/cron.hourly, daily, weekly and monthly,
	// whose times stand in /etc/crontab or are anacron's.
	Scripts []string
	// Cut: there is more than was read.
	Cut  bool
	Zone string
}

// SystemCron reads /etc/crontab, /etc/cron.d and the names of the scripts in
// the periodic directories.
func (s *Service) SystemCron(ctx context.Context, who Caller) (SystemCron, error) {
	var out SystemCron
	err := s.with(ctx, who, false, func(c *conn) error {
		if err := s.viewed(ctx, c, "system_cron"); err != nil {
			return err
		}
		res, err := s.root(ctx, c, sshx.ToolSystemCron, false, nil, nil)
		if err != nil {
			return err
		}
		out = s.parseSystemCron(ctx, c, string(res.Output))
		return ctx.Err()
	})
	return out, err
}

func (s *Service) parseSystemCron(ctx context.Context, c *conn, text string) SystemCron {
	const maxFile = 64 << 10
	out := SystemCron{Files: []SystemFile{}, Scripts: []string{}, Zone: c.probe.zone}
	i := strings.LastIndex(text, "@@LRT:dirs@@\n")
	if i < 0 {
		out.Cut = true
		return out
	}
	files, dirs := parts{s: text[:i], ok: true}, parts{s: text[i+len("@@LRT:dirs@@\n"):], ok: true}
	e := s.explainer(ctx, c)
	for files.s != "" && len(out.Files) < 200 {
		name := files.part()
		readable := files.line() == "yes"
		body := files.part()
		if !files.ok {
			out.Cut = true
			break
		}
		f := SystemFile{Path: short(name), Readable: readable, Cut: len(body) > maxFile}
		body = strings.ToValidUTF8(body, "\ufffd")
		f.Lines = e.lines(body, true)
		if strings.Count(body, "\n") > len(f.Lines) {
			f.Cut = true
		}
		out.Files = append(out.Files, f)
	}
	for dirs.s != "" && len(out.Scripts) < 500 {
		name := dirs.part()
		if !dirs.ok {
			out.Cut = true
			break
		}
		out.Scripts = append(out.Scripts, short(name))
	}
	return out
}
