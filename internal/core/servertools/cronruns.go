package servertools

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/servertools/cron"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// RunState is what the journal says about a job's last run. Cron records that
// it started a job, but seldom how it ended, so nothing here says "ok".
type RunState string

// States. None: the journal has cron's messages back to LastRun.Since, and
// none of this job.
const (
	RunStarted RunState = "started"
	RunFailed  RunState = "failed"
	RunNone    RunState = "none"
	RunUnknown RunState = "unknown"
)

// LastRun is a job's last run.
type LastRun struct {
	State RunState
	At    time.Time
	Exit  int64 // of a failed one
	// Since is how far back the journal was read.
	Since time.Time
}

func setLast(lines []JobLine, of func(JobLine) LastRun) {
	for i := range lines {
		if lines[i].Kind == cron.Job || lines[i].Kind == cron.Off {
			r := of(lines[i])
			lines[i].Last = &r
		}
	}
}

// lastRuns looks up the jobs' last runs. Whoever cannot read cron's messages
// gets "unknown", never a guess, and so does everyone when the reading fails:
// the jobs are shown all the same.
func (s *Service) lastRuns(ctx context.Context, c *conn, lines []JobLine) {
	unknown := func(JobLine) LastRun { return LastRun{State: RunUnknown} }
	setLast(lines, unknown)
	reach := c.probe.journal
	if len(lines) == 0 || reach == JournalNone || reach == JournalOwn && !s.canRoot(c) {
		return
	}
	res, err := s.root(ctx, c, sshx.ToolCronRuns, false, nil, nil)
	if err != nil {
		return
	}
	runs, since, ok := parseCronRuns(string(res.Output), c.probe.user, s.hostNow(c))
	if !ok {
		return
	}
	setLast(lines, func(j JobLine) LastRun {
		l := cron.ParseLine(j.Raw, false)
		run, _, _ := cron.SplitInput(l.Command)
		// Cron logs what it hands to the shell; some versions the whole line.
		for _, text := range []string{run, l.Command} {
			if r, ok := runs[printed(text)]; ok {
				r.At, r.Since = r.At.In(c.probe.loc), since.In(c.probe.loc)
				return r
			}
		}
		return LastRun{State: RunNone, Since: since.In(c.probe.loc)}
	})
}

var (
	cronStart  = regexp.MustCompile(`(?s)^\(([^)]{1,64})\) CMD \((?:\[\d+\] )?(.*)\)$`)
	cronFailed = regexp.MustCompile(`^\(CRON\) error \(grandchild #(\d{1,10}) failed with exit status (\d{1,3})\)$`)
)

// parseCronRuns reads the newest run of each command of user. ok is false if
// cron wrote nothing at all, which says nothing about a job.
func parseCronRuns(out, user string, now time.Time) (map[string]LastRun, time.Time, bool) {
	oldest, rest, ok := strings.Cut(out, "@@LRT:runs@@\n")
	if !ok {
		return nil, time.Time{}, false
	}
	since := now.Add(-7 * 24 * time.Hour)
	if e, at, ok := cronEntry(oldest); ok && e != "" && at.After(since) {
		since = at
	}
	runs := map[string]LastRun{}
	failed := map[string]int64{} // by process ID, newer than what follows
	spoke := false
	for line := range strings.Lines(rest) {
		text, at, ok := cronEntry(line)
		if !ok {
			continue
		}
		if m := cronFailed.FindStringSubmatch(text); m != nil {
			failed[m[1]] = number(m[2])
			continue
		}
		m := cronStart.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		spoke = true
		pid := entryPID(line)
		exit, bad := failed[pid]
		delete(failed, pid)
		if m[1] != user {
			continue
		}
		cmd := strings.TrimRight(m[2], " \t")
		if _, newer := runs[cmd]; newer {
			continue
		}
		r := LastRun{State: RunStarted, At: at}
		if bad {
			r.State, r.Exit = RunFailed, exit
		}
		runs[cmd] = r
	}
	return runs, since.UTC(), spoke
}

func cronEntry(line string) (string, time.Time, bool) {
	var e journalEntry
	if json.Unmarshal([]byte(line), &e) != nil {
		return "", time.Time{}, false
	}
	us, err := strconv.ParseInt(e.Time, 10, 64)
	if err != nil {
		return "", time.Time{}, false
	}
	return fieldText(e.Message), time.UnixMicro(us).UTC(), true
}

func entryPID(line string) string {
	var e struct {
		PID json.RawMessage `json:"_PID"`
	}
	if json.Unmarshal([]byte(line), &e) != nil {
		return ""
	}
	return fieldText(e.PID)
}

// printed is a command as cron writes it into its log.
func printed(cmd string) string {
	var b strings.Builder
	for _, c := range []byte(strings.TrimRight(cmd, " \t")) {
		switch {
		case c < ' ':
			b.WriteByte('^')
			b.WriteByte(c + '@')
		case c < 0x7f:
			b.WriteByte(c)
		case c == 0x7f:
			b.WriteString("^?")
		default:
			fmt.Fprintf(&b, "\\%03o", c)
		}
	}
	return b.String()
}
