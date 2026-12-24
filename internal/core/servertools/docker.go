package servertools

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/termtext"
)

// Bounds of lists and logs.
const (
	maxContainers = 500
	// MaxLogLines is the most lines of one answer.
	MaxLogLines = 2000
	maxLogText  = 8 << 10
	// maxLogBytes bounds the text of one answer.
	maxLogBytes = 2 << 20
	maxSearch   = 200
)

// Container is one container. Names and the rest are the host's text, plain
// and cut.
type Container struct {
	ID, Name, Image, Status, Ports, Created, Project string
	// State is "running", "paused", "restarting", "exited", "created", "dead"
	// or "unknown".
	State string
}

var containerID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// docker is how Docker can be used now: a login that may not use it can with
// sudo.
func (s *Service) docker(c *conn) Docker {
	if c.probe.docker == DockerDenied && s.canRoot(c) {
		return DockerSudo
	}
	return c.probe.docker
}

func ready(d Docker) error {
	if d != DockerDirect && d != DockerSudo {
		return ErrUnavailable
	}
	return nil
}

// dockerRun runs one of Docker's scripts, as root only where Docker needs it.
func (s *Service) dockerRun(ctx context.Context, c *conn, op sshx.ToolOp, args []string) (sshx.ToolResult, error) {
	if s.docker(c) == DockerSudo {
		return s.root(ctx, c, op, true, args, nil)
	}
	return s.run(ctx, c, op, args, nil)
}

// Containers lists the host's containers, stopped ones included. more says
// that there are others.
func (s *Service) Containers(ctx context.Context, who Caller) (list []Container, more bool, err error) {
	err = s.with(ctx, who, false, func(c *conn) error {
		if err := ready(s.docker(c)); err != nil {
			return err
		}
		if err := s.viewed(ctx, c, "docker"); err != nil {
			return err
		}
		res, err := s.dockerRun(ctx, c, sshx.ToolContainers, nil)
		if err != nil {
			return err
		}
		if res.Status != 0 {
			return ErrUnavailable
		}
		if list, more, err = parseContainers(string(res.Output)); err != nil {
			return err
		}
		names := make(map[string]string, len(list))
		for _, x := range list {
			names[x.ID] = auditText(x.Name)
		}
		s.mu.Lock()
		c.names = names
		s.mu.Unlock()
		return nil
	})
	return list, more, err
}

func parseContainers(out string) ([]Container, bool, error) {
	list := []Container{}
	for line := range strings.Lines(out) {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var f []string
		if err := json.Unmarshal([]byte(line), &f); err != nil || len(f) != 7 || !containerID.MatchString(f[0]) {
			return nil, false, sshx.ErrToolOutput
		}
		if len(list) == maxContainers {
			return list, true, nil
		}
		list = append(list, Container{ID: f[0], Name: short(f[1]), Image: short(f[2]), Status: short(f[3]),
			Ports: cut(termtext.Line(f[4]), 500), Created: short(f[5]), Project: short(f[6]), State: containerState(f[3])})
	}
	return list, false, nil
}

func containerState(status string) string {
	switch {
	case strings.HasPrefix(status, "Up ") && strings.Contains(status, "(Paused)"):
		return "paused"
	case strings.HasPrefix(status, "Up "):
		return "running"
	case strings.HasPrefix(status, "Restarting"):
		return "restarting"
	case strings.HasPrefix(status, "Exited"):
		return "exited"
	case strings.HasPrefix(status, "Created"):
		return "created"
	case strings.HasPrefix(status, "Dead"), strings.HasPrefix(status, "Removal"):
		return "dead"
	}
	return "unknown"
}

// LogLine is one line of a log. Priority is the journal's, 0 (emergency) to 7
// (debug), or -1.
type LogLine struct {
	Time     time.Time // zero when unknown
	Source   string
	Text     string
	Priority int
}

// Log is a piece of a log, oldest first. Next continues it.
type Log struct {
	Lines []LogLine
	// Cut: there were more lines than asked for.
	Cut  bool
	Next string
}

// ContainerLogQuery asks for the last Lines lines of a container, or with
// After (a Log's Next) for those that came since.
type ContainerLogQuery struct {
	ID     string
	Lines  int
	After  string
	Search string
}

// validSearch accepts a short text without control characters.
func validSearch(s string) bool {
	if len(s) > maxSearch || !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, unicode.IsControl)
}

func validLines(n int) bool { return n >= 1 && n <= MaxLogLines }

// afterPattern is a container log's Next: the last line's time and how many
// lines of just that time were seen.
var afterPattern = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z) (\d{1,4})$`)

// ContainerLogs reads a container's log.
func (s *Service) ContainerLogs(ctx context.Context, who Caller, q ContainerLogQuery) (Log, error) {
	var out Log
	since, skip := "", 0
	if q.After != "" {
		m := afterPattern.FindStringSubmatch(q.After)
		if m == nil {
			return Log{}, ErrInput
		}
		since = m[1]
		skip, _ = strconv.Atoi(m[2])
	}
	if !containerID.MatchString(q.ID) || !validLines(q.Lines) || !validSearch(q.Search) {
		return Log{}, ErrInput
	}
	err := s.with(ctx, who, false, func(c *conn) error {
		if err := ready(s.docker(c)); err != nil {
			return err
		}
		if err := s.readLog(ctx, c, "container", q.ID); err != nil {
			return err
		}
		res, err := s.dockerRun(ctx, c, sshx.ToolContainerLogs,
			[]string{q.ID, strconv.Itoa(q.Lines), since, q.Search})
		if err != nil {
			return err
		}
		if res.Status != 0 {
			return statusError(res.Status)
		}
		out = parseContainerLog(string(res.Output), q, since, skip)
		return nil
	})
	return out, err
}

func parseContainerLog(out string, q ContainerLogQuery, since string, skip int) Log {
	l := Log{Lines: []LogLine{}, Next: q.After}
	n := 0
	for line := range strings.Lines(out) {
		n++
		stamp, text, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			// A message of Docker's, or a line cut at the front.
			if n > 1 || q.Search == "" && since == "" {
				l.Lines = append(l.Lines, LogLine{Text: logText(strings.TrimRight(line, "\r\n")), Priority: -1})
			}
			continue
		}
		text = logText(text)
		if q.Search != "" && !containsFold(text, q.Search) {
			continue
		}
		l.Lines = append(l.Lines, LogLine{Time: at, Text: text, Priority: -1})
	}
	l.Cut = n >= q.Lines
	if lines, cut := newest(l.Lines, q.Lines); cut {
		l.Lines, l.Cut = lines, true
	}
	// Docker sends the two streams of a container on their own.
	slices.SortStableFunc(l.Lines, func(a, b LogLine) int {
		if a.Time.IsZero() || b.Time.IsZero() {
			return 0
		}
		return a.Time.Compare(b.Time)
	})
	if from, err := time.Parse(time.RFC3339Nano, since); err == nil {
		seen := 0
		l.Lines = slices.DeleteFunc(l.Lines, func(x LogLine) bool {
			if x.Time.Equal(from) && seen < skip {
				seen++
				return true
			}
			return x.Time.Before(from) && !x.Time.IsZero()
		})
	}
	if last := len(l.Lines) - 1; last >= 0 && !l.Lines[last].Time.IsZero() {
		at, same := l.Lines[last].Time, 0
		for i := last; i >= 0 && l.Lines[i].Time.Equal(at); i-- {
			same++
		}
		if from, err := time.Parse(time.RFC3339Nano, since); err == nil && at.Equal(from) {
			same += skip
		}
		l.Next = at.UTC().Format(time.RFC3339Nano) + " " + strconv.Itoa(min(same, 9999))
	}
	return l
}

// newest keeps the last lines of a log, at most n and maxLogBytes of them.
func newest(lines []LogLine, n int) ([]LogLine, bool) {
	size, from := 0, len(lines)
	for from > 0 && len(lines)-from < n {
		if size += len(lines[from-1].Text) + len(lines[from-1].Source); size > maxLogBytes {
			break
		}
		from--
	}
	return lines[from:], from > 0
}

func logText(s string) string { return cut(termtext.Line(s), maxLogText) }

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

// statusError names a script's own status.
func statusError(status int) error {
	switch status {
	case 43:
		return ErrInput
	case 44:
		return ErrGone
	}
	return ErrFailed
}

// ChangeContainer starts, stops or restarts a container. The script looks for
// it by its full ID right before.
func (s *Service) ChangeContainer(ctx context.Context, who Caller, id, name, action string, confirm Confirm) error {
	if !containerID.MatchString(id) || action != "start" && action != "stop" && action != "restart" {
		return ErrInput
	}
	details := map[string]any{"tool": "docker", "action": action, "object": id}
	return s.changing(ctx, who, details, func(c *conn) error {
		if err := ready(s.docker(c)); err != nil {
			return err
		}
		// The name is the host's; one that only the caller gives says so.
		s.mu.Lock()
		known := c.names[id]
		s.mu.Unlock()
		if known != "" {
			details["name"] = known
		} else if name != "" {
			details["claimed_name"] = auditText(name)
		}
		if s.docker(c) == DockerSudo {
			details["root"] = s.how(c)
		}
		return s.change(ctx, c, confirm, details, func(ctx context.Context) error {
			res, err := s.dockerRun(ctx, c, sshx.ToolContainerChange, []string{id, action})
			if err == nil && res.Status != 0 {
				err = statusError(res.Status)
			}
			return err
		})
	})
}
