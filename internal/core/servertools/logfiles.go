package servertools

import (
	"context"
	"path"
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

// LogFile is a regular file below /var/log.
type LogFile struct {
	Path    string
	Size    int64
	Changed time.Time
	// Readable: the login can read it, or root can and sudo is on.
	Readable bool
	// Kind is "text" (by its name), "compressed" or "binary".
	Kind string
}

// LogFiles are the files found, newest first.
type LogFiles struct {
	Files []LogFile
	// Hidden folders could not be looked into; Cut: there are more files.
	Hidden int
	Cut    bool
}

const (
	maxLogFiles = 1000
	logRoot     = "/var/log/"
)

// logPath is a path the page may name: below /var/log, without a step up and
// without characters that do not show. The script checks the open file again.
func logPath(p string) bool {
	return len(p) <= 1000 && strings.HasPrefix(p, logRoot) && len(p) > len(logRoot) && path.Clean(p) == p && utf8.ValidString(p) &&
		!strings.ContainsFunc(p, func(r rune) bool { return unicode.IsControl(r) || !unicode.IsPrint(r) })
}

var binaryLogs = []string{"wtmp", "btmp", "lastlog", "faillog", "tallylog"}

func logKind(p string) string {
	base := path.Base(p)
	switch strings.ToLower(path.Ext(base)) {
	case ".gz", ".xz", ".bz2", ".zst", ".lz4", ".lzma", ".zip", ".z", ".tgz":
		return "compressed"
	case ".journal", ".db", ".sqlite", ".pcap":
		return "binary"
	}
	if name, _, _ := strings.Cut(base, "."); slices.Contains(binaryLogs, name) || strings.HasSuffix(base, ".journal~") {
		return "binary"
	}
	return "text"
}

// LogFiles lists the files below /var/log.
func (s *Service) LogFiles(ctx context.Context, who Caller) (LogFiles, error) {
	var out LogFiles
	err := s.with(ctx, who, false, func(c *conn) error {
		if err := s.viewed(ctx, c, "log_files"); err != nil {
			return err
		}
		res, err := s.root(ctx, c, sshx.ToolLogFiles, false, nil, nil)
		if err != nil {
			return err
		}
		if res.Status != 0 {
			return ErrUnavailable
		}
		out, err = parseLogFiles(string(res.Output))
		return err
	})
	return out, err
}

func parseLogFiles(text string) (LogFiles, error) {
	first, rest, ok := strings.Cut(text, "\n")
	hidden, err := strconv.Atoi(strings.TrimSpace(first))
	if !ok || err != nil || hidden < 0 {
		return LogFiles{}, sshx.ErrToolOutput
	}
	out := LogFiles{Files: []LogFile{}, Hidden: hidden}
	entries := strings.Split(rest, "\x00")
	for _, e := range entries[:len(entries)-1] { // what follows the last NUL is cut off, or nothing
		f := strings.SplitN(e, " ", 3)
		if len(f) != 3 || len(f[0]) < 2 || !logPath(f[2]) {
			continue
		}
		sec, _, _ := strings.Cut(f[1], ".")
		at, size := number(sec), number(f[0][1:])
		if at < 0 || at > 1<<40 || size < 0 {
			continue
		}
		out.Files = append(out.Files, LogFile{Path: f[2], Size: size, Changed: time.Unix(at, 0).UTC(), Readable: f[0][0] == 'r', Kind: logKind(f[2])})
	}
	slices.SortStableFunc(out.Files, func(a, b LogFile) int { return b.Changed.Compare(a.Changed) })
	out.Cut = strings.TrimRight(entries[len(entries)-1], "\n") != ""
	if len(out.Files) > maxLogFiles {
		out.Files, out.Cut = out.Files[:maxLogFiles], true
	}
	return out, nil
}

// LogFileQuery asks for the last Lines lines of a file, or with After (a Log's
// Next) for those that came since.
type LogFileQuery struct {
	Path   string
	Lines  int
	After  string
	Search string
}

// filePlace is a file's Next: its inode, and how much of it was read.
var filePlace = regexp.MustCompile(`^([0-9]{1,20}):([0-9]{1,18})$`)

// LogFile reads a file below /var/log.
func (s *Service) LogFile(ctx context.Context, who Caller, q LogFileQuery) (Log, error) {
	place := []string{"", "", ""}
	if q.After != "" {
		if place = filePlace.FindStringSubmatch(q.After); place == nil {
			return Log{}, ErrInput
		}
	}
	if !logPath(q.Path) || !validLines(q.Lines) || !validSearch(q.Search) {
		return Log{}, ErrInput
	}
	if logKind(q.Path) != "text" {
		return Log{}, ErrBinary
	}
	var out Log
	err := s.with(ctx, who, false, func(c *conn) error {
		if err := s.readLog(ctx, c, "file", q.Path); err != nil {
			return err
		}
		res, err := s.root(ctx, c, sshx.ToolLogFile, false, []string{q.Path, strconv.Itoa(q.Lines), place[1], place[2], q.Search}, nil)
		if err != nil {
			return err
		}
		switch res.Status {
		case 0:
			out, err = parseLogFile(string(res.Output), q, place[1], place[2])
			return err
		case 42:
			return ErrUnreadable
		case 47:
			return ErrBinary
		}
		return ErrGone // also a link, or anything else that is not that file
	})
	return out, err
}

func parseLogFile(out string, q LogFileQuery, inode, from string) (Log, error) {
	head, body, ok := strings.Cut(out, "\n")
	f := strings.Fields(head)
	if !ok || len(f) != 3 || !filePlace.MatchString(f[0]+":"+f[1]) {
		return Log{}, sshx.ErrToolOutput
	}
	size, start := number(f[1]), number(f[2])
	if start < 0 || start > size {
		return Log{}, sshx.ErrToolOutput
	}
	if looksBinary(body) {
		return Log{}, ErrBinary
	}
	goesOn := q.After != "" && f[0] == inode && f[2] == from
	l := Log{Lines: []LogLine{}, Next: f[0] + ":" + f[1], Cut: start > 0 && !goesOn}
	if q.Search == "" || goesOn {
		// A last line that is not finished yet comes with the next answer.
		if i := strings.LastIndexByte(body, '\n') + 1; i < len(body) && len(body)-i < maxLogText && (goesOn || i > 0) {
			l.Next = f[0] + ":" + strconv.FormatInt(size-int64(len(body)-i), 10)
			body = body[:i]
		}
		if start > 0 && !goesOn { // the first line is cut
			_, body, _ = strings.Cut(body, "\n")
		}
	}
	for line := range strings.Lines(body) {
		line = strings.TrimRight(line, "\r\n")
		if q.Search != "" && !containsFold(termtext.Line(line), q.Search) && !containsFold(line, q.Search) {
			continue
		}
		l.Lines = append(l.Lines, LogLine{Text: logText(line), Priority: -1})
	}
	if lines, cut := newest(l.Lines, q.Lines); cut {
		l.Lines, l.Cut = lines, true
	}
	return l, nil
}

// looksBinary: more than one in ten characters of the beginning is no text.
func looksBinary(s string) bool {
	s = s[:min(len(s), 4096)]
	n, bad := 0, 0
	for i, r := range s {
		if len(s) == 4096 && i > len(s)-utf8.UTFMax {
			break // a character cut in half
		}
		n++
		if r == utf8.RuneError || unicode.IsControl(r) && r != '\n' && r != '\t' && r != '\r' && r != 0x1b {
			bad++
		}
	}
	return n > 0 && bad*10 > n
}
