package runbook

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/sshx"
)

// ErrParam means a parameter value was refused, or one is missing or
// unknown. The error names the parameter, never its value.
var ErrParam = errors.New("a parameter value is not valid")

// ErrTooLong means a step's final text is longer than sshx allows.
var ErrTooLong = errors.New("the expanded step is too long")

// Quote returns s as one single-quoted POSIX shell word: every single quote
// in s is closed, escaped and reopened. Inside single quotes the shell
// interprets nothing, so the word is
// one argument whatever s holds (T10.2 Decision 2, T75).
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ValidValue reports whether v is acceptable for p: it matches p's
// pattern in full, or, with no pattern, it is one line of at most 256
// bytes without control or invisible characters. An empty value is only
// accepted by a pattern that matches it.
func (p Param) ValidValue(v string) bool {
	// A backslash is refused whatever the pattern: a login shell that is
	// not POSIX (fish) reads it inside single quotes, which would end the
	// quote. Hosts need a POSIX login shell for the connecting user.
	if len(v) > MaxValueBytes || !cleanLine(v) || strings.Contains(v, `\`) {
		return false
	}
	// Without a pattern a value cannot start with "-": it would be read as
	// an option. A pattern is the admin's explicit choice.
	if p.re == nil && strings.HasPrefix(v, "-") {
		return false
	}
	if p.re != nil {
		return p.re.MatchString(v)
	}
	return v != ""
}

// destValue is what a parameter in a copy destination may hold: path
// characters with no shell meaning, since the destination reaches a shell
// under sudo (T10.2b must still quote it with Quote).
var destValue = regexp.MustCompile(`^[A-Za-z0-9._/-]*$`)

// Resolved is a step with its parameters expanded: the text that runs and
// is shown in the preview, byte for byte.
type Resolved struct {
	Name    string
	Sudo    bool
	Timeout time.Duration
	// Command is the exact command exec receives for a run step, with the
	// sudo wrapper if the step has one. "" for a copy step.
	Command string
	// File, Dest and Mode are a copy step's file name, expanded
	// destination and mode. "" for a run step.
	File, Dest, Mode string
}

// Expand replaces every {{param}} with values and returns each step's
// final text. Every declared parameter needs exactly one value that
// passes ValidValue, and no other value is accepted. A value in a run step
// becomes one single-quoted word; a sudo step is then quoted again as one
// word of "sudo -n -- sh -c", so neither a value nor a quote in the step
// can end the outer quote. A value in a copy destination is put in as it
// is, and the whole destination must then be an absolute path with no .
// or .. component (it is quoted when it reaches a shell, by sshx).
// Replacement is one pass: a value is never expanded again.
func (s Spec) Expand(values map[string]string) ([]Resolved, error) {
	for k := range values {
		if !s.hasParam(k) {
			return nil, fmt.Errorf("%w: unknown parameter", ErrParam)
		}
	}
	for _, p := range s.Params {
		v, ok := values[p.Name]
		if !ok || !p.ValidValue(v) {
			return nil, fmt.Errorf("%w: %s", ErrParam, p.Name)
		}
	}
	out := make([]Resolved, 0, len(s.Steps))
	for _, st := range s.Steps {
		r := Resolved{Name: st.Name, Sudo: st.Sudo, Timeout: st.Timeout}
		if st.Copy != nil {
			r.File, r.Mode = st.Copy.File, st.Copy.Mode
			for _, m := range placeholderRe.FindAllStringSubmatch(st.Copy.Dest, -1) {
				if !destValue.MatchString(values[m[1]]) {
					return nil, fmt.Errorf("%w: %s", ErrParam, m[1])
				}
			}
			r.Dest = placeholderRe.ReplaceAllStringFunc(st.Copy.Dest, func(m string) string {
				return values[m[2:len(m)-2]]
			})
			if err := checkDest(r.Dest); err != nil {
				return nil, fmt.Errorf("%w: destination", ErrParam)
			}
		} else {
			cmd := placeholderRe.ReplaceAllStringFunc(st.Run, func(m string) string {
				return Quote(values[m[2:len(m)-2]])
			})
			if st.Sudo {
				cmd = "sudo -n -- sh -c " + Quote(cmd)
			}
			if !sshx.ValidCommand(cmd) {
				return nil, ErrTooLong
			}
			r.Command = cmd
		}
		out = append(out, r)
	}
	return out, nil
}

func (s Spec) hasParam(name string) bool {
	for _, p := range s.Params {
		if p.Name == name {
			return true
		}
	}
	return false
}
