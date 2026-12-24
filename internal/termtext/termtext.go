// Package termtext turns terminal output, which a host controls, into plain
// text (R0.15, T21, T187): escape sequences, control characters and invisible
// format characters never come through.
package termtext

import (
	"bufio"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// maxLine is how many characters of one line are kept before it is
	// written out.
	maxLine = 4 << 10
	// maxColumn is the furthest a sequence moves the cursor: wider than any
	// terminal, and little enough that few bytes cannot ask for much text.
	maxColumn = 1000
	// maxOutput and maxWork bound the text and the characters moved for it,
	// whatever the input asks for.
	maxOutput = 32 << 20
	maxWork   = 1 << 30
	// maxParams bounds the parameters of one sequence.
	maxParams = 32
	// FullScreen stands for what a full-screen program drew.
	FullScreen = "[full-screen program]"
	// Cut ends a text that would have been longer than maxOutput.
	Cut = "[cut: the text is too long]"
)

type state int

const (
	ground  state = iota
	escape        // after ESC
	charset       // after ESC and an intermediate byte: one more follows
	csi           // after ESC [
	text          // in an OSC, DCS, SOS, PM or APC string
	textEsc       // after ESC in such a string
)

// parser recognises escape sequences rune by rune.
type parser struct {
	state  state
	params []byte
}

// next takes one rune. It returns the rune when it is no part of a sequence,
// or the final byte of a finished CSI sequence, whose parameters are then in
// p.params.
func (p *parser) next(r rune) (plain bool, final rune) {
	if r == 0x18 || r == 0x1a { // CAN and SUB end any sequence
		p.state = ground
		return false, 0
	}
	switch p.state {
	case escape:
		switch {
		case r == '[':
			p.state, p.params = csi, p.params[:0]
		case r == ']' || r == 'P' || r == 'X' || r == '^' || r == '_':
			p.state = text
		case r >= 0x20 && r <= 0x2f:
			p.state = charset
		case r == 0x1b:
		default:
			p.state = ground
		}
		return false, 0
	case charset:
		if r < 0x20 || r > 0x2f {
			p.state = ground
		}
		return false, 0
	case csi:
		switch {
		case r == 0x1b:
			p.state = escape
		case r >= 0x40 && r <= 0x7e:
			p.state = ground
			return false, r
		case r >= 0x20 && r <= 0x3f:
			if len(p.params) < maxParams {
				p.params = append(p.params, byte(r)) // #nosec G115 -- 0x20 to 0x3f
			}
		case r < 0x20: // a control inside a sequence acts as outside it
			return true, 0
		default:
			p.state = ground
		}
		return false, 0
	case text:
		switch r {
		case 0x07, 0x9c:
			p.state = ground
		case 0x1b:
			p.state = textEsc
		}
		return false, 0
	case textEsc:
		p.state = text
		if r == '\\' {
			p.state = ground
		}
		return false, 0
	}
	switch r {
	case 0x1b:
		p.state = escape
	case 0x9b:
		p.state, p.params = csi, p.params[:0]
	case 0x90, 0x98, 0x9d, 0x9e, 0x9f:
		p.state = text
	default:
		return true, 0
	}
	return false, 0
}

// number is the first parameter of a CSI sequence, or def without one.
func (p *parser) number(def int) int {
	n, found := 0, false
	for _, c := range p.params {
		if c < '0' || c > '9' {
			break
		}
		found = true
		if n = n*10 + int(c-'0'); n > maxLine {
			return maxLine
		}
	}
	if !found {
		return def
	}
	return n
}

// invisible reports a character that changes how others show, or that shows
// nothing: format characters such as bidirectional overrides, and the line
// and paragraph separators.
func invisible(r rune) bool { return unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) }

// Line returns s, one line of a log, as plain text: without escape
// sequences, with a tab kept, and every other control, invisible or invalid
// character as U+FFFD, so that nothing hides without a trace.
func Line(s string) string {
	clean := true
	for _, r := range s {
		if r < 0x20 && r != '\t' || r == utf8.RuneError || r >= 0x7f && (unicode.IsControl(r) || invisible(r)) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	var p parser
	start := 0 // where the last sequence began
	for i, r := range s {
		if p.state == ground {
			start = i
		}
		plain, _ := p.next(r)
		switch {
		case !plain:
		case r == '\t' || r != utf8.RuneError && !unicode.IsControl(r) && !invisible(r):
			b.WriteRune(r)
		default:
			b.WriteRune(utf8.RuneError)
		}
	}
	if p.state != ground {
		// It never ends, so it is no sequence: hide nothing behind it.
		for _, r := range s[start:] {
			if r != '\t' && (r == utf8.RuneError || unicode.IsControl(r) || invisible(r)) {
				r = utf8.RuneError
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Writer writes a terminal's output as readable lines. It follows what a
// shell's line editing does within a line (backspace, carriage return, moving
// and erasing) and leaves out what a full-screen program drew.
type Writer struct {
	w   *bufio.Writer
	p   parser
	buf []rune
	at  int
	// alt: the alternate screen is on.
	alt bool
	// written and work count towards the bounds; full: one was reached.
	written, work int
	full          bool
}

// NewWriter returns a Writer on w. The caller calls Close at the end.
func NewWriter(w io.Writer) *Writer { return &Writer{w: bufio.NewWriter(w)} }

func (t *Writer) flush() {
	t.line(strings.TrimRight(string(t.buf), " "))
	clear(t.buf)
	t.buf, t.at = t.buf[:0], 0
}

// line writes one line, or Cut and nothing after it.
func (t *Writer) line(s string) {
	if t.full {
		return
	}
	if t.written += len(s) + 1; t.written > maxOutput {
		t.stop()
		return
	}
	_, _ = t.w.WriteString(s + "\n")
}

func (t *Writer) stop() {
	if !t.full {
		t.full = true
		_, _ = t.w.WriteString(Cut + "\n")
	}
}

func (t *Writer) put(r rune) {
	if t.work += max(t.at-len(t.buf), 0); t.work > maxWork {
		t.stop()
		return
	}
	for len(t.buf) < t.at {
		t.buf = append(t.buf, ' ')
	}
	if t.at < len(t.buf) {
		t.buf[t.at] = r
	} else {
		t.buf = append(t.buf, r)
	}
	if t.at++; t.at >= maxLine {
		t.flush()
	}
}

// Output takes a piece of output. Invalid UTF-8 becomes U+FFFD.
func (t *Writer) Output(s string) {
	for _, r := range s {
		if t.full {
			return
		}
		plain, final := t.p.next(r)
		switch {
		case final != 0:
			t.sequence(final)
		case !plain || t.alt:
		case r == '\n':
			t.flush()
		case r == '\r':
			t.at = 0
		case r == '\b':
			t.at = max(t.at-1, 0)
		case r == '\t':
			for range 8 - t.at%8 {
				t.put(' ')
			}
		case unicode.IsControl(r) || invisible(r):
		default:
			t.put(r)
		}
	}
}

func (t *Writer) sequence(final rune) {
	if final == 'h' || final == 'l' {
		switch string(t.p.params) {
		case "?1049", "?1047", "?47":
			if on := final == 'h'; on != t.alt {
				if t.alt = on; on {
					if len(t.buf) > 0 {
						t.flush()
					}
					t.line(FullScreen)
				}
			}
		}
		return
	}
	if t.alt {
		return
	}
	n := t.p.number(1)
	if final == 'P' || final == '@' {
		if t.work += len(t.buf); t.work > maxWork {
			t.stop()
			return
		}
	}
	switch final {
	case 'C':
		t.at = max(t.at, min(t.at+max(n, 1), maxColumn-1))
	case 'D':
		t.at = max(t.at-max(n, 1), 0)
	case 'G':
		t.at = min(max(n, 1), maxColumn) - 1
	case 'K':
		switch t.p.number(0) {
		case 0:
			t.buf = t.buf[:min(t.at, len(t.buf))]
		case 2:
			t.buf = t.buf[:0]
		}
	case 'P':
		if t.at < len(t.buf) {
			t.buf = append(t.buf[:t.at], t.buf[min(t.at+max(n, 1), len(t.buf)):]...)
		}
	case '@':
		if t.at < len(t.buf) && len(t.buf)+n < maxLine {
			t.buf = append(t.buf[:t.at], append([]rune(strings.Repeat(" ", max(n, 1))), t.buf[t.at:]...)...)
		}
	case 'H', 'f', 'J':
		// The screen was cleared or the cursor went elsewhere.
		if len(t.buf) > 0 && final != 'J' {
			t.flush()
		}
	}
}

// Close writes the last line and reports the first write error.
func (t *Writer) Close() error {
	if len(t.buf) > 0 {
		t.flush()
	}
	return t.w.Flush()
}
