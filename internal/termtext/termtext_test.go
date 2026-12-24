package termtext

import (
	"bytes"
	"strings"
	"testing"
	"unicode"
)

func TestLine(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"plain\ttext é":                            "plain\ttext é",
		"\x1b[31mred\x1b[0m":                       "red",
		"a\x1b]0;title\x07b\x1b]52;c;QQ==\x1b\\c":  "abc",
		"\u009b31mred":                             "red",
		"\x1bP1;2|payload\x1b\\x":                  "x",
		"\x1b(Bx":                                  "x",
		"bell\x07 cr\r nul\x00":                    "bell\ufffd cr\ufffd nul\ufffd",
		"evil\u202etxt.exe":                        "evil\ufffdtxt.exe",
		"bad\xff":                                  "bad\ufffd",
		"\x1b]unterminated":                        "\ufffd]unterminated",
		"agent \x1b[31m\x1b]x \x07y\x1b[1":         "agent y\ufffd[1",
		"\x1b[" + strings.Repeat("1;", 500) + "mx": "x",
	} {
		if got := Line(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestWriter(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string][2]string{
		"colours":     {"\x1b[1;32muser@web\x1b[0m:~$ ls\r\na  b\r\n", "user@web:~$ ls\na  b\n"},
		"backspace":   {"$ lx\b \bs\r\n", "$ ls\n"},
		"progress":    {"10%\r50%\r100%\r\n", "100%\n"},
		"erase":       {"wrong\r\x1b[Kright\n", "right\n"},
		"insert":      {"$ ac\x1b[D\x1b[@b\n", "$ abc\n"},
		"delete":      {"$ abxc\x1b[2D\x1b[P\n", "$ abc\n"},
		"tab":         {"a\tb\n", "a       b\n"},
		"full screen": {"$ vim\r\n\x1b[?1049h\x1b[Hsecret drawing\x1b[?1049l$ \n", "$ vim\n[full-screen program]\n$\n"},
		"last line":   {"no newline", "no newline\n"},
		"title":       {"\x1b]0;evil\x07$ \u202eid\n", "$ id\n"},
	} {
		var b bytes.Buffer
		w := NewWriter(&b)
		// In pieces, as a recording has them.
		for _, r := range tc[0] {
			w.Output(string(r))
		}
		if err := w.Close(); err != nil || b.String() != tc[1] {
			t.Errorf("%s: %q, want %q (%v)", name, b.String(), tc[1], err)
		}
	}
}

// TestWriterBounds: a few bytes cannot ask for much text or work.
func TestWriterBounds(t *testing.T) {
	t.Parallel()
	for name, piece := range map[string]string{"far moves": "\x1b[16383Cx\n", "insert and delete": "\x1b[@\x1b[P", "far and erased": "\x1b[2Kx", "long lines": strings.Repeat("y", 100)} {
		var b bytes.Buffer
		w := NewWriter(&b)
		w.Output(strings.Repeat("x", maxLine-10) + "\r")
		for range 200_000 {
			w.Output(piece)
		}
		if err := w.Close(); err != nil || b.Len() > maxOutput+maxLine {
			t.Errorf("%s: %d bytes, %v", name, b.Len(), err)
		}
	}
}

func FuzzPlain(f *testing.F) {
	f.Add("\x1b[31mred\x1b[0m\r\n\x1b]0;t\x07")
	f.Add("\x1b[99999C\x1b[9999@x\x1b[P\t\b\x1b[?1049h")
	f.Fuzz(func(t *testing.T, s string) {
		var b bytes.Buffer
		w := NewWriter(&b)
		w.Output(s)
		_ = w.Close()
		for _, out := range []string{b.String(), Line(s)} {
			for _, r := range out {
				if r != '\n' && r != '\t' && unicode.IsControl(r) || invisible(r) {
					t.Fatalf("%q came through in %q", r, out)
				}
			}
		}
		if strings.ContainsRune(Line(s), '\n') {
			t.Fatal("Line gave two lines")
		}
	})
}
