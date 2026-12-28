package session

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestGuarded(t *testing.T) {
	t.Parallel()
	const secret = "aabaabaac-secret"
	for name, tc := range map[string]struct {
		in, want string
		cut      bool
	}{
		"clean":          {"a page", "a page", false},
		"empty":          {"", "", false},
		"starts like it": {"x aabaabaac-secre", "x aabaabaac-secre", false},
		"holds it":       {"x " + secret + " y", "x ", true},
		"overlapping":    {"aabaab" + secret, "aabaab", true},
		"only":           {secret, "", true},
	} {
		for kind, reader := range map[string]io.Reader{"whole": strings.NewReader(tc.in),
			"bytes": iotest.OneByteReader(strings.NewReader(tc.in)), "eof with data": iotest.DataErrReader(strings.NewReader(tc.in))} {
			cuts := 0
			g := &guarded{r: io.NopCloser(reader), secrets: [][]byte{[]byte("another-one"), []byte(secret)}, echoed: func() { cuts++ }}
			got, err := io.ReadAll(g)
			if tc.cut != errors.Is(err, errEchoed) || tc.cut != (cuts == 1) || !strings.HasPrefix(tc.want, string(got)) || !tc.cut && string(got) != tc.want {
				t.Errorf("%s, %s: %q, %v", name, kind, got, err)
			}
		}
	}
}

func TestEscaped(t *testing.T) {
	t.Parallel()
	for v, want := range map[string]string{
		"0123456789abcdef": "",
		"abc/def+gh==":     `abc%2Fdef%2Bgh%3D%3D abc%2Fdef+gh== abc\/def+gh==`,
		"abc&def<g":        `abc%26def%3Cg abc&def%3Cg abc\u0026def\u003cg`,
	} {
		if got := strings.Join(escaped(v), " "); got != want {
			t.Errorf("%s: %s, want %s", v, got, want)
		}
	}
}

func FuzzGuarded(f *testing.F) {
	f.Add("aabaabaac", 3, "x aabaabaac y")
	f.Fuzz(func(t *testing.T, secret string, size int, in string) {
		if len(secret) < minEcho || size < 1 {
			return
		}
		g := &guarded{r: io.NopCloser(&chunks{s: in, n: size%7 + 1}), secrets: [][]byte{[]byte(secret)}, echoed: func() {}}
		got, err := io.ReadAll(g)
		if strings.Contains(string(got), secret) || !strings.HasPrefix(in, string(got)) ||
			strings.Contains(in, secret) != errors.Is(err, errEchoed) || err == nil && string(got) != in {
			t.Fatalf("%q in %q: %q, %v", secret, in, got, err)
		}
	})
}

// chunks reads s at most n bytes at a time.
type chunks struct {
	s string
	n int
}

func (c *chunks) Read(p []byte) (int, error) {
	if c.s == "" {
		return 0, io.EOF
	}
	n := copy(p[:min(len(p), c.n)], c.s)
	c.s = c.s[n:]
	return n, nil
}
