package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaptureCommand(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	in, out := filepath.Join(dir, "a.har"), filepath.Join(dir, "a.txt")
	har := `{"log":{"entries":[{"request":{"method":"GET","url":"https://bmc7.example/a?token=abcdef123456"},"response":{"status":200}}]}}`
	if err := os.WriteFile(in, []byte(har), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (int, string) {
		var o, e bytes.Buffer
		code := captureCommand(args, &o, &e)
		return code, o.String() + e.String()
	}
	if code, msg := run(in, out); code != exitOK || !strings.Contains(msg, "can miss something") || !strings.Contains(msg, "1  address parameters") {
		t.Fatalf("%d %s", code, msg)
	}
	b, err := os.ReadFile(out) // #nosec G304 -- a test's own file
	if err != nil || !strings.Contains(string(b), "GET /a ? token=<") || strings.Contains(string(b), "bmc7") || strings.Contains(string(b), "abcdef") {
		t.Fatalf("%s %v", b, err)
	}
	for name, args := range map[string][]string{"no result": {in}, "a flag": {"--help", out}, "an existing file": {in, out}, "over the recording": {in, in},
		"a missing file": {in + "x", out + "2"}, "a folder": {dir, out + "2"}, "not a recording": {out, out + "2"}} {
		if code, _ := run(args...); code != exitUsage {
			t.Errorf("%s: %d", name, code)
		}
	}
	if _, err := os.Stat(out + "2"); err == nil {
		t.Error("a failed run left a file")
	}
	if b, _ := os.ReadFile(in); string(b) != har { // #nosec G304 -- a test's own file
		t.Error("the recording was changed")
	}
}
