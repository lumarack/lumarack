package runbook

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const goodRunbook = `name: install-nginx
description: Install and start nginx
params:
  - name: version
    pattern: "^[0-9.]{1,16}$"
targets:
  tags: [role:web]
  environment: [staging]
  folder: Frankfurt/DC1
strategy:
  batch_size: 5
  max_fail_percent: 10
  timeout: 30m
steps:
  - name: Install nginx
    run: apt-get install -y nginx={{version}}
    sudo: true
    timeout: 10m
  - name: Push config
    copy: { file: nginx.conf, dest: /etc/nginx/nginx.conf, mode: "0644" }
    sudo: true
  - name: Reload
    run: |
      systemctl reload nginx
    sudo: true
`

func mustParse(t *testing.T, body string) Spec {
	t.Helper()
	s, err := Parse(body)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return s
}

func TestParseGood(t *testing.T) {
	t.Parallel()
	s := mustParse(t, goodRunbook)
	if s.Name != "install-nginx" || len(s.Steps) != 3 || len(s.Params) != 1 {
		t.Fatalf("spec %+v", s)
	}
	if s.Strategy.BatchSize != 5 || s.Strategy.MaxFailPercent != 10 || s.Strategy.Timeout != 30*time.Minute {
		t.Errorf("strategy %+v", s.Strategy)
	}
	if s.Steps[0].Timeout != 10*time.Minute || s.Steps[1].Timeout != DefaultStepTimeout {
		t.Errorf("timeouts %v %v", s.Steps[0].Timeout, s.Steps[1].Timeout)
	}
	if s.Steps[2].Run != "systemctl reload nginx" {
		t.Errorf("block scalar run %q", s.Steps[2].Run)
	}
	if c := s.Steps[1].Copy; c == nil || c.File != "nginx.conf" || c.Mode != "0644" {
		t.Errorf("copy %+v", c)
	}
	if s.Targets == nil || s.Targets.Folder != "Frankfurt/DC1" || s.Targets.Environment[0] != "staging" {
		t.Errorf("targets %+v", s.Targets)
	}
	if got := s.Files(); len(got) != 1 || got[0] != "nginx.conf" {
		t.Errorf("files %v", got)
	}
	m := mustParse(t, "name: x\nsteps:\n  - name: a\n    run: id\n")
	if m.Strategy.BatchSize != DefaultBatchSize || m.Strategy.Timeout != DefaultTimeout || m.Targets != nil {
		t.Errorf("defaults %+v", m)
	}
}

// refusal checks that body is refused with ErrInvalid, a *ParseError
// naming the wanted line, and no part of the secret marker in its text.
func refusal(t *testing.T, label, body string, wantLine int) {
	t.Helper()
	_, err := Parse(body)
	if err == nil {
		t.Errorf("%s: accepted", label)
		return
	}
	var pe *ParseError
	if !errors.Is(err, ErrInvalid) || !errors.As(err, &pe) {
		t.Errorf("%s: %v is not a ParseError", label, err)
		return
	}
	if wantLine > 0 && pe.Line != wantLine {
		t.Errorf("%s: line %d (%v), want %d", label, pe.Line, err, wantLine)
	}
	if strings.Contains(err.Error(), "MARKER") {
		t.Errorf("%s: error echoes the document: %v", label, err)
	}
}

const stepsOK = "steps:\n  - name: a\n    run: id\n"

func TestParseRefusals(t *testing.T) {
	t.Parallel()
	cases := []struct {
		label, body string
		line        int
	}{
		{"empty", "", 0},
		{"blank", " \n\n", 0},
		{"not yaml", "name: [MARKER\n", 0},
		{"scalar root", "MARKER\n", 1},
		{"list root", "- MARKER\n", 1},
		{"two documents", "name: x\n" + stepsOK + "---\nname: y\n", 0},
		{"anchor", "name: &MARKER x\n" + stepsOK, 1},
		{"alias", "name: &a x\ndescription: *a\n" + stepsOK, 1},
		{"merge key", "base: &b {a: 1}\nname: x\n<<: *b\n" + stepsOK, 0},
		{"quoted merge key", "name: x\n\"<<\": y\n" + stepsOK, 2},
		{"tag", "name: !!str x\n" + stepsOK, 1},
		{"custom tag", "name: !MARKER x\n" + stepsOK, 1},
		{"binary tag", "name: !!binary eA==\n" + stepsOK, 1},
		{"unknown field", "name: x\nMARKER: 1\n" + stepsOK, 2},
		{"unknown step field", "name: x\nsteps:\n  - name: a\n    run: id\n    MARKER: 1\n", 5},
		{"duplicate key", "name: x\nname: y\n" + stepsOK, 2},
		{"non-string key", "name: x\n1: y\n" + stepsOK, 2},
		{"bool key", "name: x\ntrue: y\n" + stepsOK, 2},
		{"complex key", "name: x\n? [a]\n: y\n" + stepsOK, 2},
		{"name missing", stepsOK, 0},
		{"name number", "name: 5\n" + stepsOK, 1},
		{"name null", "name:\n" + stepsOK, 1},
		{"name long", "name: " + strings.Repeat("a", 65) + "\n" + stepsOK, 1},
		{"name padded", "name: ' x'\n" + stepsOK, 1},
		{"name bidi", "name: \"a\u202eb\"\n" + stepsOK, 1},
		{"name zero width", "name: \"a\u200bb\"\n" + stepsOK, 1},
		{"name control", "name: \"a\\x01b\"\n" + stepsOK, 1},
		{"name NUL", "name: \"a\\0b\"\n" + stepsOK, 1},
		{"name tab", "name: \"a\\tb\"\n" + stepsOK, 1},
		{"description multiline", "name: x\ndescription: |\n  a\n  b\n" + stepsOK, 2},
		{"description long", "name: x\ndescription: " + strings.Repeat("a", 513) + "\n" + stepsOK, 2},
		{"no steps", "name: x\n", 0},
		{"empty steps", "name: x\nsteps: []\n", 2},
		{"steps map", "name: x\nsteps: {a: b}\n", 2},
		{"step neither", "name: x\nsteps:\n  - name: a\n", 3},
		{"step both", "name: x\nsteps:\n  - name: a\n    run: id\n    copy: {file: f, dest: /f, mode: \"0644\"}\n", 3},
		{"step no name", "name: x\nsteps:\n  - run: id\n", 3},
		{"run number", "name: x\nsteps:\n  - name: a\n    run: 5\n", 4},
		{"run blank", "name: x\nsteps:\n  - name: a\n    run: \"  \"\n", 4},
		{"run too long", "name: x\nsteps:\n  - name: a\n    run: " + strings.Repeat("a", 8193) + "\n", 4},
		{"run control", "name: x\nsteps:\n  - name: a\n    run: \"a\\rb\"\n", 4},
		{"run bidi", "name: x\nsteps:\n  - name: a\n    run: \"a\\u202eb\"\n", 4},
		{"sudo string", "name: x\nsteps:\n  - name: a\n    run: id\n    sudo: \"true\"\n", 5},
		{"sudo yes", "name: x\nsteps:\n  - name: a\n    run: id\n    sudo: yes\n", 5},
		{"step timeout short", "name: x\nsteps:\n  - name: a\n    run: id\n    timeout: 4s\n", 5},
		{"step timeout long", "name: x\nsteps:\n  - name: a\n    run: id\n    timeout: 31m\n", 5},
		{"step timeout number", "name: x\nsteps:\n  - name: a\n    run: id\n    timeout: 60\n", 5},
		{"step timeout compound", "name: x\nsteps:\n  - name: a\n    run: id\n    timeout: 1h30m\n", 5},
		{"step timeout zero", "name: x\nsteps:\n  - name: a\n    run: id\n    timeout: 0s\n", 5},
		{"batch zero", "name: x\nstrategy: {batch_size: 0}\n" + stepsOK, 2},
		{"batch big", "name: x\nstrategy: {batch_size: 101}\n" + stepsOK, 2},
		{"batch hex", "name: x\nstrategy: {batch_size: 0x5}\n" + stepsOK, 2},
		{"batch plus", "name: x\nstrategy: {batch_size: +5}\n" + stepsOK, 2},
		{"batch float", "name: x\nstrategy: {batch_size: 5.0}\n" + stepsOK, 2},
		{"batch string", "name: x\nstrategy: {batch_size: \"5\"}\n" + stepsOK, 2},
		{"fail negative", "name: x\nstrategy: {max_fail_percent: -1}\n" + stepsOK, 2},
		{"fail over", "name: x\nstrategy: {max_fail_percent: 101}\n" + stepsOK, 2},
		{"run timeout short", "name: x\nstrategy: {timeout: 59s}\n" + stepsOK, 2},
		{"run timeout long", "name: x\nstrategy: {timeout: 5h}\n" + stepsOK, 2},
		{"strategy unknown", "name: x\nstrategy: {parallel: 3}\n" + stepsOK, 2},
		{"copy no dest", "name: x\nsteps:\n  - name: a\n    copy: {file: f, mode: \"0644\"}\n", 4},
		{"copy relative", "name: x\nsteps:\n  - name: a\n    copy: {file: f, dest: etc/f, mode: \"0644\"}\n", 4},
		{"copy dotdot", "name: x\nsteps:\n  - name: a\n    copy: {file: f, dest: /etc/../f, mode: \"0644\"}\n", 4},
		{"copy dot", "name: x\nsteps:\n  - name: a\n    copy: {file: f, dest: /etc/./f, mode: \"0644\"}\n", 4},
		{"copy root", "name: x\nsteps:\n  - name: a\n    copy: {file: f, dest: /, mode: \"0644\"}\n", 4},
		{"copy trailing slash", "name: x\nsteps:\n  - name: a\n    copy: {file: f, dest: /etc/, mode: \"0644\"}\n", 4},
		{"copy mode setuid", "name: x\nsteps:\n  - name: a\n    copy: {file: f, dest: /f, mode: \"4755\"}\n", 4},
		{"copy mode sticky", "name: x\nsteps:\n  - name: a\n    copy: {file: f, dest: /f, mode: \"1777\"}\n", 4},
		{"copy mode unquoted", "name: x\nsteps:\n  - name: a\n    copy: {file: f, dest: /f, mode: 0644}\n", 4},
		{"copy mode short", "name: x\nsteps:\n  - name: a\n    copy: {file: f, dest: /f, mode: \"644\"}\n", 4},
		{"copy mode 8", "name: x\nsteps:\n  - name: a\n    copy: {file: f, dest: /f, mode: \"0888\"}\n", 4},
		{"copy file path", "name: x\nsteps:\n  - name: a\n    copy: {file: ../f, dest: /f, mode: \"0644\"}\n", 4},
		{"copy file slash", "name: x\nsteps:\n  - name: a\n    copy: {file: a/f, dest: /f, mode: \"0644\"}\n", 4},
		{"copy file url", "name: x\nsteps:\n  - name: a\n    copy: {file: \"http://h/f\", dest: /f, mode: \"0644\"}\n", 4},
		{"copy file dots", "name: x\nsteps:\n  - name: a\n    copy: {file: \"..\", dest: /f, mode: \"0644\"}\n", 4},
		{"copy file long", "name: x\nsteps:\n  - name: a\n    copy: {file: " + strings.Repeat("f", 65) + ", dest: /f, mode: \"0644\"}\n", 4},
		{"copy src field", "name: x\nsteps:\n  - name: a\n    copy: {file: f, src: /etc/passwd, dest: /f, mode: \"0644\"}\n", 4},
		{"copy file param", "name: x\nparams: [{name: p}]\nsteps:\n  - name: a\n    copy: {file: \"{{p}}\", dest: /f, mode: \"0644\"}\n", 0},
		{"param undeclared", "name: x\nsteps:\n  - name: a\n    run: echo {{p}}\n", 3},
		{"param unused", "name: x\nparams: [{name: p}]\n" + stepsOK, 2},
		{"param bad name", "name: x\nparams: [{name: P}]\n" + stepsOK, 2},
		{"param dup", "name: x\nparams: [{name: p}, {name: p}]\nsteps:\n  - name: a\n    run: echo {{p}}\n", 2},
		{"param extra", "name: x\nparams: [{name: p, default: x}]\nsteps:\n  - name: a\n    run: echo {{p}}\n", 2},
		{"param escaping pattern", "name: x\nparams: [{name: p, pattern: \"a)|(.*\"}]\nsteps:\n  - name: a\n    run: echo {{p}}\n", 2},
		{"param bad pattern", "name: x\nparams: [{name: p, pattern: \"(\"}]\nsteps:\n  - name: a\n    run: echo {{p}}\n", 2},
		{"param backref pattern", "name: x\nparams: [{name: p, pattern: \"(a)\\\\1\"}]\nsteps:\n  - name: a\n    run: echo {{p}}\n", 2},
		{"param long pattern", "name: x\nparams: [{name: p, pattern: \"" + strings.Repeat("a", 129) + "\"}]\nsteps:\n  - name: a\n    run: echo {{p}}\n", 2},
		{"param empty pattern", "name: x\nparams: [{name: p, pattern: \"\"}]\nsteps:\n  - name: a\n    run: echo {{p}}\n", 2},
		{"targets env", "name: x\ntargets: {environment: [production]}\n" + stepsOK, 2},
		{"targets folder abs", "name: x\ntargets: {folder: /Frankfurt}\n" + stepsOK, 2},
		{"targets unknown", "name: x\ntargets: {hosts: [a]}\n" + stepsOK, 2},
		{"targets not list", "name: x\ntargets: {tags: role}\n" + stepsOK, 2},
		{"targets empty entry", "name: x\ntargets: {tags: [\"\"]}\n" + stepsOK, 2},
	}
	for _, tc := range cases {
		refusal(t, tc.label, tc.body, tc.line)
	}
}

func TestParseLimits(t *testing.T) {
	t.Parallel()
	step := func(i int) string { return fmt.Sprintf("  - name: s%d\n    run: id\n", i) }
	build := func(n int) string { return "name: x\nsteps:\n" + strings.Repeat(step(1), n) }
	if _, err := Parse(build(MaxSteps)); err != nil {
		t.Errorf("%d steps: %v", MaxSteps, err)
	}
	refusal(t, "51 steps", build(MaxSteps+1), 0)

	body := func(n int) string {
		var ps, uses strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&ps, "  - name: p%d\n", i)
			fmt.Fprintf(&uses, " {{p%d}}", i)
		}
		return "name: x\nparams:\n" + ps.String() + "steps:\n  - name: a\n    run: echo" + uses.String() + "\n"
	}
	if _, err := Parse(body(MaxParams)); err != nil {
		t.Errorf("%d params: %v", MaxParams, err)
	}
	refusal(t, "9 params", body(MaxParams+1), 0)

	// Exactly the largest command; one more byte.
	if _, err := Parse("name: x\nsteps:\n  - name: a\n    run: " + strings.Repeat("a", 8192) + "\n"); err != nil {
		t.Errorf("8192-byte command: %v", err)
	}
	// Edges of the numbers and durations.
	if _, err := Parse("name: x\nstrategy: {batch_size: 100, max_fail_percent: 100, timeout: 4h}\n" +
		"steps:\n  - name: a\n    run: id\n    timeout: 30m\n  - name: b\n    run: id\n    timeout: 5s\n"); err != nil {
		t.Errorf("edges: %v", err)
	}
	if _, err := Parse("name: x\nstrategy: {batch_size: 1, max_fail_percent: 0, timeout: 1m}\n" + stepsOK); err != nil {
		t.Errorf("low edges: %v", err)
	}
	// 64 KiB is the bound.
	pad := "name: x\n" + stepsOK + "# " + strings.Repeat("a", MaxBodyBytes)
	refusal(t, "over 64 KiB", pad, 0)
	if _, err := Parse(pad[:MaxBodyBytes]); err != nil {
		t.Errorf("exactly 64 KiB: %v", err)
	}
	refusal(t, "invalid UTF-8", "name: x\n"+stepsOK+"# \xff\n", 0)
	refusal(t, "NUL", "name: x\n"+stepsOK+"# \x00\n", 0)
	// Environment lists.
	if _, err := Parse("name: x\ntargets: {environment: [prod, staging, lab]}\n" + stepsOK); err != nil {
		t.Errorf("three environments: %v", err)
	}
	// A '{{' that is not a placeholder is plain text.
	if _, err := Parse("name: x\nsteps:\n  - name: a\n    run: docker ps --format '{{.Names}}'\n"); err != nil {
		t.Errorf("template text: %v", err)
	}
}

func TestParseDepth(t *testing.T) {
	t.Parallel()
	nest := func(n int) string {
		return "name: x\nsteps:\n  - name: a\n    run: id\nx: " + strings.Repeat("[", n) + strings.Repeat("]", n) + "\n"
	}
	// Unknown field anyway, but the depth is what is refused first.
	_, err := Parse(nest(MaxDepth + 1))
	var pe *ParseError
	if !errors.As(err, &pe) || !strings.Contains(pe.Reason, "nested") {
		t.Errorf("deep: %v", err)
	}
	_, err = Parse(strings.Repeat("[", 5000) + strings.Repeat("]", 5000))
	if err == nil {
		t.Error("5000 nested lists accepted")
	}
}

// TestBillionLaughs: the classic expansion bomb is refused as an alias
// without expanding it, in bounded time.
func TestBillionLaughs(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	b.WriteString("a: &a [\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\",\"lol\"]\n")
	prev := "a"
	for i := 'b'; i <= 'i'; i++ {
		fmt.Fprintf(&b, "%c: &%c [*%s,*%s,*%s,*%s,*%s,*%s,*%s,*%s,*%s]\n", i, i, prev, prev, prev, prev, prev, prev, prev, prev, prev)
		prev = string(i)
	}
	b.WriteString("name: x\n" + stepsOK)
	done := make(chan error, 1)
	go func() { _, err := Parse(b.String()); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("bomb: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("bomb not refused in 5 s")
	}
	// Many aliases of a small anchor.
	refusal(t, "alias flood", "x: &x y\nname: x\n"+strings.Repeat("y: *x\n", 100)+stepsOK, 0)
}

func TestParseErrorsNameTheirPlace(t *testing.T) {
	t.Parallel()
	_, err := Parse("name: x\nsteps:\n  - name: a\n    run: id\n    sudo: maybe\n")
	var pe *ParseError
	if !errors.As(err, &pe) || pe.Line != 5 || pe.Column != 11 {
		t.Fatalf("got %v, want line 5, column 11", err)
	}
	if !strings.Contains(err.Error(), "line 5, column 11") || strings.Contains(err.Error(), "maybe") {
		t.Errorf("message %q", err)
	}
}

func FuzzParseRunbook(f *testing.F) {
	for _, s := range []string{goodRunbook, "", "name: x\n" + stepsOK, "a: &a [*a]", "- - - -", "name: !x y", "<<: {a: b}",
		"name: x\nsteps:\n  - name: a\n    copy: {file: f, dest: /a/../b, mode: \"0777\"}\n", "\x00", "---\n---\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		spec, err := Parse(body)
		if err != nil {
			var pe *ParseError
			if !errors.Is(err, ErrInvalid) || !errors.As(err, &pe) {
				t.Fatalf("error is not a ParseError: %v", err)
			}
			if pe.Reason == "" || pe.Line < 0 || pe.Column < 0 {
				t.Fatalf("bad ParseError %+v", pe)
			}
			// A refusal never echoes a long run of the document.
			if len(body) > 40 && strings.Contains(err.Error(), body[len(body)/2:len(body)/2+20]) && !strings.Contains(pe.Reason, body[len(body)/2:len(body)/2+20]) {
				t.Fatalf("error echoes the document: %v", err)
			}
			return
		}
		// Whatever is accepted obeys every bound.
		if !ValidName(spec.Name) || len(spec.Steps) < 1 || len(spec.Steps) > MaxSteps || len(spec.Params) > MaxParams ||
			spec.Strategy.BatchSize < 1 || spec.Strategy.BatchSize > MaxBatchSize ||
			spec.Strategy.MaxFailPercent < 0 || spec.Strategy.MaxFailPercent > 100 ||
			spec.Strategy.Timeout < MinTimeout || spec.Strategy.Timeout > MaxTimeout {
			t.Fatalf("accepted out of bounds: %+v", spec)
		}
		for _, st := range spec.Steps {
			if (st.Run == "") == (st.Copy == nil) || st.Timeout < MinStepTimeout || st.Timeout > MaxStepTimeout {
				t.Fatalf("bad step %+v", st)
			}
			if st.Copy != nil && (!ValidMode(st.Copy.Mode) || !ValidFileName(st.Copy.File) ||
				checkDest(placeholderRe.ReplaceAllString(st.Copy.Dest, "p")) != nil) {
				t.Fatalf("bad copy %+v", st.Copy)
			}
		}
	})
}
