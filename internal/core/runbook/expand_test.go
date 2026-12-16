package runbook

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

var hostile = []string{
	"plain", "it's", "'", "''", `'; id #`, "$(id)", "`id`", "a\\", `"$HOME"`, "a b", "*", "a;b|c&d", "-rf", "{{other}}",
	"~", "!!", "a$IFS$9b", "x'$(id)'y", `\'`, "é世", "<(id)", "> /tmp/x",
}

func TestQuoteIsOneWord(t *testing.T) {
	t.Parallel()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh to run the quoting against")
	}
	for _, v := range hostile {
		// printf prints each argument it receives, NUL-separated: a value
		// that was split or expanded shows as a different output.
		out, err := exec.CommandContext(t.Context(), sh, "-c", "printf '%s\\0' "+Quote(v)).Output() // #nosec G204 -- the test runs its own quoting against sh
		if err != nil || string(out) != v+"\x00" {
			t.Errorf("Quote(%q) ran as %q (%v)", v, out, err)
		}
		// Twice, as a sudo step is: the inner word survives the outer quote.
		out, err = exec.CommandContext(t.Context(), sh, "-c", "sh -c "+Quote("printf '%s\\0' "+Quote(v))).Output() // #nosec G204 -- the test runs its own quoting against sh
		if err != nil || string(out) != v+"\x00" {
			t.Errorf("double Quote(%q) ran as %q (%v)", v, out, err)
		}
	}
}

func TestExpand(t *testing.T) {
	t.Parallel()
	spec := mustParse(t, `name: x
params:
  - name: version
    pattern: "[0-9.]{1,16}"
  - name: svc
  - name: dir
steps:
  - name: a
    run: apt-get install -y nginx={{version}} && echo {{svc}}
  - name: b
    run: systemctl restart {{svc}}
    sudo: true
  - name: c
    copy: { file: f, dest: "/{{dir}}/app.conf", mode: "0600" }
    sudo: true
  - name: d
    run: echo it's {{svc}} {{svc}}
    sudo: true
`)
	got, err := spec.Expand(map[string]string{"version": "1.2", "svc": "ng'inx", "dir": "etc"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`apt-get install -y nginx='1.2' && echo 'ng'\''inx'`,
		`sudo -n -- sh -c 'systemctl restart '\''ng'\''\'\'''\''inx'\'''`,
		"",
		`sudo -n -- sh -c 'echo it'\''s '\''ng'\''\'\'''\''inx'\'' '\''ng'\''\'\'''\''inx'\'''`,
	}
	for i, w := range want {
		if got[i].Command != w {
			t.Errorf("step %d: %q, want %q", i, got[i].Command, w)
		}
	}
	if c := got[2]; c.File != "f" || c.Dest != "/etc/app.conf" || c.Mode != "0600" || !c.Sudo || c.Command != "" {
		t.Errorf("copy step %+v", c)
	}

	// A value is never expanded again, whatever it holds.
	g, err := spec.Expand(map[string]string{"version": "1", "svc": "{{version}}", "dir": "etc"})
	if err != nil || !strings.Contains(g[0].Command, `echo '{{version}}'`) {
		t.Errorf("one pass: %v %q", err, g[0].Command)
	}
}

func TestExpandRefusals(t *testing.T) {
	t.Parallel()
	spec := mustParse(t, `name: x
params:
  - name: version
    pattern: "[0-9.]{1,16}"
  - name: svc
steps:
  - name: a
    run: echo {{version}} {{svc}}
  - name: c
    copy: { file: f, dest: "/etc/{{svc}}", mode: "0600" }
`)
	ok := map[string]string{"version": "1.2", "svc": "nginx"}
	if _, err := spec.Expand(ok); err != nil {
		t.Fatal(err)
	}
	bad := []map[string]string{
		nil,
		{"version": "1.2"},
		{"svc": "nginx"},
		{"version": "1.2", "svc": "nginx", "extra": "x"},
		{"version": "1.2; id", "svc": "nginx"},
		{"version": "1.2\n", "svc": "nginx"},
		{"version": "", "svc": "nginx"},
		{"version": strings.Repeat("1", 17), "svc": "nginx"},
		{"version": "1.2", "svc": ""},
		{"version": "1.2", "svc": "a\nb"},
		{"version": "1.2", "svc": "a\x00b"},
		{"version": "1.2", "svc": "a\u202eb"},
		{"version": "1.2", "svc": "a\u200bb"},
		{"version": "1.2", "svc": "a\tb"},
		{"version": "1.2", "svc": "\xff"},
		{"version": "1.2", "svc": strings.Repeat("a", MaxValueBytes+1)},
		{"version": "1.2", "svc": `x\`},
		{"version": "1.2", "svc": "a b"},
		{"version": "1.2", "svc": "a'b"},
		{"version": "-1", "svc": "x"},
		// The destination checks after expansion.
		{"version": "1.2", "svc": "../shadow"},
		{"version": "1.2", "svc": "a/../../b"},
		{"version": "1.2", "svc": "./a"},
		{"version": "1.2", "svc": "/"},
	}
	for i, v := range bad {
		if _, err := spec.Expand(v); !errors.Is(err, ErrParam) {
			t.Errorf("case %d %q: %v", i, v, err)
		}
	}
	// "a|ab" must match all of "ab", and a pattern may allow a leading "-".
	alt := mustParse(t, "name: x\nparams: [{name: p, pattern: \"a|ab\"}, {name: q, pattern: \"-[a-z]\"}]\nsteps:\n  - name: a\n    run: echo {{p}} {{q}}\n")
	if _, err := alt.Expand(map[string]string{"p": "ab", "q": "-r"}); err != nil {
		t.Errorf("alternation: %v", err)
	}
	if _, err := alt.Expand(map[string]string{"p": "abc", "q": "-r"}); !errors.Is(err, ErrParam) {
		t.Errorf("alternation prefix: %v", err)
	}
	// A pattern must match the whole value, not a part of it.
	if _, err := spec.Expand(map[string]string{"version": "1.2 && id", "svc": "x"}); !errors.Is(err, ErrParam) {
		t.Errorf("partial match accepted: %v", err)
	}
	// An error names the parameter, never the value.
	_, err := spec.Expand(map[string]string{"version": "SECRET-VALUE;", "svc": "x"})
	if err == nil || strings.Contains(err.Error(), "SECRET") || !strings.Contains(err.Error(), "version") {
		t.Errorf("error %v", err)
	}
}

func TestExpandTooLong(t *testing.T) {
	t.Parallel()
	spec := mustParse(t, "name: x\nparams: [{name: p}]\nsteps:\n  - name: a\n    sudo: true\n    run: echo "+
		strings.Repeat("{{p}}", 8)+"\n")
	// Eight values of 256 quotes each expand past 8 KiB once quoted twice.
	if _, err := spec.Expand(map[string]string{"p": strings.Repeat("'", MaxValueBytes)}); !errors.Is(err, ErrTooLong) {
		t.Errorf("long expansion: %v", err)
	}
}
