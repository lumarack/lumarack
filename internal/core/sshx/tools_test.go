package sshx

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestToolScripts: RunTool runs constants only. Every entry of toolScripts is
// a constant's name, toolCommand is one of its entries and nothing else, and
// no script can be left by its quoting.
func TestToolScripts(t *testing.T) {
	t.Parallel()
	f, err := parser.ParseFile(token.NewFileSet(), "tools.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	consts := map[string]bool{}
	entries, assigned := 0, 0
	for _, d := range f.Decls {
		if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.CONST {
			for _, s := range g.Specs {
				for _, n := range s.(*ast.ValueSpec).Names {
					consts[n.Name] = true
				}
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ValueSpec:
			if n.Names[0].Name != "toolScripts" {
				return true
			}
			for _, e := range n.Values[0].(*ast.CompositeLit).Elts {
				id, ok := e.(*ast.KeyValueExpr).Value.(*ast.Ident)
				if !ok || !consts[id.Name] {
					t.Errorf("a script of toolScripts is not a constant")
				}
				entries++
			}
		case *ast.AssignStmt:
			for i, l := range n.Lhs {
				id, ok := l.(*ast.Ident)
				if ok && id.Name == "toolScripts" {
					t.Error("toolScripts is assigned")
				}
				if ix, isIndex := l.(*ast.IndexExpr); isIndex {
					if x, ok := ix.X.(*ast.Ident); ok && x.Name == "toolScripts" {
						t.Error("toolScripts is changed")
					}
				}
				if !ok || id.Name != "toolCommand" {
					continue
				}
				assigned++
				ix, ok := n.Rhs[min(i, len(n.Rhs)-1)].(*ast.IndexExpr)
				if !ok || ix.X.(*ast.Ident).Name != "toolScripts" {
					t.Error("toolCommand is not an entry of toolScripts")
				}
			}
		}
		return true
	})
	if entries != len(toolScripts) || assigned != 1 {
		t.Fatalf("%d entries, %d assignments", entries, assigned)
	}
	for op, s := range toolScripts {
		if strings.Count(s, "'") != 2 || !strings.HasSuffix(s, "'") || strings.ContainsAny(s, "\n`!") {
			t.Errorf("%s: the script is not one single-quoted word", op)
		}
		// Every variable stands in double quotes, or is one the scripts set
		// themselves (S, D).
		for _, v := range []string{"$i", "$n", "$s", "$q", "$u", "$a", "$b", "$p", "$c", "$f", "$t", "$w", "$h", "$1", "$e", "$o", "$m"} {
			rest := s
			for {
				at := strings.Index(rest, v)
				if at < 0 {
					break
				}
				if at == 0 || !strings.ContainsRune(`"@/ `, rune(rest[at-1])) && rest[at-1] != '.' {
					t.Errorf("%s: %s is used outside double quotes", op, rest[max(at-20, 0):at+4])
				}
				if rest[at-1] == ' ' && !strings.HasSuffix(rest[:at], `printf "%s" `) {
					t.Errorf("%s: %s follows a space", op, rest[max(at-20, 0):at+4])
				}
				rest = rest[at+len(v):]
			}
		}
	}
}

func TestParseTool(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"\n@@LRT:begin@@\n\n@@LRT:end:0@@\n":                        "",
		"motd\n\n@@LRT:begin@@\nabc\n\n@@LRT:end:0@@\n":             "abc\n",
		"\n@@LRT:begin@@\nx\n@@LRT:end:0@@\n more\n@@LRT:end:0@@\n": "x\n@@LRT:end:0@@\n more",
		"\n@@LRT:begin@@\n\n@@LRT:begin@@\n\n@@LRT:end:0@@\n":       "\n@@LRT:begin@@\n",
	} {
		got, err := parseTool([]byte(in))
		if err != nil || string(got.Output) != want {
			t.Errorf("%q: %q, %v", in, got.Output, err)
		}
	}
	for _, bad := range []string{"", "nothing", "\n@@LRT:begin@@\ncut off", "\n@@LRT:begin@@\n\n@@LRT:end:x@@\n",
		"\n@@LRT:begin@@\n\n@@LRT:end:0@@", strings.Repeat("x", toolJunkLimit) + "\n@@LRT:begin@@\n\n@@LRT:end:0@@\n",
		"\n@@LRT:begin@@\n\n@@LRT:end:-1@@\n", "\n@@LRT:begin@@\n\n@@LRT:end:9999@@\n"} {
		if _, err := parseTool([]byte(bad)); !errors.Is(err, ErrToolOutput) {
			t.Errorf("%.40q: %v", bad, err)
		}
	}
	if r, err := parseTool([]byte("\n@@LRT:begin@@\n\n@@LRT:end:44@@\n")); err != nil || r.Status != 44 {
		t.Errorf("status: %+v, %v", r, err)
	}
}

// toolBox runs the scripts in a real shell with stand-ins for the programs.
type toolBox struct {
	t         *testing.T
	bin, home string
}

func newToolBox(t *testing.T) toolBox {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("runs the scripts in a Linux shell")
	}
	b := toolBox{t: t, bin: t.TempDir(), home: t.TempDir()}
	// A crontab(1) that keeps its file beside the home.
	b.program("crontab", `f="`+b.home+`/tab"
case "$1" in
-l) if [ -f "$f" ]; then cat "$f"; else echo "no crontab for me" >&2; exit 1; fi;;
-) if [ -f "`+b.home+`/refuse" ]; then cat >/dev/null; exit 1; fi; cat >"$f.new" && mv "$f.new" "$f";;
esac`)
	b.program("docker", `echo "$*" >>"`+b.home+`/docker.log"
for a; do case "$a" in inspect) echo known; exit 0;; logs) echo "2026-01-01T00:00:00Z a \$(id) line"; echo "2026-01-01T00:00:01Z other"; exit 0;; esac; done`)
	b.program("systemctl", `echo "$*" >>"`+b.home+`/systemctl.log"
case "$*" in *show*LoadState*web.service) echo LoadState=loaded;; *show*) echo LoadState=not-found;; esac`)
	return b
}

func (b toolBox) program(name, body string) {
	b.t.Helper()
	if err := os.WriteFile(filepath.Join(b.bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { // #nosec G306 -- a test program
		b.t.Fatal(err)
	}
}

func (b toolBox) read(name string) string {
	c, _ := os.ReadFile(filepath.Join(b.home, name)) // #nosec G304 -- test directory
	return string(c)
}

func (b toolBox) run(op ToolOp, body string, args ...string) ToolResult {
	b.t.Helper()
	script := strings.Replace(toolScripts[op], "PATH=", "PATH="+b.bin+":", 1)
	cmd := osexec.CommandContext(b.t.Context(), "/bin/sh", "-c", script) // #nosec G204 -- the constant scripts
	cmd.Dir = b.t.TempDir()                                              // a login whose start files change the directory
	cmd.Env = []string{"HOME=" + b.home, "PATH=/usr/bin:/bin"}
	cmd.Stdin = strings.NewReader("\n" + strings.Join(append(args, ""), "\n") + body)
	out, err := cmd.Output()
	if err != nil {
		b.t.Fatalf("%s: %v", op, err)
	}
	r, err := parseTool(out)
	if err != nil {
		b.t.Fatalf("%s: %v in %q", op, err, out)
	}
	return r
}

func hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestCrontabScripts(t *testing.T) {
	t.Parallel()
	b := newToolBox(t)
	if r := b.run(ToolCrontabRead, ""); !strings.HasPrefix(string(r.Output), "1\n17\nno crontab for me\n0\n\nno\n") {
		t.Fatalf("no crontab: %q", r.Output)
	}
	first := "# é\n\n* * * * * echo \"$(id)\" '`x`' \\n %\t\n\n\n"
	if r := b.run(ToolCrontabWrite, first, hash(""), hash(first)); r.Status != 0 || b.read("tab") != first {
		t.Fatalf("first: %d, %q", r.Status, b.read("tab"))
	}
	second := first + "0 1 * * * /bin/x\n"
	for name, tc := range map[string]struct {
		body, old, sum string
		want           int
	}{
		"cut off":         {second[:20], hash(first), hash(second), 45},
		"changed on host": {second, hash("something else"), hash(second), 46},
	} {
		if r := b.run(ToolCrontabWrite, tc.body, tc.old, tc.sum); r.Status != tc.want || b.read("tab") != first {
			t.Errorf("%s: %d, %q", name, r.Status, b.read("tab"))
		}
	}
	if r := b.run(ToolCrontabWrite, second, hash(first), hash(second)); r.Status != 0 || b.read("tab") != second ||
		b.read(".lumarack-crontab.previous") != first {
		t.Fatalf("second: %d, %q, kept %q", r.Status, b.read("tab"), b.read(".lumarack-crontab.previous"))
	}
	if fi, err := os.Stat(filepath.Join(b.home, ".lumarack-crontab.previous")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the kept crontab: %v, %v", fi, err)
	}
	r := b.run(ToolCrontabRead, "")
	if want := "0\n0\n\n" + "62\n"; !strings.HasPrefix(string(r.Output), "0\n0\n\n") || !strings.Contains(string(r.Output), second) ||
		!strings.Contains(string(r.Output), "\nyes\n") {
		t.Errorf("read: %q, want it to begin with %q", r.Output, want)
	}
	// cron refuses it: nothing changed.
	if err := os.WriteFile(filepath.Join(b.home, "refuse"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if r := b.run(ToolCrontabWrite, first, hash(second), hash(first)); r.Status != 49 || b.read("tab") != second {
		t.Errorf("refused: %d", r.Status)
	}
	if got := b.read(".lumarack-crontab.previous"); got != first {
		t.Errorf("a refused change replaced the kept crontab by %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(b.home, ".lumarack-crontab.previous.*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	_ = os.Remove(filepath.Join(b.home, "refuse"))
	// The old content cannot be kept: nothing is changed.
	_ = os.Remove(filepath.Join(b.home, ".lumarack-crontab.previous"))
	if err := os.Mkdir(filepath.Join(b.home, ".lumarack-crontab.previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if r := b.run(ToolCrontabWrite, first, hash(second), hash(first)); r.Status != 48 || b.read("tab") != second {
		t.Errorf("no way back: %d", r.Status)
	}
	// A NUL does not survive a shell variable, so it is never written back.
	if err := os.WriteFile(filepath.Join(b.home, "tab"), []byte("a\x00b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := b.run(ToolCrontabRead, ""); r.Status != 47 {
		t.Errorf("with a NUL: %d", r.Status)
	}
}

// TestToolValuesAreData: hostile values reach the program as one argument
// each and run nothing.
func TestToolValuesAreData(t *testing.T) {
	t.Parallel()
	b := newToolBox(t)
	evil := `x"; touch pwned; echo "$(touch pwned)` + "`touch pwned`" + ` ' * -rf`
	b.program("docker", `for a; do printf "[%s]" "$a" >>"`+b.home+`/args"; done; echo "$ID"; case "$*" in *inspect*) printf "%s\n" "$9";; esac`)
	b.run(ToolContainerLogs, "", evil, "10", evil, evil)
	b.run(ToolContainerChange, "", evil, evil)
	b.run(ToolUnit, "", evil)
	b.run(ToolUnitChange, "", evil, evil)
	b.program("journalctl", `case "$1" in --help) echo --output-fields;; *) for a; do printf "[%s]" "$a" >>"`+b.home+`/args"; done;; esac`)
	b.run(ToolJournal, "", evil, evil, evil, evil, evil, evil, evil)
	b.run(ToolCrontabWrite, evil, evil, evil)
	if _, err := os.Stat(filepath.Join(b.home, "pwned")); err == nil {
		t.Fatal("a value ran as a command")
	}
	if got := b.read("args"); !strings.Contains(got, "[-u]["+evil+"]") || !strings.Contains(got, "[--since][@"+evil+"]") {
		t.Errorf("arguments: %s", got)
	}
}

func TestToolChangeChecks(t *testing.T) {
	t.Parallel()
	b := newToolBox(t)
	if r := b.run(ToolContainerChange, "", "gone", "stop"); r.Status != 44 || strings.Contains(b.read("docker.log"), "stop") {
		t.Errorf("a container that is gone: %d, %s", r.Status, b.read("docker.log"))
	}
	if r := b.run(ToolContainerChange, "", "known", "rm"); r.Status != 43 {
		t.Errorf("another action: %d", r.Status)
	}
	if r := b.run(ToolContainerChange, "", "known", "restart"); r.Status != 0 || !strings.Contains(b.read("docker.log"), "restart -t 10 known") {
		t.Errorf("restart: %d, %s", r.Status, b.read("docker.log"))
	}
	if r := b.run(ToolUnitChange, "", "gone.service", "stop"); r.Status != 44 {
		t.Errorf("a unit that is gone: %d", r.Status)
	}
	if r := b.run(ToolUnitChange, "", "web.service", "mask"); r.Status != 43 {
		t.Errorf("another action: %d", r.Status)
	}
	if r := b.run(ToolUnitChange, "", "web.service", "stop"); r.Status != 0 ||
		!strings.Contains(b.read("systemctl.log"), "--no-ask-password --no-pager stop -- web.service") {
		t.Errorf("stop: %d, %s", r.Status, b.read("systemctl.log"))
	}
	if r := b.run(ToolContainerLogs, "", "known", "5", "", "$(id)"); string(r.Output) != "2026-01-01T00:00:00Z a $(id) line\n" {
		t.Errorf("search: %q", r.Output)
	}
}

func TestToolProbeRuns(t *testing.T) {
	t.Parallel()
	b := newToolBox(t)
	out := string(b.run(ToolProbe, "").Output)
	for _, want := range []string{"os=Linux\n", "\nroot=", "\nnow=", "\nzone=", "\ndocker=", "\nsystemd=", "\njournal=", "\ncrontab=yes\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in %s", want, out)
		}
	}
	b.run(ToolSystemCron, "")
	b.run(ToolUnits, "")
	b.run(ToolContainers, "")
}
