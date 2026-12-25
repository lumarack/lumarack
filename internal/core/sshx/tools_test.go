package sshx

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/rbac"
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
	more, err := parser.ParseFile(token.NewFileSet(), "tools_updates.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	third, err := parser.ParseFile(token.NewFileSet(), "tools_security.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range slices.Concat(f.Decls, more.Decls, third.Decls) {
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
				// A script inside a script writes its quotes as \" and its $ as \$.
				before := strings.TrimSuffix(rest[:at], `\`)
				if before == "" || !strings.ContainsRune(`"@/ `, rune(before[len(before)-1])) && !strings.HasSuffix(before, ".") {
					t.Errorf("%s: %s is used outside double quotes", op, rest[max(at-20, 0):at+4])
				}
				if strings.HasSuffix(before, " ") && !strings.HasSuffix(before, `printf "%s" `) && !knownPlain(op, rest[at:]) {
					t.Errorf("%s: %s follows a space", op, rest[max(at-20, 0):at+4])
				}
				rest = rest[at+len(v):]
			}
		}
	}
}

// knownPlain lists what stands without quotes because the script itself made it:
// $p is the word of a loop or a fixed path, and $o and $s are numbers.
func knownPlain(op ToolOp, at string) bool {
	switch op {
	case ToolLogFile:
		return strings.HasPrefix(at, "$p") || strings.HasPrefix(at, "$o") || strings.HasPrefix(at, "$s")
	}
	return false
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
	return b.runAs(op, "", body, args...)
}

// runAs is run with the script's first lines, which say how root is reached.
// Folders of the system are ones of the test's.
func (b toolBox) runAs(op ToolOp, root, body string, args ...string) ToolResult {
	b.t.Helper()
	script := strings.Replace(toolScripts[op], "PATH=", "PATH="+b.bin+":", 1)
	// The lock of an installation is a folder only root may open; no test is root.
	script = strings.Replace(script, "9</root;", "9<"+b.home+";", 1)
	script = strings.NewReplacer("/var/log", b.home+"/log", "/run/systemd/system", b.home, "/usr/bin/apt-get", "apt-get",
		"/etc/pam.d", b.home+"/pam", "/proc/[0-9]*/comm", b.home+"/procs/*/comm").Replace(script)
	cmd := osexec.CommandContext(b.t.Context(), "/bin/sh", "-c", script) // #nosec G204 -- the constant scripts
	cmd.Dir = b.t.TempDir()                                              // a login whose start files change the directory
	cmd.Env = []string{"HOME=" + b.home, "PATH=/usr/bin:/bin"}
	cmd.Stdin = strings.NewReader(root + "\n" + strings.Join(append(args, ""), "\n") + body)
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
	b.run(ToolJournal, "", "", evil, evil, evil, evil, evil, evil, evil)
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

const boxPassword = `p w"$(touch pwned)'\\%s` // #nosec G101 -- a test value

// sudo puts a sudo into the box that takes boxPassword, writes down how it was
// called and asks a second time after a wrong one, as the real one does.
func (b toolBox) sudo() {
	b.program("sudo", `printf "%s\n" "$*" >>"`+b.home+`/sudo.log"; env >>"`+b.home+`/sudo.env"
case "$1" in -n) shift 2; exec "$@";; esac
[ "$*" != "${*#-S -k -- }" ] || { echo "called differently" >&2; exit 1; }
shift 3; printf "[sudo] password: " >&2
IFS= read -r a
if [ "$a" != "$(cat "`+b.home+`/password")" ]; then echo wrong >>"`+b.home+`/failures"; echo "Sorry, try again." >&2
  if IFS= read -r a; then echo again >>"`+b.home+`/failures"; fi; exit 1; fi
exec "$@"`)
	if err := os.WriteFile(filepath.Join(b.home, "password"), []byte(boxPassword), 0o600); err != nil {
		b.t.Fatal(err)
	}
}

func TestSudoScript(t *testing.T) {
	t.Parallel()
	b := newToolBox(t)
	b.sudo()
	b.program("systemctl", `[ "$(cat | wc -c)" = 0 ] || echo leaked >>"`+b.home+`/leak"
echo "$*" >>"`+b.home+`/systemctl.log"; case "$*" in *LoadState*) echo LoadState=loaded;; esac`)
	if r := b.runAs(ToolSudoCheck, "ask\n"+boxPassword, ""); r.Status != 0 {
		t.Fatalf("the right password: %d", r.Status)
	}
	if r := b.runAs(ToolUnitChange, "ask\n"+boxPassword, "", "web.service", "restart"); r.Status != 0 ||
		!strings.Contains(b.read("systemctl.log"), "restart -- web.service") {
		t.Errorf("restart: %d, %s", r.Status, b.read("systemctl.log"))
	}
	if b.read("leak") != "" {
		t.Error("the command got an input")
	}
	for _, f := range []string{"sudo.log", "sudo.env", "systemctl.log"} {
		if strings.Contains(b.read(f), "touch pwned") {
			t.Errorf("the password is in %s", f)
		}
	}
	// A wrong one is one try, and nothing else runs.
	before := b.read("systemctl.log")
	if r := b.runAs(ToolUnitChange, "ask\nwrong", "", "web.service", "stop"); r.Status != 51 || b.read("failures") != "wrong\n" {
		t.Errorf("a wrong password: %d, %q", r.Status, b.read("failures"))
	}
	if b.read("systemctl.log") != before {
		t.Error("something ran after a wrong password")
	}
	if err := os.MkdirAll(filepath.Join(b.home, "pam"), 0o700); err != nil {
		t.Fatal(err)
	}
	pam := func(text string) {
		if err := os.WriteFile(filepath.Join(b.home, "pam", "common-auth"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pam("#auth required pam_faillock.so\n")
	if r := b.runAs(ToolSudoCheck, "ask\nwrong", ""); r.Status != 51 {
		t.Errorf("a comment counts: %d", r.Status)
	}
	pam("auth required pam_faillock.so preauth\n")
	if r := b.runAs(ToolSudoCheck, "ask\nwrong", ""); r.Status != 55 {
		t.Errorf("a host that counts failures: %d", r.Status)
	}
	for text, want := range map[string]int{"sudo: sorry, you must have a tty to run sudo": 53, "ops is not in the sudoers file.": 54,
		"Sorry, user ops is not allowed to execute": 54, "Sorry, user ops may not run sudo on web.": 54, "something else": 55,
		"usage: sudo -h | -K | -k": 53, "I'm sorry ops. I'm afraid I can't do that": 54} {
		b.program("sudo", `echo "`+text+`" >&2; exit 1`)
		if r := b.runAs(ToolSudoCheck, "ask\nx", ""); r.Status != want {
			t.Errorf("%s: %d, want %d", text, r.Status, want)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(b.home, "pwned")); len(left) != 0 {
		t.Error("the password ran as a command")
	}
}

func TestLogFileScript(t *testing.T) {
	t.Parallel()
	b := newToolBox(t)
	log := filepath.Join(b.home, "log")
	put := func(name, text string) {
		p := filepath.Join(log, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("a/x.log", "one\ntwo $(id)\nTHREE\nfour")
	put("bin", "a\x00b")
	put("with space", "yes\n")
	secret := filepath.Join(b.home, "secret")
	if err := os.WriteFile(secret, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(log, "with space"), filepath.Join(log, "second name")); err != nil {
		t.Fatal(err)
	}
	put("alone", "yes\n")
	for link, to := range map[string]string{"link": secret, "dir": b.home, "inside": filepath.Join(log, "a/x.log")} {
		if err := os.Symlink(to, filepath.Join(log, link)); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string, args ...string) ToolResult {
		return b.run(ToolLogFile, "", append([]string{log + "/" + name, "10"}, args...)...)
	}
	if r := read("a/x.log", "", "", ""); r.Status != 0 || !strings.HasSuffix(string(r.Output), " 24 0\none\ntwo $(id)\nTHREE\nfour") {
		t.Errorf("read: %d %q", r.Status, r.Output)
	}
	ino, _, _ := strings.Cut(string(read("a/x.log", "", "", "").Output), " ")
	if r := read("a/x.log", ino, "14", "three"); !strings.HasSuffix(string(r.Output), " 24 14\nTHREE\nfour") {
		t.Errorf("go on: %q", r.Output)
	}
	if r := read("a/x.log", ino, "99", ""); !strings.Contains(string(r.Output), " 24 0\none") {
		t.Errorf("a file that became shorter: %q", r.Output)
	}
	if r := read("a/x.log", "", "", "three"); !strings.HasSuffix(string(r.Output), " 24 0\nTHREE\n") {
		t.Errorf("search: %q", r.Output)
	}
	if r := read("alone", "", "", "$(touch pwned)`touch pwned`"); r.Status != 0 || strings.Contains(string(r.Output), "yes") {
		t.Errorf("hostile search: %d %q", r.Status, r.Output)
	}
	for name, want := range map[string]int{"link": 43, "dir/secret": 43, "inside": 43, "../secret": 43, "bin": 47, "none": 44, "a": 44, "second name": 43} {
		if r := read(name, "", "", ""); r.Status != want || strings.Contains(string(r.Output), "secret") {
			t.Errorf("%s: %d %q, want %d", name, r.Status, r.Output, want)
		}
	}
	if r := b.run(ToolLogFiles, ""); r.Status != 0 || strings.Count(string(r.Output), "\x00") != 5 || strings.Contains(string(r.Output), "link") {
		t.Errorf("list: %d %q", r.Status, r.Output)
	}
}

func TestUpdateScripts(t *testing.T) {
	t.Parallel()
	b := newToolBox(t)
	b.program("apt-get", `echo "$*" >>"`+b.home+`/apt.log"; case "$*" in *" -s "*|"-s "*) cat "`+b.home+`/plan";; esac`)
	b.program("dpkg", ":")
	b.program("systemctl", `case "$*" in *ActiveState*) cat "`+b.home+`/state";; esac`)
	b.program("systemd-run", `for a; do printf "[%s]" "$a" >>"`+b.home+`/unit.log"; done; exit "$(cat "`+b.home+`/result")"`)
	put := func(name, text string) {
		if err := os.WriteFile(filepath.Join(b.home, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const plan = "Inst a [1] (2 x [all])\nRemv b [1]"
	put("plan", "Reading\n"+plan+"\nConf a (2 x [all])\n")
	put("state", "ActiveState=inactive\n")
	put("result", "0")
	if r := b.run(ToolUpdatePlan, "", "a=2", ""); r.Status != 0 || string(r.Output) != fmt.Sprintf("%d\n%s\n", len(plan), plan) {
		t.Fatalf("plan: %d %q", r.Status, r.Output)
	}
	if !strings.Contains(b.read("apt.log"), "install --only-upgrade -- a=2") {
		t.Errorf("apt was asked %s", b.read("apt.log"))
	}
	for name, tc := range map[string]struct {
		args  []string
		state string
		want  int
	}{
		"another plan":  {[]string{hash("x"), "", "a=2", ""}, "inactive", 46},
		"no package":    {[]string{hash(plan), "", ""}, "inactive", 43},
		"already runs":  {[]string{hash(plan), "", "a=2", ""}, "active", 45},
		"unknown word":  {[]string{hash(plan), "purge", "a=2", ""}, "inactive", 43},
		"none answered": {[]string{"", "", "a=2", ""}, "inactive", 46},
	} {
		put("state", "ActiveState="+tc.state+"\n")
		if r := b.run(ToolUpdateInstall, "", tc.args...); r.Status != tc.want {
			t.Errorf("%s: %d, want %d", name, r.Status, tc.want)
		}
	}
	if b.read("unit.log") != "" {
		t.Fatalf("something was started: %s", b.read("unit.log"))
	}
	put("state", "ActiveState=failed\n")
	if r := b.run(ToolUpdateInstall, "", hash(plan), "", "a=2", "c=$(touch pwned)", ""); r.Status != 0 {
		t.Fatalf("install: %d", r.Status)
	}
	unit := b.read("unit.log")
	for _, want := range []string{"[--unit=lumarack-update.service]", "[KillMode=process]", "[--setenv=DEBIAN_FRONTEND=noninteractive]",
		"[Dpkg::Options::=--force-confold]", "[install][--only-upgrade][--no-remove][a=2][c=$(touch pwned)]"} {
		if !strings.Contains(unit, want) {
			t.Errorf("no %s in %s", want, unit)
		}
	}
	put("unit.log", "")
	if r := b.run(ToolUpdateInstall, "", hash(plan), "remove", "a=2", ""); r.Status != 0 || strings.Contains(b.read("unit.log"), "--no-remove") {
		t.Errorf("with removals: %d, %s", r.Status, b.read("unit.log"))
	}
	put("unit.log", "")
	if r := b.run(ToolUpdateRefresh, ""); r.Status != 0 || !strings.HasSuffix(b.read("unit.log"), "[APT::Update::Error-Mode=any][update]") {
		t.Errorf("refresh: %d, %s", r.Status, b.read("unit.log"))
	}
	put("result", "1")
	if r := b.run(ToolUpdateRefresh, ""); r.Status != 49 {
		t.Errorf("systemd refused: %d", r.Status)
	}
	// The package manager is at work: no restart.
	for _, p := range []string{"1", "2"} {
		if err := os.MkdirAll(filepath.Join(b.home, "procs", p), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	put("procs/1/comm", "sh\n")
	put("procs/2/comm", "dpkg\n")
	put("result", "0")
	put("unit.log", "")
	if r := b.run(ToolUpdateInstall, "", hash(plan), "", "a=2", ""); r.Status != 45 || b.read("unit.log") != "" {
		t.Errorf("an installation beside another: %d", r.Status)
	}
	b.program("systemctl", `echo "$*" >>"`+b.home+`/restarts"`)
	if r := b.run(ToolReboot, ""); r.Status != 45 || b.read("restarts") != "" {
		t.Errorf("restart during an update: %d", r.Status)
	}
	// The kernel cuts both names to the same 15 characters: the update itself
	// is work, the service that waits for a shutdown is not.
	put("procs/2/comm", "unattended-upgr\n")
	put("procs/2/cmdline", "/usr/bin/python3\x00/usr/bin/unattended-upgrade\x00")
	if r := b.run(ToolReboot, ""); r.Status != 45 || b.read("restarts") != "" {
		t.Errorf("restart during an unattended update: %d", r.Status)
	}
	put("procs/2/cmdline", "/usr/bin/python3\x00/usr/share/unattended-upgrades/unattended-upgrade-shutdown\x00--wait-for-signal\x00")
	if r := b.run(ToolUpdateInstall, "", hash(plan), "", "a=2", ""); r.Status == 45 {
		t.Error("the waiting service of unattended-upgrades stops an installation")
	}
	put("procs/1/comm", "not-dpkg\n")
	if r := b.run(ToolReboot, ""); r.Status != 0 || !strings.Contains(b.read("restarts"), "reboot") {
		t.Errorf("restart: %d, %s", r.Status, b.read("restarts"))
	}
}

// TestRunToolRoot: a sudo password reaches only a script that needs root, only
// with use_sudo, only while the login is the one the connection was made with,
// and leaves nothing behind.
func TestRunToolRoot(t *testing.T) {
	t.Parallel()
	const pw = "a sudo password"
	var got, answer string
	var mu sync.Mutex
	d := &device{run: func(_ string, ch ssh.Channel) (uint32, bool) {
		in, _ := io.ReadAll(ch)
		mu.Lock()
		defer mu.Unlock()
		got = string(in)
		_, _ = io.WriteString(ch, "\n@@LRT:begin@@\n"+answer)
		return 0, true
	}}
	e, c := execClient(t, d)
	run := func(op ToolOp, root Root, args ...string) (ToolResult, error) {
		mu.Lock()
		got = ""
		mu.Unlock()
		return e.s.RunTool(t.Context(), e.oper, e.ws, c, op, root, args, nil, nil)
	}
	answer = "echo " + pw + "\n@@LRT:end:0@@\n"
	res, err := run(ToolUnitChange, Root{Password: []byte(pw)}, "web.service", "stop")
	if err != nil || got != "ask\n"+pw+"\nweb.service\nstop\n" {
		t.Fatalf("sent %q, %v", got, err)
	}
	if want := "echo " + strings.Repeat("*", len(pw)); string(res.Output) != want {
		t.Errorf("an echo went through: %q", res.Output)
	}
	if _, err := run(ToolUnitChange, Root{Sudo: true}, "web.service", "stop"); err != nil || got != "sudo\nweb.service\nstop\n" {
		t.Errorf("without a password %q, %v", got, err)
	}
	for status, want := range map[int]error{51: ErrSudoPassword, 52: ErrSudoTerminal, 53: ErrSudoTerminal, 54: ErrSudoDenied, 55: ErrSudoCounts} {
		mu.Lock()
		answer = fmt.Sprintf("\n@@LRT:end:%d@@\n", status)
		mu.Unlock()
		if _, err := run(ToolSudoCheck, Root{Password: []byte(pw)}); !errors.Is(err, want) || strings.Contains(err.Error(), pw) {
			t.Errorf("status %d: %v", status, err)
		}
	}
	mu.Lock()
	answer = "\n@@LRT:end:0@@\n"
	mu.Unlock()
	refused := func(what string, want error, op ToolOp, root Root) {
		t.Helper()
		if _, err := run(op, root); !errors.Is(err, want) || got != "" {
			t.Errorf("%s: %v, sent %q", what, err, got)
		}
	}
	refused("a script without root", ErrToolInput, ToolCrontabWrite, Root{Password: []byte(pw)})
	refused("the probe", ErrToolInput, ToolProbe, Root{Sudo: true})
	refused("two lines", ErrToolInput, ToolSudoCheck, Root{Password: []byte("a\nb")})
	r := Root{Password: []byte(pw)}
	for _, s := range []string{fmt.Sprint(r), fmt.Sprintf("%+v %#v %s %q %x", r, r, r, r, r), r.LogValue().String()} {
		if strings.Contains(s, pw) || strings.Contains(s, hex.EncodeToString([]byte(pw))) {
			t.Errorf("printed: %s", s)
		}
	}
	if err := e.s.CheckTools(t.Context(), e.oper, e.ws, c); err != nil {
		t.Fatalf("check: %v", err)
	}
	// The secret was replaced: the connection is another login's now.
	if _, err := e.db.ExecContext(t.Context(), `UPDATE credential_profiles SET revision = revision + 1`); err != nil {
		t.Fatal(err)
	}
	refused("a changed login", ErrLoginChanged, ToolSudoCheck, r)
	if err := e.s.CheckTools(t.Context(), e.oper, e.ws, c); !errors.Is(err, ErrLoginChanged) {
		t.Errorf("check after a change: %v", err)
	}
	if _, err := run(ToolUnits, Root{}); err != nil {
		t.Errorf("without a password the connection goes on: %v", err)
	}
	if _, err := e.db.ExecContext(t.Context(), `UPDATE credential_profiles SET revision = revision - 1`); err != nil {
		t.Fatal(err)
	}
	if err := e.rbac.SetMembership(t.Context(), "actor", e.oper, e.ws, rbac.RoleViewer); err != nil {
		t.Fatal(err)
	}
	refused("a viewer", rbac.ErrForbidden, ToolSudoCheck, r)
}

// TestOtherUpdateScripts: dnf and zypper start only the plan that was shown,
// and what was chosen stays an argument.
func TestOtherUpdateScripts(t *testing.T) {
	t.Parallel()
	b := newToolBox(t)
	table := "Package Arch Version Repository Size\\nUpgrading:\\n a  x86_64 2-1 updates 1 k\\n\\nTransaction Summary:\\n"
	b.program("dnf", `echo "$*" >>"`+b.home+`/dnf.log"; printf "`+table+`"`)
	b.program("zypper", `echo "$*" >>"`+b.home+`/zypper.log"; printf "<install-summary x>\n<to-upgrade>\n<solvable name=x>\n<description>\n</to-upgrade>\n</install-summary>\n"`)
	b.program("systemctl", `echo "$*" >>"`+b.home+`/systemctl.log"; case "$*" in *"-p SubState -- "*) cat "`+b.home+`/state";; esac`)
	state := func(v string) {
		if err := os.WriteFile(filepath.Join(b.home, "state"), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	state("SubState=dead\n")
	b.program("systemd-run", `for a; do printf "[%s]" "$a" >>"`+b.home+`/unit.log"; done`)
	for _, tc := range []struct {
		plan, install ToolOp
		log, arg      string
		text, want    string
	}{
		{ToolDnfPlan, ToolDnfInstall, "dnf.log", "a-2-1.x86_64", "Upgrading:\n a x86_64 2-1 updates 1 k", "[dnf][-y][--setopt=metadata_expire=never][upgrade][$(touch pwned)][a-2-1.x86_64]"},
		{ToolZypperPlan, ToolZypperInstall, "zypper.log", "a=1", "<to-upgrade>\n<solvable name=x>\n</to-upgrade>", "[zypper][-n][--no-refresh][install][-t][patch][$(touch pwned)][a=1]"},
	} {
		if r := b.run(tc.plan, "", tc.arg, ""); r.Status != 0 || strings.TrimSpace(string(r.Output)) != fmt.Sprintf("%d\n%s", len(tc.text), tc.text) {
			t.Fatalf("%s: %d %q", tc.plan, r.Status, r.Output)
		}
		if r := b.run(tc.install, "", hash("x"), tc.arg, ""); r.Status != 46 || b.read("unit.log") != "" {
			t.Errorf("%s with another plan: %d", tc.install, r.Status)
		}
		if r := b.run(tc.install, "", hash(tc.text), ""); r.Status != 43 {
			t.Errorf("%s without a choice: %d", tc.install, r.Status)
		}
		if r := b.run(tc.install, "", hash(tc.text), "$(touch pwned)", tc.arg, ""); r.Status != 0 || !strings.HasSuffix(b.read("unit.log"), tc.want) {
			t.Errorf("%s: %d %s", tc.install, r.Status, b.read("unit.log"))
		}
		if err := os.WriteFile(filepath.Join(b.home, "unit.log"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		// Another one began while the plan was made: it is not stopped, nor is
		// one whose state cannot be read (T209).
		if err := os.Remove(filepath.Join(b.home, "systemctl.log")); err != nil {
			t.Fatal(err)
		}
		for _, v := range []string{"SubState=running\n", ""} {
			state(v)
			if r := b.run(tc.install, "", hash(tc.text), tc.arg, ""); r.Status != 45 || strings.Contains(b.read("systemctl.log"), " stop ") || b.read("unit.log") != "" {
				t.Errorf("%s beside another, state %q: %d %s", tc.install, v, r.Status, b.read("systemctl.log"))
			}
		}
		state("SubState=exited\n")
		if r := b.run(tc.install, "", hash(tc.text), tc.arg, ""); r.Status != 0 || !strings.Contains(b.read("systemctl.log"), " stop ") {
			t.Errorf("%s after another is over: %d", tc.install, r.Status)
		}
		if err := os.WriteFile(filepath.Join(b.home, "unit.log"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		state("SubState=dead\n")
	}
	if b.read("pwned") != "" {
		t.Error("a value ran")
	}
}
