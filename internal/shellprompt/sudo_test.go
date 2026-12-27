package shellprompt

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeSudo does with its arguments what sudo(8) says: -i and -s put a
// backslash before every character of an argument but letters, digits, _, - and
// $, join them with spaces and hand the text to a shell. What it is asked is logged.
const fakeSudo = `#!/bin/bash
log() { printf '%s\n' "$*" | sed -E 's/[A-Za-z0-9+/=]{200,}/RC/g' >> "$T/log"; }
log "$@"
esc() { local a o= c i; for a in "$@"; do o+="${o:+ }"
  for ((i=0; i<${#a}; i++)); do c=${a:i:1}; case $c in [A-Za-z0-9_$-]) o+=$c ;; *) o+=\\$c ;; esac; done; done; printf %s "$o"; }
case $1 in
  -n) shift 2
    [ -e "$T/ticket" ] || { echo 'sudo: a password is required' >&2; exit 1; }
    [ -e "$T/strict" ] && { echo 'sudo: not allowed' >&2; exit 1; }
    exit 0 ;;
  -v) [ -e "$T/wrong" ] && exit 1; touch "$T/ticket"; exit 0 ;;
  -i) shift; export HOME=$T/root; cd "$HOME"; if [ $# -gt 0 ]; then exec -a -bash bash -c "$(esc "$@")"; fi; exit 9 ;;
  -s) shift; export HOME=$T/root; if [ $# -gt 0 ]; then exec bash -c "$(esc "$@")"; fi; exit 9 ;;
  su) shift; export HOME=$T/root; [ "$2" = --session-command ] && exec -a -bash bash -c "$3"; exit 9 ;;
  *) exit 8 ;;
esac
`

// TestSudoFunction (T224): three exact commands start the root shell with the
// prompt, with its exit code; where sudo's rules say no, a password is wrong or
// anything else is asked, sudo gets what was typed.
func TestSudoFunction(t *testing.T) {
	t.Parallel()
	bash, err := exec.LookPath("bash")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs a POSIX bash")
	}
	script, err := exec.LookPath("script")
	if err != nil {
		t.Skip("needs script(1) for a terminal")
	}
	const check, start = "-n -l /bin/bash -c ", "exec /bin/bash --rcfile <(echo RC | base64 -d) -i"
	for name, tc := range map[string]struct {
		line  string
		files string // made before: ticket, strict, wrong
		off   bool
		want  string // the output
		log   []string
	}{
		"login shell": {"sudo -i", "ticket", false, "ROOT profile in root 7", []string{check + start, "-i /bin/bash -c " + start}},
		"shell":       {"sudo -s", "ticket", false, "ROOT bashrc in home 7", []string{check + "__lr_nologin=1 " + start, "-s /bin/bash -c __lr_nologin=1 " + start}},
		"su": {"sudo su -", "ticket", false, "ROOT profile in home 7",
			[]string{"-n -l su - --session-command " + start, "su - --session-command " + start}},
		"asks first": {"sudo -i", "", false, "ROOT profile in root 7", []string{check + start, "-v", check + start, "-i /bin/bash -c " + start}},
		"wrong":      {"sudo -i", "wrong", false, "1", []string{check + start, "-v"}},
		"rules":      {"sudo -i", "ticket strict", false, "9", []string{check + start, "-i"}},
		"rules, su":  {"sudo su -", "strict", false, "9", []string{"-n -l su - --session-command " + start, "-v", "-n -l su - --session-command " + start, "su -"}},
		"command":    {"sudo -i false", "ticket", false, "1", []string{"-i false"}},
		"user":       {"sudo -u bob -i", "ticket", false, "8", []string{"-u bob -i"}},
		"one word":   {"sudo 'su -'", "ticket", false, "8", []string{"su -"}},
		"su, user":   {"sudo su - bob", "ticket", false, "9", []string{"su - bob"}},
		"plain":      {"sudo id", "ticket", false, "8", []string{"id"}},
		"piped":      {"echo x | sudo -s", "ticket", false, "9", []string{"-s"}},
		"off":        {"sudo -i", "ticket", true, "9", []string{"-i"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			put := func(name, text string, mode os.FileMode) {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, name), []byte(text), mode); err != nil {
					t.Fatal(err)
				}
			}
			put("bin/sudo", fakeSudo, 0o700)
			put("bin/getent", "#!/bin/sh\necho root:x:0:0:root:/root:/bin/bash\n", 0o700)
			put("bin/su", "#!/bin/sh\necho '  --session-command=COMMAND'\n", 0o700)
			hook := func(file string) string {
				return `PROMPT_COMMAND='case $PS1 in *__lr_dir*) echo "ROOT ` + file + ` in ${PWD##*/}" ;; esac; exit 7'` + "\n"
			}
			put("root/.bash_profile", hook("profile"), 0o600)
			put("root/.bashrc", hook("bashrc"), 0o600)
			for _, f := range strings.Fields(tc.files) {
				put(f, "", 0o600)
			}
			put("home/run", BashRC(Look{Style: Powerline, Env: "prod", Root: !tc.off})+"\n"+tc.line+"\necho \" $?\"\n", 0o600)
			cmd := exec.CommandContext(t.Context(), script, "-qec", bash+" --norc --noprofile ./run", "/dev/null") // #nosec G204 -- the test's own script
			cmd.Dir = filepath.Join(dir, "home")
			cmd.Env = []string{"HOME=" + cmd.Dir, "PATH=" + filepath.Join(dir, "bin") + ":/usr/bin:/bin", "SHELL=/bin/bash", "T=" + dir, "USER=ann", "LANG=C.UTF-8", "TERM=xterm"}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			text := string(out)
			root, code := "", tc.want
			if i := strings.LastIndex(tc.want, " "); i > 0 {
				root, code = tc.want[:i], tc.want[i+1:]
			}
			if !strings.Contains(text, root) || !strings.HasSuffix(strings.TrimSpace(text), code) {
				t.Errorf("no %q in %q", tc.want, text)
			}
			if !strings.Contains(tc.want, "ROOT") && strings.Contains(text, "ROOT") {
				t.Errorf("a root shell with the prompt: %q", text)
			}
			log, _ := os.ReadFile(filepath.Join(dir, "log")) // #nosec G304 -- the test's own file
			if got := strings.TrimSpace(string(log)); got != strings.Join(tc.log, "\n") {
				t.Errorf("sudo was asked\n%s\nwant\n%s", got, strings.Join(tc.log, "\n"))
			}
		})
	}
}

// TestRealSudo runs the function against the sudo of this computer. It needs
// LUMARACK_SUDO=1 and a sudo that asks for no password.
func TestRealSudo(t *testing.T) {
	t.Parallel()
	if os.Getenv("LUMARACK_SUDO") != "1" {
		t.Skip("set LUMARACK_SUDO=1 to use this computer's sudo")
	}
	for _, line := range []string{"sudo -i", "sudo -s", "sudo su -"} {
		run := filepath.Join(t.TempDir(), "run")
		if err := os.WriteFile(run, []byte(BashRC(Look{Style: Plain, Root: true})+"\n"+line+"\necho \"code $?\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "script", "-qec", "bash --norc --noprofile "+run, "/dev/null") // #nosec G204 -- the test's own script
		cmd.Stdin = strings.NewReader("echo \"$EUID,$__lr_whoedge,${#__lr_sign}\"\nexit 7\n")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "0,31,1") || !strings.Contains(string(out), "code 7") {
			t.Errorf("%s: %v: %s", line, err, out)
		}
	}
}
