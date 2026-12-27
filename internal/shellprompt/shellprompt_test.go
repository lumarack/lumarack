package shellprompt

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestProbedShell(t *testing.T) {
	t.Parallel()
	for out, want := range map[string]string{
		"lumarack-shell:/bin/bash\n":            "bash",
		"motd\nlumarack-shell:/usr/bin/zsh\r\n": "zsh",
		"lumarack-shell:/bin/sh\n":              "",
		"lumarack-shell:bash\n":                 "",
		"lumarack-shell:/bin/bash;rm -rf /\n":   "",
		"lumarack-shell:/tmp/$(id)/bash\n":      "",
		"% Invalid input detected\n":            "",
		"lumarack-shell:%s\\n \"$SHELL\"\n":     "",
		"":                                      "",
	} {
		_, name, ok := ProbedShell([]byte(out))
		if name != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", out, name, ok, want)
		}
	}
}

func FuzzProbedShell(f *testing.F) {
	f.Add([]byte("lumarack-shell:/bin/bash\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		path, name, ok := ProbedShell(b)
		if ok && (!strings.HasPrefix(path, "/") || !strings.HasSuffix(path, "/"+name) || strings.ContainsAny(path, " '\"$`;&|\n")) {
			t.Fatalf("%q %q", path, name)
		}
	})
}

func TestStyles(t *testing.T) {
	t.Parallel()
	if _, ok := ParseStyle("$(id)"); ok {
		t.Error("an unknown style was accepted")
	}
	if Command("/bin/bash", "bash", Look{}) != "" || PowerShell(Look{}) != "" || CmdPrompt(Look{}) != "" {
		t.Error("off builds something")
	}
	for _, s := range []Style{Powerline, Blocks, Plain} {
		for _, env := range []string{"", "prod", "staging", "lab", "x'; id #"} {
			c := Command("/bin/bash", "bash", Look{Style: s, Env: env})
			if c == "" || strings.Contains(c, "id #") {
				t.Errorf("%s %q: %q", s, env, c)
			}
			if s != Powerline && strings.ContainsAny(c, "\ue0a0\ue0b0") {
				t.Errorf("%s uses glyphs", s)
			}
		}
	}
}

// The script is run by a real bash where one is here, in a repository whose
// names try to inject: nothing runs and no control byte reaches the output.
func TestBashPromptWithHostileNames(t *testing.T) {
	t.Parallel()
	bash, err := exec.LookPath("bash")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs a POSIX bash")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "$(touch pwned)`touch pwned`\x1b]0;x\a")
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("ref: refs/heads/$(touch pwned)\x1b[2J\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, s := range []Style{Powerline, Blocks, Plain} {
		script := BashRC(Look{Style: s, Env: "prod"}) + "\ncd \"$1\"\n__lr_prompt >/dev/null\nprintf '%s' \"${PS1@P}\"\n"
		cmd := exec.CommandContext(t.Context(), bash, "--norc", "--noprofile", "-c", script, "bash", dir) // #nosec G204 -- the test's own script
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + root, "PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8", "USER=u"}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if strings.Contains(string(out), "\x1b]0;") || strings.Contains(string(out), "\x1b[2J") {
			t.Errorf("%s: a name's escape sequence reached the prompt: %q", s, out)
		}
		if !strings.Contains(string(out), "PROD") || !strings.Contains(string(out), "touch pwned") {
			t.Errorf("%s: %q", s, out)
		}
		if s == Powerline && !strings.Contains(string(out), branch) {
			t.Errorf("%s: no branch mark in a repository: %q", s, out)
		}
		outside := exec.CommandContext(t.Context(), bash, "--norc", "--noprofile", "-c", script, "bash", root) // #nosec G204 -- the test's own script
		outside.Env = cmd.Env
		if o, err := outside.Output(); err != nil || strings.Contains(string(o), branch) {
			t.Errorf("%s: a branch outside a repository: %q %v", s, o, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
			t.Fatalf("%s: a name was run", s)
		}
	}
}

// A .git file may not point the prompt at a network or device path, nor make
// it read without bound (T135). "//" is a plain directory here, so a branch
// would show if it were followed.
func TestBashPromptGitFile(t *testing.T) {
	t.Parallel()
	bash, err := exec.LookPath("bash")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs a POSIX bash")
	}
	root := t.TempDir()
	target := filepath.Join(root, "repo?x")
	plain := filepath.Join(root, "repo")
	for _, d := range []string{target, plain} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "HEAD"), []byte("ref: refs/heads/followed\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		file     string
		followed bool
	}{
		"a worktree":      {"gitdir: " + plain + "\n", true},
		"two slashes":     {"gitdir: /" + plain + "\n", false},
		"slash backslash": {"gitdir: /\\" + plain + "\n", false},
		"a backslash":     {"gitdir: \\??\\UNC\\host\\share\n", false},
		"a question mark": {"gitdir: " + target + "\n", false},
		"a huge line":     {"gitdir: " + strings.Repeat("x", 1<<20) + "\n", false},
	} {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".git"), []byte(tc.file), 0o600); err != nil {
			t.Fatal(err)
		}
		script := BashRC(Look{Style: Plain, Env: ""}) + "\ncd \"$1\"\n__lr_prompt >/dev/null\nprintf '%s' \"${PS1@P}\"\n"
		cmd := exec.CommandContext(t.Context(), bash, "--norc", "--noprofile", "-c", script, "bash", dir) // #nosec G204 -- the test's own script
		cmd.Env = []string{"HOME=" + root, "PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8", "USER=u"}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := strings.Contains(string(out), "followed"); got != tc.followed {
			t.Errorf("%s: followed %v: %q", name, got, out)
		}
	}
}

// The same for zsh, where one is here: names are shown and never run or read
// as prompt codes, and the branch and its mark show in a repository only.
func TestZshPromptWithHostileNames(t *testing.T) {
	t.Parallel()
	zsh, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("needs zsh")
	}
	root := t.TempDir()
	const trick = "$(touch pwned)`touch pwned`%F{red}x%"
	dir := filepath.Join(root, trick+"\x1b]0;x\a")
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("ref: refs/heads/"+trick+"\x1b[2J\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, s := range []Style{Powerline, Blocks, Plain} {
		run := func(in string) string {
			cmd := exec.CommandContext(t.Context(), zsh, "-f", "-o", "promptsubst", "-c", `cd -- "$1"; (exit 7); print -rn -- "${(%%)PS1}"`, "zsh", in) // #nosec G204 -- the test's own script
			cmd.Env = []string{"HOME=" + root, "PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8", "TERM=xterm-256color", "PS1=" + ZshPrompt(Look{Style: s, Env: "prod"})}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s: %v: %s", s, err, out)
			}
			return string(out)
		}
		out := run(dir)
		if strings.Contains(out, "\x1b]0;") || strings.Contains(out, "\x1b[2J") {
			t.Errorf("%s: a name's escape sequence reached the prompt: %q", s, out)
		}
		if strings.Count(out, trick) != 2 || !strings.Contains(out, "PROD") || !strings.Contains(out, "exit 7") {
			t.Errorf("%s: %q", s, out)
		}
		if s == Powerline && !strings.Contains(out, branch) {
			t.Errorf("%s: no branch mark in a repository: %q", s, out)
		}
		if o := run(root); strings.Contains(o, branch) {
			t.Errorf("%s: a branch outside a repository: %q", s, o)
		}
		if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
			t.Fatalf("%s: a name was run", s)
		}
		t.Logf("%q", out)
	}
}
