//go:build windows

package shellprompt

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The prompt function in Windows PowerShell itself: the branch, a failed
// command, and names that look like code are shown and never run. It runs
// without a console, so nothing lands in the user's command history.
func TestPowerShellPromptRuns(t *testing.T) {
	t.Parallel()
	const trick, head = "$(ni pwned) `$x; {0}'", "$(ni pwned2)"
	dir := filepath.Join(t.TempDir(), trick)
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("ref: refs/heads/"+head+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, style := range []Style{Powerline, Blocks, Plain} {
		t.Run(string(style), func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			script := "[Console]::OutputEncoding = [Text.Encoding]::UTF8\n" + PowerShell(Look{Style: style, Env: "prod"}) +
				"\nSet-Location -LiteralPath '" + strings.ReplaceAll(dir, "'", "''") + "'\n" +
				"[Console]::WriteLine((prompt))\nGet-Item nothing-here -ErrorAction SilentlyContinue\n[Console]::WriteLine((prompt))\n"
			file := filepath.Join(t.TempDir(), "p.ps1")
			if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(ctx, "powershell.exe", // #nosec G204 -- the test's own script
				"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file)
			// A prompt tool of whoever runs the test is not part of it.
			for _, v := range os.Environ() {
				if name, _, _ := strings.Cut(v, "="); name != "STARSHIP_SHELL" && name != "POSH_SHELL_VERSION" {
					cmd.Env = append(cmd.Env, v)
				}
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(out), "\r", "")), "\n")
			if len(lines) != 2 {
				t.Fatalf("got %q", out)
			}
			for _, l := range lines {
				if !strings.Contains(l, trick) || !strings.Contains(l, head) || !strings.Contains(l, "PROD ") {
					t.Errorf("a name is missing or changed: %q", l)
				}
			}
			if strings.Contains(lines[0], "failed") || !strings.Contains(lines[1], "failed") {
				t.Errorf("failure mark: %q", lines)
			}
			t.Logf("%q", lines[1])
		})
	}
	t.Cleanup(func() {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 {
			t.Errorf("a name was run: %v %v", entries, err)
		}
	})
}
