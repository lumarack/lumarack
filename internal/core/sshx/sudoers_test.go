package sshx

import (
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestSudoersRules: every form of a rule that turns off sudo's question is
// found, on its own and in the quotes of the whole script (T210).
func TestSudoersRules(t *testing.T) {
	t.Parallel()
	sh, err := osexec.LookPath("sh")
	if err != nil {
		t.Skip("needs a shell")
	}
	dir := filepath.ToSlash(t.TempDir())
	if err := os.MkdirAll(dir+"/sudoers.d", 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"sudoers": "# NOPASSWD in a comment\nroot ALL=(ALL) ALL\n%#1001 ALL=(ALL) NOPASSWD: ALL\n#1000 ALL=(ALL) NOPASSWD: ALL\n" +
			"bob ALL=(#0) NOPASSWD: ALL\nDefaults:#1000 !authenticate\nDefaults env_reset, \\\n  !authenticate\nann ALL=(ALL) \\\nNOPASSWD: ALL",
		"sudoers.d/ops": "ops ALL=(ALL) NOPASSWD: ALL # daily work",
		"sudoers.d/web": "Defaults secure_path=/bin\n",
	} {
		if err := os.WriteFile(dir+"/"+name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if inQuotes := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(sudoersRules); inQuotes != sudoersQuoted {
		t.Errorf("sudoersQuoted is not sudoersRules in quotes, which is\n%s", inQuotes)
	}
	script := strings.ReplaceAll(sudoersRules, "/etc/", dir+"/")
	for name, s := range map[string]string{"alone": script, "in quotes": `sh -c "` + strings.ReplaceAll(sudoersQuoted, "/etc/", dir+"/") + `"`} {
		out, err := osexec.CommandContext(t.Context(), sh, "-c", s).Output() // #nosec G204 -- the constant
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := strings.Split(strings.TrimSpace(string(out)), "\n")
		want := []string{"%#1001 ", "#1000 ", "bob ", "Defaults:#1000 ", "Defaults env_reset,", "ann ALL=(ALL) NOPASSWD", "ops "}
		if len(got) != len(want) {
			t.Fatalf("%s: %q", name, got)
		}
		for i := range want {
			if !strings.HasPrefix(got[i], want[i]) {
				t.Errorf("%s: %q, want %q", name, got[i], want[i])
			}
		}
		if !strings.HasSuffix(got[4], "!authenticate") {
			t.Errorf("%s: a line that goes on: %q", name, got[4])
		}
	}
}
