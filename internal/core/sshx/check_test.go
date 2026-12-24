package sshx

import (
	osexec "os/exec"
	"strings"
	"testing"
)

// TestCheckScripts: what runs without a user asks for no root and takes no
// input (T202), and answers in a plain shell.
func TestCheckScripts(t *testing.T) {
	t.Parallel()
	for op, s := range checkScripts {
		for _, bad := range []string{"sudo", " su ", "doas", "pkexec", "read -r", "\n", "`", "!"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s holds %q", op, bad)
			}
		}
		if strings.Count(s, "'") != 2 {
			t.Errorf("%s is not one single-quoted word", op)
		}
	}
	b := newToolBox(t)
	b.program("sudo", `echo asked >>"`+b.home+`/sudo.log"`)
	script := strings.Replace(checkState, "PATH=", "PATH="+b.bin+":", 1)
	out, err := osexec.CommandContext(t.Context(), "/bin/sh", "-c", script).Output() // #nosec G204 -- the constant
	if err != nil {
		t.Fatal(err)
	}
	if r, err := parseTool(out); err != nil || r.Status != 0 || !strings.Contains(string(r.Output), "@@LRT:disks@@") {
		t.Errorf("%v %q", err, out)
	}
	if b.read("sudo.log") != "" {
		t.Error("sudo was asked")
	}
}
