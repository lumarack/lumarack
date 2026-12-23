//go:build linux && desktop

package localterm

import (
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLoginShell(t *testing.T) {
	t.Parallel()
	accounts := "root:x:0:0:root:/root:/bin/bash\nbroken:line\nme:x:1000:1000::/home/me:/usr/bin/zsh\n"
	for uid, want := range map[int]string{0: "/bin/bash", 1000: "/usr/bin/zsh", 1001: ""} {
		if got := loginShell(strings.NewReader(accounts), uid); got != want {
			t.Errorf("uid %d: %q", uid, got)
		}
	}
}

// ptyOutput reads p until want appears.
func ptyOutput(t *testing.T, p Process, want *regexp.Regexp) string {
	t.Helper()
	found := make(chan string, 1)
	go func() {
		var all []byte
		b := make([]byte, 4096)
		for {
			n, err := p.Read(b)
			all = append(all, b[:n]...)
			if m := want.Find(all); m != nil {
				found <- string(m)
				return
			}
			if err != nil {
				found <- ""
				return
			}
		}
	}()
	select {
	case s := <-found:
		if s == "" {
			t.Fatalf("output ended before %v", want)
		}
		return s
	case <-time.After(20 * time.Second):
		t.Fatalf("no %v", want)
		return ""
	}
}

// Close ends the whole session, a background job in its own process group
// included, and the shell gets the environment given and nothing else.
func TestPTY(t *testing.T) {
	t.Parallel()
	b := NewBackend([]string{"PATH=/usr/bin:/bin", "LUMARACK_GIVEN=yes"})
	p, err := b.Start(Shell{ID: "login", path: "/bin/sh"}, 80, 25, Setup{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	if _, err := io.WriteString(p, "set -m; sleep 60 & echo job=$!:$LUMARACK_GIVEN:${HOSTNAME:-none}.\n"); err != nil {
		t.Fatal(err)
	}
	m := ptyOutput(t, p, regexp.MustCompile(`job=(\d+):yes:[^$]*?\.`))
	pid, err := strconv.Atoi(strings.Split(strings.TrimPrefix(m, "job="), ":")[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Resize(120, 40); err != nil {
		t.Errorf("resize: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
	for range 200 {
		// Gone, or a zombie waiting for its parent.
		stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil || strings.Contains(string(stat), ") Z ") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = unix.Kill(pid, unix.SIGKILL)
	t.Error("the background job outlived the terminal")
}
