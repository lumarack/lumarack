//go:build windows && desktop

package localterm

import (
	"bytes"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/lumarack/lumarack/internal/shellprompt"
)

// output collects a process's output in the background.
type output struct {
	ch   chan []byte
	seen bytes.Buffer
}

func collect(p Process) *output {
	o := &output{ch: make(chan []byte, 256)}
	go func() {
		defer close(o.ch)
		for {
			b := make([]byte, 4096)
			n, err := p.Read(b)
			if n > 0 {
				o.ch <- b[:n]
			}
			if err != nil {
				return
			}
		}
	}()
	return o
}

// until reads until the output holds s, or the process's output ends when s
// is "".
func (o *output) until(t *testing.T, s string) {
	t.Helper()
	timeout := time.After(30 * time.Second)
	for s == "" || !strings.Contains(o.seen.String(), s) {
		select {
		case b, ok := <-o.ch:
			if !ok {
				if s == "" {
					return
				}
				t.Fatalf("output ended before %q: %q", s, o.seen.String())
			}
			o.seen.Write(b)
		case <-timeout:
			t.Fatalf("no %q in %q", s, o.seen.String())
		}
	}
}

func shellByID(t *testing.T, id string) Shell {
	t.Helper()
	shells, err := NewBackend(nil).Shells()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range shells {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("no shell %s in %v", id, shells)
	return Shell{}
}

func TestShellsAreAbsolute(t *testing.T) {
	t.Parallel()
	shells, err := NewBackend(nil).Shells()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, s := range shells {
		if !shellID.MatchString(s.ID) || seen[s.ID] || len(s.path) < 3 || s.path[1] != ':' {
			t.Errorf("bad entry %+v", s)
		}
		seen[s.ID] = true
		t.Logf("%s %q %s %v", s.ID, s.Label, s.path, s.args)
	}
	if !seen["cmd"] || !seen["powershell"] {
		t.Error("CMD or Windows PowerShell missing")
	}
}

func TestConPTY(t *testing.T) {
	t.Setenv("LUMARACK_TEST_SECRET", "not-for-the-shell")
	p, err := NewBackend(nil).Start(shellByID(t, "cmd"), 80, 25, Setup{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()
	o := collect(p)
	if _, err := io.WriteString(p, "echo one%LUMARACK_TEST_SECRET%two & set /a 6*7\r"); err != nil {
		t.Fatal(err)
	}
	// The app's variable is not there, so cmd keeps the reference.
	o.until(t, "one%LUMARACK_TEST_SECRET%two")
	o.until(t, "42")
	if err := p.Resize(120, 40); err != nil {
		t.Errorf("resize: %v", err)
	}
	if _, err := io.WriteString(p, "exit\r"); err != nil {
		t.Fatal(err)
	}
	o.until(t, "") // the output ends by itself when the shell exits
}

func TestConPTYCloseEndsTheTree(t *testing.T) {
	t.Parallel()
	p, err := NewBackend(nil).Start(shellByID(t, "cmd"), 80, 25, Setup{})
	if err != nil {
		t.Fatal(err)
	}
	o := collect(p)
	job := p.(*conPTY).job
	if _, err := io.WriteString(p, "start /b ping -n 60 127.0.0.1\r"); err != nil {
		t.Fatal(err)
	}
	o.until(t, "127.0.0.1:")
	ids := jobProcesses(t, job)
	if len(ids) < 2 {
		t.Fatalf("job holds %d processes", len(ids))
	}
	var handles []windows.Handle
	for _, id := range ids {
		h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(id)) // #nosec G115 -- a process ID
		if err == nil {
			handles = append(handles, h)
		}
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	for _, h := range handles {
		if ev, err := windows.WaitForSingleObject(h, 10_000); err != nil || ev != windows.WAIT_OBJECT_0 {
			t.Error("a process of the tree still runs")
		}
		_ = windows.CloseHandle(h)
	}
	o.until(t, "")
}

func jobProcesses(t *testing.T, job windows.Handle) []uintptr {
	t.Helper()
	var list struct {
		Assigned, InList uint32
		IDs              [64]uintptr
	}
	if err := windows.QueryInformationJobObject(job, windows.JobObjectBasicProcessIdList,
		uintptr(unsafe.Pointer(&list)), uint32(unsafe.Sizeof(list)), nil); err != nil { // #nosec G103
		t.Fatal(err)
	}
	return list.IDs[:list.InList]
}

// Each shell this computer has starts with the prompt and shows it (R0.12).
func TestShellsStartWithThePrompt(t *testing.T) {
	t.Parallel()
	svc := &Service{cfg: Config{Dir: t.TempDir()}}
	setup, err := svc.setup(shellprompt.Powerline)
	if err != nil {
		t.Fatal(err)
	}
	shells, err := NewBackend(nil).Shells()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range shells {
		t.Run(s.ID, func(t *testing.T) {
			if strings.HasPrefix(s.ID, "wsl-") && os.Getenv("LUMARACK_WSL_TEST") == "" {
				t.Skip("starts a WSL distribution; set LUMARACK_WSL_TEST=1")
			}
			p, err := NewBackend(nil).Start(s, 120, 30, setup)
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var out []byte
			done := make(chan struct{})
			go func() {
				defer close(done)
				b := make([]byte, 4096)
				for {
					n, err := p.Read(b)
					mu.Lock()
					out = append(out, b[:n]...)
					mu.Unlock()
					// The console asks where its cursor is before it goes on.
					if strings.Contains(string(b[:n]), "\x1b[6n") {
						_, _ = p.Write([]byte("\x1b[1;1R"))
					}
					if err != nil {
						return
					}
				}
			}()
			// cmd has no environment to show; the others name the user.
			user := strings.ToLower(os.Getenv("USERNAME"))
			if s.ID == "cmd" || strings.HasPrefix(s.ID, "wsl-") {
				user = ""
			}
			shown := func() bool {
				mu.Lock()
				defer mu.Unlock()
				return len(out) > 0 && strings.Contains(strings.ToLower(string(out)), user)
			}
			// A first start can take long on a busy machine, so the wait
			// ends with the prompt, not after a guessed time.
			for deadline := time.Now().Add(time.Minute); !shown() && time.Now().Before(deadline); {
				time.Sleep(100 * time.Millisecond)
			}
			ok := shown()
			if os.Getenv("LUMARACK_PROMPT_SHOW") != "" {
				time.Sleep(time.Second)
				mu.Lock()
				t.Logf("%q", out)
				mu.Unlock()
			}
			_ = p.Close()
			<-done
			if !ok {
				t.Errorf("no prompt: %q", out)
			}
		})
	}
}
