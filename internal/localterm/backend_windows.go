//go:build windows && desktop

package localterm

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/lumarack/lumarack/internal/shellprompt"
)

type winBackend struct{}

// NewBackend is this computer's shells through the Windows pseudo console.
// launchEnv is not used on Windows: every shell gets a fresh environment of
// the user's logon token.
func NewBackend(_ []string) Backend { return winBackend{} }

func (winBackend) Elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

var distroName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Shells is the fixed list, each found at an absolute path under a folder
// Windows names, never through PATH.
func (winBackend) Shells() ([]Shell, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, fmt.Errorf("finding the system directory: %w", err)
	}
	var out []Shell
	add := func(id, label, path string, args ...string) bool {
		if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() || !filepath.IsAbs(path) {
			return false
		}
		out = append(out, Shell{ID: id, Label: label, path: path, args: args})
		return true
	}
	programFiles, _ := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	localApps, _ := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if programFiles != "" {
		add("pwsh", "PowerShell 7", filepath.Join(programFiles, "PowerShell", "7", "pwsh.exe"))
	}
	add("powershell", "Windows PowerShell", filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"))
	add("cmd", "Command Prompt", filepath.Join(system, "cmd.exe"))
	var gitDirs []string
	if programFiles != "" {
		gitDirs = append(gitDirs, filepath.Join(programFiles, "Git"))
	}
	if localApps != "" {
		gitDirs = append(gitDirs, filepath.Join(localApps, "Programs", "Git"))
	}
	for _, d := range gitDirs {
		if add("gitbash", "Git Bash", filepath.Join(d, "bin", "bash.exe"), "--login", "-i") {
			break
		}
	}
	wsl := filepath.Join(system, "wsl.exe")
	for _, d := range distributions() {
		add("wsl-"+d.id, "WSL: "+d.name, wsl, "-d", d.name, "--cd", "~")
	}
	return out, nil
}

type distribution struct{ id, name string }

// distributions reads the user's WSL distributions from the registry,
// without starting WSL. Docker Desktop's own are left out.
func distributions() []distribution {
	const root = `Software\Microsoft\Windows\CurrentVersion\Lxss`
	k, err := registry.OpenKey(registry.CURRENT_USER, root, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer func() { _ = k.Close() }()
	keys, err := k.ReadSubKeyNames(64)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil
	}
	var out []distribution
	for _, key := range keys {
		d, err := registry.OpenKey(registry.CURRENT_USER, root+`\`+key, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		name, _, err := d.GetStringValue("DistributionName")
		_ = d.Close()
		id := strings.ToLower(strings.Trim(key, "{}"))
		if err != nil || !distroName.MatchString(name) || strings.HasPrefix(name, "docker-desktop") ||
			!shellID.MatchString("wsl-"+id) {
			continue
		}
		out = append(out, distribution{id: id, name: name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// conPTY is a shell on a pseudo console, in a job that ends every process it
// started when it is closed, also if this app dies.
type conPTY struct {
	in, out *os.File

	mu      sync.Mutex
	console windows.Handle
	job     windows.Handle
	closed  bool
}

func coord(cols, rows int) windows.Coord {
	return windows.Coord{X: int16(cols), Y: int16(rows)} // #nosec G115 -- the caller bounds the size
}

func pipe() (r, w *os.File, err error) {
	var rh, wh windows.Handle
	// No security attributes: neither end is inherited.
	if err := windows.CreatePipe(&rh, &wh, nil, 0); err != nil {
		return nil, nil, fmt.Errorf("creating a pipe: %w", err)
	}
	return os.NewFile(uintptr(rh), "|0"), os.NewFile(uintptr(wh), "|1"), nil
}

// promptArgs is the shell's arguments with the prompt's setup.
func promptArgs(s Shell, setup Setup) []string {
	l := setup.Look
	if l.Style == shellprompt.Off {
		return s.args
	}
	switch {
	case s.ID == "pwsh" || s.ID == "powershell":
		return []string{"-NoLogo", "-NoExit", "-Command", shellprompt.PowerShell(l)}
	case s.ID == "cmd":
		// No argument needs quoting, which cmd reads in its own way.
		return append([]string{"/K", "prompt"}, shellprompt.CmdPrompt(l))
	case s.ID == "gitbash":
		return []string{"--rcfile", filepath.ToSlash(setup.RCFile), "-i"}
	case strings.HasPrefix(s.ID, "wsl-"):
		return append(append([]string{}, s.args...), "-e", "sh", "-c", shellprompt.WSLScript(l))
	}
	return s.args
}

func (winBackend) Start(s Shell, cols, rows int, setup Setup) (_ Process, err error) {
	if cols < 1 || cols > 1000 || rows < 1 || rows > 1000 {
		return nil, errors.New("terminal size out of range")
	}
	inR, inW, err := pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := pipe()
	if err != nil {
		_, _ = inR.Close(), inW.Close()
		return nil, err
	}
	p := &conPTY{in: inW, out: outR}
	// The console keeps its own copies of its ends.
	defer func() { _, _ = inR.Close(), outW.Close() }()
	defer func() {
		if err != nil {
			_ = p.Close()
		}
	}()
	if err := windows.CreatePseudoConsole(coord(cols, rows), windows.Handle(inR.Fd()), windows.Handle(outW.Fd()), 0, &p.console); err != nil {
		return nil, fmt.Errorf("creating the pseudo console: %w", err)
	}
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return nil, fmt.Errorf("creating the attribute list: %w", err)
	}
	defer attrs.Delete()
	// The attribute's value is the console handle itself.
	console := *(*unsafe.Pointer)(unsafe.Pointer(&p.console)) // #nosec G103
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, console, unsafe.Sizeof(p.console)); err != nil {
		return nil, fmt.Errorf("attaching the pseudo console: %w", err)
	}

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("creating the job: %w", err)
	}
	p.job = job
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil { // #nosec G103
		return nil, fmt.Errorf("limiting the job: %w", err)
	}

	// A fresh environment of the user's logon, without anything this app's
	// process holds (T114).
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, windows.GetCurrentProcessToken(), false); err != nil {
		return nil, fmt.Errorf("building the environment: %w", err)
	}
	defer func() { _ = windows.DestroyEnvironmentBlock(env) }()

	app, err := windows.UTF16PtrFromString(s.path)
	if err != nil {
		return nil, fmt.Errorf("shell path: %w", err)
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{s.path}, promptArgs(s, setup)...)))
	if err != nil {
		return nil, fmt.Errorf("command line: %w", err)
	}
	var dir *uint16
	if home, err := windows.KnownFolderPath(windows.FOLDERID_Profile, 0); err == nil {
		if dir, err = windows.UTF16PtrFromString(home); err != nil {
			dir = nil
		}
	}
	si := windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(si)) // #nosec G103 G115
	// Empty standard handles, so that the child takes the console's and not
	// any of this process's.
	si.Flags = windows.STARTF_USESTDHANDLES
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(app, line, nil, nil, false,
		windows.CREATE_SUSPENDED|windows.CREATE_UNICODE_ENVIRONMENT|windows.EXTENDED_STARTUPINFO_PRESENT,
		env, dir, &si.StartupInfo, &pi); err != nil {
		return nil, fmt.Errorf("creating the process: %w", err)
	}
	defer func() { _ = windows.CloseHandle(pi.Thread) }()
	// Suspended until it is in the job, so that nothing it starts escapes.
	if err := windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Process)
		return nil, fmt.Errorf("adding the process to the job: %w", err)
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.CloseHandle(pi.Process)
		return nil, fmt.Errorf("starting the process: %w", err)
	}
	// The console keeps the output open after the shell exits; closing it
	// is what ends Read.
	go func() {
		_, _ = windows.WaitForSingleObject(pi.Process, windows.INFINITE)
		_ = windows.CloseHandle(pi.Process)
		p.closeConsole()
	}()
	return p, nil
}

func (p *conPTY) Read(b []byte) (int, error) {
	n, err := p.out.Read(b)
	if err != nil {
		return n, io.EOF
	}
	return n, nil
}

func (p *conPTY) Write(b []byte) (int, error) { return p.in.Write(b) }

func (p *conPTY) Resize(cols, rows int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.console == 0 {
		return nil
	}
	return windows.ResizePseudoConsole(p.console, coord(cols, rows))
}

// closeConsole closes the pseudo console once. Older Windows waits in it
// until the output is read, so the caller must not hold the reader.
func (p *conPTY) closeConsole() {
	p.mu.Lock()
	h := p.console
	p.console = 0
	p.mu.Unlock()
	if h != 0 {
		windows.ClosePseudoConsole(h)
	}
}

// Close ends every process of the job and the console.
func (p *conPTY) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	job := p.job
	p.mu.Unlock()
	var err error
	if job != 0 {
		if terr := windows.TerminateJobObject(job, 1); terr != nil {
			err = fmt.Errorf("ending the processes: %w", terr)
		}
		_ = windows.CloseHandle(job)
	}
	_ = p.in.Close()
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		_, _ = io.Copy(io.Discard, p.out)
	}()
	p.closeConsole()
	go func() {
		<-drained
		_ = p.out.Close()
	}()
	return err
}
