//go:build linux && desktop

package localterm

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/lumarack/lumarack/internal/shellprompt"
)

type linuxBackend struct{ env []string }

// NewBackend runs the user's login shell on a pseudo terminal. launchEnv is
// the environment the app was started with, before it changed anything of
// its own.
func NewBackend(launchEnv []string) Backend { return linuxBackend{env: launchEnv} }

func (linuxBackend) Elevated() bool { return os.Geteuid() == 0 }

// Shells is the login shell of /etc/passwd, or nothing.
func (b linuxBackend) Shells() ([]Shell, error) {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return nil, fmt.Errorf("reading the user database: %w", err)
	}
	defer func() { _ = f.Close() }()
	path := loginShell(io.LimitReader(f, 1<<20), os.Getuid())
	if !filepath.IsAbs(path) {
		return nil, nil
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return nil, nil
	}
	switch filepath.Base(path) {
	case "nologin", "false":
		return nil, nil
	}
	return []Shell{{ID: "login", Label: "Shell (" + filepath.Base(path) + ")", path: path}}, nil
}

// loginShell is the seventh field of uid's line.
func loginShell(r io.Reader, uid int) string {
	sc := bufio.NewScanner(r)
	want := strconv.Itoa(uid)
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		if len(f) == 7 && f[2] == want {
			return f[6]
		}
	}
	return ""
}

type ptyProcess struct {
	master *os.File
	sid    int
	once   sync.Once
}

func (b linuxBackend) Start(s Shell, cols, rows int, setup Setup) (Process, error) {
	if cols < 1 || cols > 1000 || rows < 1 || rows > 1000 {
		return nil, errors.New("terminal size out of range")
	}
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening a pseudo terminal: %w", err)
	}
	fail := func(doing string, err error) (Process, error) {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%s: %w", doing, err)
	}
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		return fail("unlocking the pseudo terminal", err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		return fail("naming the pseudo terminal", err)
	}
	if err := setSize(fd, cols, rows); err != nil {
		return fail("sizing the pseudo terminal", err)
	}
	slave, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return fail("opening the pseudo terminal", err)
	}
	defer func() { _ = slave.Close() }()
	cmd := exec.CommandContext(context.Background(), s.path, s.args...) // #nosec G204 -- the user's own login shell from /etc/passwd
	cmd.Args[0] = "-" + filepath.Base(s.path)
	cmd.Env = append(append([]string{}, b.env...), "TERM=xterm-256color")
	switch name := filepath.Base(s.path); {
	case setup.Look.Style == shellprompt.Off:
	case name == "bash":
		// --rcfile is read only by a shell that is not a login shell; the
		// setup reads the login files itself.
		cmd.Args = []string{name, "--rcfile", setup.RCFile, "-i"}
	case name == "zsh":
		cmd.Args = append(cmd.Args, "-o", "promptsubst")
		cmd.Env = append(cmd.Env, "PS1="+shellprompt.ZshPrompt(setup.Look))
	}
	if home, err := os.UserHomeDir(); err == nil {
		cmd.Dir = home
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	// Nonblocking, so that closing the file ends a pending Read.
	if err := unix.SetNonblock(fd, true); err != nil {
		return fail("preparing the pseudo terminal", err)
	}
	if err := cmd.Start(); err != nil {
		return fail("starting the shell", err)
	}
	p := &ptyProcess{master: os.NewFile(uintptr(fd), "ptmx"), sid: cmd.Process.Pid}
	go func() { _ = cmd.Wait() }()
	return p, nil
}

func setSize(fd, cols, rows int) error {
	return unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Col: uint16(cols), Row: uint16(rows)}) // #nosec G115 -- bounded
}

func (p *ptyProcess) Read(b []byte) (int, error) {
	n, err := p.master.Read(b)
	if err != nil {
		return n, io.EOF
	}
	return n, nil
}

func (p *ptyProcess) Write(b []byte) (int, error) { return p.master.Write(b) }

func (p *ptyProcess) Resize(cols, rows int) error {
	rc, err := p.master.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = setSize(int(fd), cols, rows) }); err != nil {
		return err
	}
	return serr
}

// Close kills every process of the shell's session, job-control groups
// included, and closes the terminal.
func (p *ptyProcess) Close() error {
	var err error
	p.once.Do(func() {
		killSession(p.sid)
		err = p.master.Close()
	})
	return err
}

// killSession sends SIGKILL to every process whose session is sid. It looks
// twice, for a process forked during the first pass.
func killSession(sid int) {
	for range 2 {
		entries, err := os.ReadDir("/proc")
		if err != nil {
			break
		}
		for _, e := range entries {
			pid, err := strconv.Atoi(e.Name())
			if err != nil || pid <= 1 || pid == os.Getpid() {
				continue
			}
			if s, err := unix.Getsid(pid); err == nil && s == sid {
				_ = unix.Kill(pid, unix.SIGKILL)
			}
		}
	}
}
