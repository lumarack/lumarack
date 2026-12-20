//go:build linux

package desktop

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/lumarack/lumarack/internal/core/serialx"
)

// ptyPair opens a pseudo-terminal: the master (the "device side" the test
// drives) and the slave's path (the "port").
func ptyPair(t *testing.T) (*os.File, string) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no /dev/ptmx: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	rc, _ := m.SyscallConn()
	var n int
	var ierr error
	_ = rc.Control(func(fd uintptr) {
		if ierr = unix.IoctlSetPointerInt(int(fd), unix.TIOCSPTLCK, 0); ierr != nil {
			return
		}
		n, ierr = unix.IoctlGetInt(int(fd), unix.TIOCGPTN)
	})
	if ierr != nil {
		t.Skipf("pty: %v", ierr)
	}
	// Raw master, so that the test sees bytes as they are.
	_ = rc.Control(func(fd uintptr) {
		tm, err := unix.IoctlGetTermios(int(fd), unix.TCGETS)
		if err != nil {
			return
		}
		tm.Iflag &^= unix.ICRNL | unix.IXON
		tm.Oflag &^= unix.OPOST
		tm.Lflag &^= unix.ECHO | unix.ICANON | unix.ISIG
		_ = unix.IoctlSetTermios(int(fd), unix.TCSETS, tm)
	})
	return m, fmt.Sprintf("/dev/pts/%d", n)
}

func TestLinuxPTYReadWriteSettingsClose(t *testing.T) {
	t.Parallel()
	master, path := ptyPair(t)
	dev, err := openTTY(path, serialx.Default())
	if err != nil {
		t.Fatal(err)
	}
	// Device output reaches Read, byte for byte (no CR/LF mangling).
	if _, err := master.Write([]byte("login:\r\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := dev.Read(buf)
	if err != nil || string(buf[:n]) != "login:\r\n" {
		t.Fatalf("read = %q, %v", buf[:n], err)
	}
	// Input reaches the device unchanged.
	if _, err := dev.Write([]byte("admin\r")); err != nil {
		t.Fatal(err)
	}
	_ = master.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err = master.Read(buf)
	if err != nil || string(buf[:n]) != "admin\r" {
		t.Fatalf("device saw %q, %v", buf[:n], err)
	}
	// Settings apply and read back.
	// A pty keeps 8 data bits and no parity whatever is asked (as a driver
	// that lacks a setting does); the read-back check turns that into an error.
	if err := dev.Apply(serialx.Settings{Baud: 9600, DataBits: 7, Parity: serialx.ParityEven, StopBits: 1, Flow: serialx.FlowNone}); err == nil {
		t.Fatal("settings the port ignored were accepted")
	}
	want := serialx.Settings{Baud: 115200, DataBits: 8, Parity: serialx.ParityNone, StopBits: 2, Flow: serialx.FlowRTSCTS}
	if err := dev.Apply(want); err != nil {
		t.Fatal(err)
	}
	var tm *unix.Termios
	err = dev.(*ttyDevice).control(func(fd int) error {
		var e error
		tm, e = unix.IoctlGetTermios(fd, unix.TCGETS)
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	c := tm.Cflag
	if c&unix.CBAUD != unix.B115200 || c&unix.CSIZE != unix.CS8 || c&unix.PARENB != 0 ||
		c&unix.CSTOPB == 0 || c&unix.CRTSCTS == 0 || c&unix.CLOCAL == 0 {
		t.Fatalf("cflag = %#x", c)
	}
	// Close unblocks a Read in progress and is idempotent.
	done := make(chan error, 1)
	go func() { _, err := dev.Read(buf); done <- err }()
	time.Sleep(50 * time.Millisecond)
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read returned no error after close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("close did not unblock Read")
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

func TestLinuxExclusive(t *testing.T) {
	t.Parallel()
	_, path := ptyPair(t)
	dev, err := openTTY(path, serialx.Default())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openTTY(path, serialx.Default()); !errors.Is(err, serialx.ErrBusy) {
		t.Fatalf("second open: %v, want busy", err)
	}
	// A program that locks the port first makes us busy as well.
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if _, err := openTTY(path, serialx.Default()); !errors.Is(err, serialx.ErrBusy) {
		t.Fatalf("open of a locked port: %v, want busy", err)
	}
	_ = unix.Close(fd)
	// After release the port opens again (Close released lock and TIOCEXCL).
	dev, err = openTTY(path, serialx.Default())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	_ = dev.Close()
}

func TestLinuxBreakOnPTY(t *testing.T) {
	t.Parallel()
	_, path := ptyPair(t)
	dev, err := openTTY(path, serialx.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dev.Close() }()
	err = dev.Break(t.Context(), 10*time.Millisecond)
	// Pseudo-terminals may not implement BREAK; real UART drivers do.
	if err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOTTY) {
		t.Fatalf("break: %v", err)
	}
}

func TestLinuxOpenRefusesNonTTYAndSymlink(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"/dev/null", "/dev/zero"} {
		if _, err := openTTY(p, serialx.Default()); err == nil {
			t.Errorf("%s opened as a serial port", p)
		}
	}
	// O_NOFOLLOW: a link to a pty is refused even when the caller's pattern would match it.
	_, path := ptyPair(t)
	link := filepath.Join(t.TempDir(), "ttyUSB0")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := openTTY(link, serialx.Default()); err == nil {
		t.Fatal("a symlink was followed")
	}
	if _, err := openTTY(filepath.Join(t.TempDir(), "missing"), serialx.Default()); !errors.Is(err, serialx.ErrGone) {
		t.Fatalf("missing: %v", err)
	}
}

func TestLinuxMapOpenErr(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]error{unix.EACCES: serialx.ErrPermission, unix.EPERM: serialx.ErrPermission,
		unix.EBUSY: serialx.ErrBusy, unix.EWOULDBLOCK: serialx.ErrBusy, unix.ENOENT: serialx.ErrGone,
		unix.ENODEV: serialx.ErrGone, unix.EIO: serialx.ErrGone, unix.ELOOP: errRefused} {
		if got := mapOpenErr(err); !errors.Is(got, want) {
			t.Errorf("%v -> %v, want %v", err, got, want)
		}
	}
}

// fakeTree is a /dev with plain files standing in for devices: charDev
// says which of them count as character devices.
type fakeTree struct {
	root string
	char map[string]bool
	b    *linuxSerial
}

func newFakeTree(t *testing.T) *fakeTree {
	t.Helper()
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "dev/serial/by-id"), 0o750))
	must(os.MkdirAll(filepath.Join(root, "sys/ttyS0"), 0o750))
	must(os.MkdirAll(filepath.Join(root, "sys/ttyS1"), 0o750))
	must(os.WriteFile(filepath.Join(root, "sys/ttyS0/type"), []byte("0\n"), 0o600))
	must(os.WriteFile(filepath.Join(root, "sys/ttyS1/type"), []byte("4\n"), 0o600))
	f := &fakeTree{root: root, char: map[string]bool{}}
	for _, n := range []string{"ttyS0", "ttyS1", "ttyUSB0", "ttyACM0", "tty0", "mem", "ttyUSB1"} {
		p := filepath.Join(root, "dev", n)
		must(os.WriteFile(p, nil, 0o600))
		f.char[p] = n != "ttyUSB1" // ttyUSB1 is a regular file
	}
	dev := filepath.Join(root, "dev")
	f.b = &linuxSerial{dev: dev, byID: filepath.Join(dev, "serial/by-id"), sysTTY: filepath.Join(root, "sys"),
		allowed: regexp.MustCompile("^" + regexp.QuoteMeta(dev) + `/tty(S|USB|ACM)[0-9]{1,3}$`),
		charDev: func(p string) bool { return f.char[p] }}
	return f
}

func TestLinuxEnumerate(t *testing.T) {
	t.Parallel()
	f := newFakeTree(t)
	byID := f.b.byID
	link := func(name, target string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(byID, name)); err != nil {
			t.Fatal(err)
		}
	}
	link("usb-FTDI_FT232R-if00-port0", "../../ttyUSB0")      // good, relative
	link("usb-abs", filepath.Join(f.root, "dev", "ttyACM0")) // good, absolute
	link("usb-evil-mem", "../../mem")                        // target outside the patterns
	link("usb-evil-tty0", "../../tty0")                      // not serial
	link("usb-notchar", "../../ttyUSB1")                     // not a character device
	link("usb-loop-a", "usb-loop-b")                         // symlink loop
	link("usb-loop-b", "usb-loop-a")                         //
	link("usb-chain", "usb-FTDI_FT232R-if00-port0")          // link to a link
	link("usb-dotdot", "../../ttyUSB0/../mem")               // cleans to a non-pattern path
	link("bad name;rm", "../../ttyUSB0")                     // name outside the by-id charset
	link("usb-esc\x1b[2J", "../../ttyUSB0")                  // control characters in the name
	got, err := f.b.Enumerate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var labels []string
	for _, p := range got {
		labels = append(labels, p.Label)
		if strings.Contains(p.Label, f.root) {
			t.Errorf("label %q leaks a path", p.Label)
		}
	}
	want := []string{"usb-FTDI_FT232R-if00-port0", "usb-abs", "ttyUSB0", "ttyACM0", "ttyS1"}
	slicesEqual := func(a, b []string) bool { return strings.Join(a, "|") == strings.Join(b, "|") }
	// by-id entries come sorted by name (ReadDir); devices after.
	if !slicesEqual(labels, []string{"usb-FTDI_FT232R-if00-port0", "usb-abs", "ttyUSB0", "ttyACM0", "ttyS1"}) {
		t.Fatalf("labels = %v, want %v", labels, want)
	}
	if got[0].Detail != "ttyUSB0" {
		t.Errorf("detail = %q", got[0].Detail)
	}
}

func TestLinuxOpenRefusesPathsOutsidePatterns(t *testing.T) {
	t.Parallel()
	f := newFakeTree(t)
	byID := f.b.byID
	dev := filepath.Join(f.root, "dev")
	for _, ref := range []string{
		"/dev/mem", "/dev/null", "/dev/sda", "/dev/pts/0", "/dev/tty0", "/dev/ttyS0/../mem", "/dev/ttyS0/", "ttyS0", "",
		filepath.Join(dev, "mem"), filepath.Join(dev, "tty0"), filepath.Join(dev, "ttyS1") + "/../mem",
		filepath.Join(dev, "serial", "other", "x"), byID + "/../mem", byID + "/sub/x", byID + "/",
	} {
		if _, err := f.b.Open(t.Context(), serialx.Found{Label: "x", Ref: ref}, serialx.Default()); err == nil ||
			errors.Is(err, serialx.ErrBusy) || errors.Is(err, serialx.ErrPermission) {
			t.Errorf("ref %q: err = %v, want refusal", ref, err)
		}
	}
	// The same through the real backend's patterns.
	prod := NewSerialBackend()
	for _, ref := range []string{"/dev/mem", "/dev/pts/0", "/dev/ttyS0/../mem", "/dev/tty0", "/dev/ptmx", "/etc/passwd"} {
		if _, err := prod.Open(t.Context(), serialx.Found{Label: "x", Ref: ref}, serialx.Default()); !errors.Is(err, errRefused) {
			t.Errorf("real backend, ref %q: err = %v, want refused", ref, err)
		}
	}
}

// A by-id link that is retargeted between enumeration and open (hot-plug,
// or an attacker with write access to the link) is checked again at Open.
func TestLinuxLinkRetargetedAfterEnumeration(t *testing.T) {
	t.Parallel()
	f := newFakeTree(t)
	link := filepath.Join(f.b.byID, "usb-x")
	if err := os.Symlink("../../ttyUSB0", link); err != nil {
		t.Fatal(err)
	}
	got, err := f.b.Enumerate(t.Context())
	if err != nil || len(got) == 0 || got[0].Label != "usb-x" {
		t.Fatalf("enumerate = %v, %v", got, err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"../../mem", "/dev/mem", "../../../../etc/passwd", "usb-x"} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := f.b.Open(t.Context(), got[0], serialx.Default()); !errors.Is(err, errRefused) {
			t.Errorf("target %q: err = %v, want refused", target, err)
		}
		_ = os.Remove(link)
	}
}

func TestLinuxOpenThroughService(t *testing.T) {
	t.Parallel()
	master, path := ptyPair(t)
	// A backend whose only allowed path is the pty's slave.
	b := &linuxSerial{dev: "/dev/pts", byID: "/nonexistent/by-id", sysTTY: "/nonexistent",
		allowed: regexp.MustCompile("^" + regexp.QuoteMeta(path) + "$"), charDev: isCharDevice}
	dev, err := b.Open(t.Context(), serialx.Found{Label: "pts", Ref: path}, serialx.Default())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dev.Close() }()
	// A hostile 10 MiB burst is read in bounded chunks through a session-sized buffer.
	const burst = 10 << 20
	go func() {
		chunk := bytes.Repeat([]byte{'Z'}, 16<<10)
		for sent := 0; sent < burst; sent += len(chunk) {
			if _, err := master.Write(chunk); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, serialx.MaxChunk)
	var total int
	deadline := time.Now().Add(30 * time.Second)
	for total < burst && time.Now().Before(deadline) {
		n, err := dev.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if n > serialx.MaxChunk {
			t.Fatalf("read %d bytes", n)
		}
		total += n
	}
	if total < burst {
		t.Fatalf("read %d of %d", total, burst)
	}
}
