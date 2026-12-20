//go:build linux

package desktop

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/lumarack/lumarack/internal/core/serialx"
)

// The Linux serial backend (T10.5a, Decisions 1, 2 and 7; T94). It uses
// termios through x/sys and Go's poller for reads, so Close unblocks a
// read. Lumarack never changes device permissions: a port the user cannot
// open is ErrPermission.

const (
	linuxDevDir  = "/dev"
	linuxByIDDir = "/dev/serial/by-id"
	linuxSysTTY  = "/sys/class/tty"
)

var (
	// linuxPorts are the only device paths ever opened, after links are
	// resolved.
	linuxPorts = regexp.MustCompile(`^/dev/tty(S|USB|ACM)[0-9]{1,3}$`)
	// linuxByIDName is a /dev/serial/by-id entry name (udev escapes
	// everything else).
	linuxByIDName = regexp.MustCompile(`^[A-Za-z0-9._:+@=-]{1,160}$`)
)

// errRefused is returned for a path the backend does not open.
var errRefused = errors.New("serial port path refused")

type linuxSerial struct {
	dev, byID, sysTTY string
	allowed           *regexp.Regexp
	// charDev reports whether path is a character device that is not a
	// link; tests replace it.
	charDev func(path string) bool
}

// NewSerialBackend returns the serial backend of this OS.
func NewSerialBackend() serialx.Backend {
	return &linuxSerial{dev: linuxDevDir, byID: linuxByIDDir, sysTTY: linuxSysTTY, allowed: linuxPorts, charDev: isCharDevice}
}

func isCharDevice(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode()&os.ModeCharDevice != 0 && fi.Mode()&os.ModeSymlink == 0
}

// Enumerate lists /dev/serial/by-id links (labelled by name, shown with
// their target) and the ttyS, ttyUSB and ttyACM devices that exist.
func (b *linuxSerial) Enumerate(ctx context.Context) ([]serialx.Found, error) {
	var out []serialx.Found
	if ents, err := os.ReadDir(b.byID); err == nil {
		for _, e := range ents {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			link := filepath.Join(b.byID, e.Name())
			if !linuxByIDName.MatchString(e.Name()) {
				continue
			}
			target, err := b.resolve(link)
			if err != nil {
				continue
			}
			out = append(out, serialx.Found{Label: e.Name(), Detail: filepath.Base(target), Ref: link})
		}
	}
	for _, kind := range []string{"ttyUSB", "ttyACM", "ttyS"} {
		matches, err := filepath.Glob(filepath.Join(b.dev, kind+"*"))
		if err != nil {
			continue
		}
		slices.Sort(matches)
		for _, m := range matches {
			if !b.allowed.MatchString(m) || !b.charDev(m) {
				continue
			}
			if kind == "ttyS" && b.noUART(filepath.Base(m)) {
				continue
			}
			out = append(out, serialx.Found{Label: filepath.Base(m), Ref: m})
		}
	}
	if len(out) > serialx.MaxPorts {
		out = out[:serialx.MaxPorts]
	}
	return out, nil
}

// noUART reports whether the kernel says a legacy ttyS node has no UART
// behind it (sysfs type 0); most ttyS nodes of a PC are such ghosts.
func (b *linuxSerial) noUART(name string) bool {
	v, err := os.ReadFile(filepath.Join(b.sysTTY, name, "type")) //nolint:gosec // name is a ttyS entry
	return err == nil && strings.TrimSpace(string(v)) == "0"
}

// resolve returns the device path a by-id link points to, reading the
// link once: the target must itself be an allowed path and a character
// device, not another link (so loops and chains are refused).
func (b *linuxSerial) resolve(link string) (string, error) {
	if filepath.Dir(link) != b.byID {
		return "", errRefused
	}
	target, err := os.Readlink(link)
	if err != nil {
		return "", errRefused
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(b.byID, target)
	}
	target = filepath.Clean(target)
	if !b.allowed.MatchString(target) || !b.charDev(target) {
		return "", errRefused
	}
	return target, nil
}

// path turns a Ref into the device path to open, or refuses it.
func (b *linuxSerial) path(ref string) (string, error) {
	if filepath.Clean(ref) != ref {
		return "", errRefused
	}
	if filepath.Dir(ref) == b.byID {
		if !linuxByIDName.MatchString(filepath.Base(ref)) {
			return "", errRefused
		}
		return b.resolve(ref)
	}
	if !b.allowed.MatchString(ref) {
		return "", errRefused
	}
	return ref, nil
}

// Open opens the port exclusively, 8N1-style raw, with the settings.
func (b *linuxSerial) Open(ctx context.Context, f serialx.Found, s serialx.Settings) (serialx.Device, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	path, err := b.path(f.Ref)
	if err != nil {
		return nil, err
	}
	return openTTY(path, s)
}

// openTTY opens path (already checked against the patterns). It is split
// from Open so that tests can open a pseudo-terminal's slave.
func openTTY(path string, s serialx.Settings) (serialx.Device, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_NOCTTY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, mapOpenErr(err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd) // also drops the flock and TIOCEXCL
		}
	}()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, mapOpenErr(err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR {
		return nil, errRefused
	}
	orig, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, errRefused // not a terminal
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, mapOpenErr(err)
	}
	if err := unix.IoctlSetInt(fd, unix.TIOCEXCL, 0); err != nil {
		return nil, mapOpenErr(err)
	}
	if err := applyTermios(fd, s); err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "serial")
	if file == nil {
		return nil, errRefused
	}
	ok = true
	return &ttyDevice{f: file, orig: *orig}, nil
}

func mapOpenErr(err error) error {
	switch {
	case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM), errors.Is(err, unix.EROFS):
		return serialx.ErrPermission
	case errors.Is(err, unix.EBUSY), errors.Is(err, unix.EWOULDBLOCK):
		return serialx.ErrBusy
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENODEV), errors.Is(err, unix.ENXIO), errors.Is(err, unix.EIO):
		return serialx.ErrGone
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
		return errRefused
	}
	return fmt.Errorf("opening serial port: %w", err)
}

var linuxBauds = map[int]uint32{300: unix.B300, 600: unix.B600, 1200: unix.B1200, 2400: unix.B2400,
	4800: unix.B4800, 9600: unix.B9600, 19200: unix.B19200, 38400: unix.B38400, 57600: unix.B57600,
	115200: unix.B115200, 230400: unix.B230400, 460800: unix.B460800, 921600: unix.B921600}

// lineMask are the c_cflag bits the settings own.
const lineMask = unix.CBAUD | unix.CSIZE | unix.PARENB | unix.PARODD | unix.CSTOPB | unix.CRTSCTS

// termiosFor returns t set raw with the settings (cfmakeraw plus line
// settings); the port is never a controlling terminal and ignores modem
// lines (CLOCAL).
func termiosFor(t unix.Termios, s serialx.Settings) (unix.Termios, error) {
	speed, ok := linuxBauds[s.Baud]
	if !ok {
		return t, serialx.ErrInvalid
	}
	t.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL |
		unix.IXON | unix.IXOFF | unix.IXANY | unix.INPCK
	t.Oflag &^= unix.OPOST
	t.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	t.Cflag &^= lineMask
	t.Cflag |= unix.CREAD | unix.CLOCAL | speed
	switch s.DataBits {
	case 7:
		t.Cflag |= unix.CS7
	default:
		t.Cflag |= unix.CS8
	}
	switch s.Parity {
	case serialx.ParityEven:
		t.Cflag |= unix.PARENB
	case serialx.ParityOdd:
		t.Cflag |= unix.PARENB | unix.PARODD
	}
	if s.StopBits == 2 {
		t.Cflag |= unix.CSTOPB
	}
	switch s.Flow {
	case serialx.FlowRTSCTS:
		t.Cflag |= unix.CRTSCTS
	case serialx.FlowXonXoff:
		t.Iflag |= unix.IXON | unix.IXOFF
	}
	t.Cc[unix.VMIN], t.Cc[unix.VTIME] = 1, 0
	t.Ispeed, t.Ospeed = uint32(s.Baud), uint32(s.Baud) //nolint:gosec // s.Baud is from the fixed list
	return t, nil
}

func applyTermios(fd int, s serialx.Settings) error {
	cur, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return fmt.Errorf("reading serial settings: %w", err)
	}
	want, err := termiosFor(*cur, s)
	if err != nil {
		return err
	}
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &want); err != nil {
		return fmt.Errorf("setting serial settings: %w", err)
	}
	// TCSETS applies what the driver can and ignores the rest; check.
	got, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return fmt.Errorf("reading serial settings: %w", err)
	}
	if got.Cflag&lineMask != want.Cflag&lineMask {
		return fmt.Errorf("the port does not support these settings (%#x, %#x)", got.Cflag&lineMask, want.Cflag&lineMask)
	}
	return nil
}

type ttyDevice struct {
	f    *os.File
	orig unix.Termios
	once sync.Once
	cerr error
}

func (d *ttyDevice) Read(p []byte) (int, error)  { return d.f.Read(p) }
func (d *ttyDevice) Write(p []byte) (int, error) { return d.f.Write(p) }

func (d *ttyDevice) control(fn func(fd int) error) error {
	rc, err := d.f.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = fn(int(fd)) }); err != nil { //nolint:gosec // fd fits an int
		return err
	}
	return ferr
}

func (d *ttyDevice) Apply(s serialx.Settings) error {
	return d.control(func(fd int) error { return applyTermios(fd, s) })
}

// Break holds BREAK for dur; the clear runs whatever happens.
func (d *ttyDevice) Break(ctx context.Context, dur time.Duration) error {
	if err := d.control(func(fd int) error { return unix.IoctlSetInt(fd, unix.TIOCSBRK, 0) }); err != nil {
		return fmt.Errorf("setting BREAK: %w", err)
	}
	t := time.NewTimer(dur)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
	if err := d.control(func(fd int) error { return unix.IoctlSetInt(fd, unix.TIOCCBRK, 0) }); err != nil {
		return fmt.Errorf("clearing BREAK: %w", err)
	}
	return ctx.Err()
}

// Close restores the port's earlier settings (best effort) and closes it,
// which drops the lock and the exclusive mode and unblocks a Read.
func (d *ttyDevice) Close() error {
	d.once.Do(func() {
		_ = d.control(func(fd int) error {
			_ = unix.IoctlSetInt(fd, unix.TIOCCBRK, 0) // never leave BREAK set
			_ = unix.IoctlSetTermios(fd, unix.TCSETS, &d.orig)
			// A port is released at its last close, but a pty (or a port
			// something else still holds) keeps its exclusive mode.
			return unix.IoctlSetInt(fd, unix.TIOCNXCL, 0)
		})
		d.cerr = d.f.Close()
	})
	return d.cerr
}
