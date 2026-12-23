//go:build windows

package desktop

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/lumarack/lumarack/internal/core/serialx"
)

// The Windows serial backend (T10.5a, Decisions 1, 2 and 7; T94). Ports
// come from HKLM\HARDWARE\DEVICEMAP\SERIALCOMM (COM1 to COM256), are
// opened as \\.\COMn with share mode 0 (exclusive; a port another program
// holds is ErrBusy), never inheritable, with overlapped I/O so that Close
// cancels a pending read.

const (
	serialCommKey = `HARDWARE\DEVICEMAP\SERIALCOMM`
	maxCOM        = 256
	// writeTimeout bounds a write that makes no progress (flow control
	// holding the line).
	writeTimeout = 5 * time.Second
	// readSlice is how long a read waits inside the driver before it is
	// reissued; it bounds nothing the user sees.
	readSlice = 1000
)

var comName = regexp.MustCompile(`^COM([1-9][0-9]{0,2})$`)

// comNumber returns n for "COMn" with 1 <= n <= 256.
func comNumber(name string) (int, bool) {
	m := comName.FindStringSubmatch(name)
	if m == nil {
		return 0, false
	}
	n, _ := strconv.Atoi(m[1])
	return n, n >= 1 && n <= maxCOM
}

type winSerial struct {
	// readComm returns the SERIALCOMM values: device name to port name.
	readComm func() (map[string]string, error)
	// open opens the named port (a checked COMn).
	open func(name string) (windows.Handle, error)
}

// NewSerialBackend returns the serial backend of this OS.
func NewSerialBackend() serialx.Backend {
	return &winSerial{readComm: readSerialComm, open: openCOM}
}

func readSerialComm() (map[string]string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, serialCommKey, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, nil // no serial ports at all
		}
		return nil, fmt.Errorf("opening SERIALCOMM: %w", err)
	}
	defer func() { _ = k.Close() }()
	names, err := k.ReadValueNames(0)
	if err != nil {
		return nil, fmt.Errorf("reading SERIALCOMM: %w", err)
	}
	out := make(map[string]string, len(names))
	for _, n := range names {
		if v, _, err := k.GetStringValue(n); err == nil {
			out[n] = v
		}
	}
	return out, nil
}

// Enumerate lists the COM ports the registry reports, by number.
func (b *winSerial) Enumerate(ctx context.Context) ([]serialx.Found, error) {
	vals, err := b.readComm()
	if err != nil {
		return nil, err
	}
	type port struct {
		n      int
		name   string
		device string
	}
	var ports []port
	for dev, name := range vals {
		n, ok := comNumber(name)
		if !ok {
			continue
		}
		ports = append(ports, port{n, name, dev[strings.LastIndexByte(dev, '\\')+1:]})
	}
	slices.SortFunc(ports, func(a, b port) int { return a.n - b.n })
	ports = slices.CompactFunc(ports, func(a, b port) bool { return a.n == b.n })
	var out []serialx.Found
	for _, p := range ports {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out = append(out, serialx.Found{Label: p.name, Detail: p.device, Ref: p.name})
	}
	if len(out) > serialx.MaxPorts {
		out = out[:serialx.MaxPorts]
	}
	return out, nil
}

// Open opens the port exclusively.
func (b *winSerial) Open(ctx context.Context, f serialx.Found, s serialx.Settings) (serialx.Device, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if _, ok := comNumber(f.Ref); !ok {
		return nil, errors.New("serial port name refused")
	}
	h, err := b.open(f.Ref)
	if err != nil {
		return nil, err
	}
	d, err := newCommDevice(h, s)
	if err != nil {
		return nil, err
	}
	return d, nil
}

func openCOM(name string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(`\\.\` + name)
	if err != nil {
		return 0, err
	}
	// Share mode 0 is the exclusive open; a nil security descriptor makes
	// the handle non-inheritable.
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		return 0, mapWinOpenErr(err)
	}
	if t, err := windows.GetFileType(h); err != nil || t != windows.FILE_TYPE_CHAR {
		_ = windows.CloseHandle(h)
		return 0, errors.New("serial port name refused")
	}
	return h, nil
}

// mapWinOpenErr maps CreateFile's errors. COM ports are open to every
// user, so access denied on one that exists means another program holds
// it.
func mapWinOpenErr(err error) error {
	switch {
	case errors.Is(err, windows.ERROR_ACCESS_DENIED), errors.Is(err, windows.ERROR_SHARING_VIOLATION):
		return serialx.ErrBusy
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND), errors.Is(err, windows.ERROR_PATH_NOT_FOUND),
		errors.Is(err, windows.ERROR_GEN_FAILURE), errors.Is(err, windows.ERROR_DEVICE_NOT_CONNECTED):
		return serialx.ErrGone
	}
	return fmt.Errorf("opening serial port: %w", err)
}

// DCB flag bits (winbase.h).
const (
	dcbBinary       = 1 << 0
	dcbParity       = 1 << 1
	dcbOutxCTS      = 1 << 2
	dcbDTRShift     = 4
	dcbOutX         = 1 << 8
	dcbInX          = 1 << 9
	dcbRTSShift     = 12
	dcbAbortOnError = 1 << 14

	dtrEnable      = 1
	rtsEnable      = 1
	rtsHandshake   = 2
	noParity       = 0
	oddParity      = 1
	evenParity     = 2
	oneStopBit     = 0
	twoStopBits    = 2
	dcbFlagsKeep   = ^uint32(dcbBinary | dcbParity | dcbOutxCTS | 3<<dcbDTRShift | dcbOutX | dcbInX | 3<<dcbRTSShift | dcbAbortOnError)
	xonLimit       = 2048
	xoffLimit      = 512
	xonChar, xoffC = 0x11, 0x13
)

// dcbFor returns d with the settings applied. DTR and RTS are asserted
// (many consoles want DTR), RTS is handshaken with RTS/CTS flow control,
// and a line error does not abort I/O.
func dcbFor(d windows.DCB, s serialx.Settings) windows.DCB {
	d.DCBlength = uint32(unsafe.Sizeof(d))
	d.BaudRate = uint32(s.Baud)    //nolint:gosec // s.Baud is from the fixed list
	d.ByteSize = uint8(s.DataBits) //nolint:gosec // 7 or 8
	flags := d.Flags&dcbFlagsKeep | dcbBinary | dtrEnable<<dcbDTRShift | rtsEnable<<dcbRTSShift
	switch s.Parity {
	case serialx.ParityEven:
		d.Parity, flags = evenParity, flags|dcbParity
	case serialx.ParityOdd:
		d.Parity, flags = oddParity, flags|dcbParity
	default:
		d.Parity = noParity
	}
	if s.StopBits == 2 {
		d.StopBits = twoStopBits
	} else {
		d.StopBits = oneStopBit
	}
	switch s.Flow {
	case serialx.FlowRTSCTS:
		flags = flags&^(3<<dcbRTSShift) | rtsHandshake<<dcbRTSShift | dcbOutxCTS
	case serialx.FlowXonXoff:
		flags |= dcbOutX | dcbInX
		d.XonChar, d.XoffChar, d.XonLim, d.XoffLim = xonChar, xoffC, xonLimit, xoffLimit
	}
	d.Flags = flags
	return d
}

type commDevice struct {
	*ovFile
	h windows.Handle
}

func newCommDevice(h windows.Handle, s serialx.Settings) (*commDevice, error) {
	ok := false
	defer func() {
		if !ok {
			_ = windows.CloseHandle(h)
		}
	}()
	// A read waits in the driver for a byte up to readSlice ms and then
	// returns empty; ovFile.Read reissues it. Writes give up after
	// writeTimeout without progress.
	to := windows.CommTimeouts{ReadIntervalTimeout: ^uint32(0), ReadTotalTimeoutMultiplier: ^uint32(0),
		ReadTotalTimeoutConstant: readSlice, WriteTotalTimeoutConstant: uint32(writeTimeout / time.Millisecond)}
	if err := windows.SetCommTimeouts(h, &to); err != nil {
		return nil, errors.New("not a serial port")
	}
	d := &commDevice{h: h}
	if err := d.applyHandle(s); err != nil {
		return nil, err
	}
	_ = windows.PurgeComm(h, 0x0001|0x0002|0x0004|0x0008) // PURGE_TXABORT|RXABORT|TXCLEAR|RXCLEAR
	f, err := newOVFile(h)
	if err != nil {
		return nil, err
	}
	d.ovFile = f
	ok = true
	return d, nil
}

func (d *commDevice) applyHandle(s serialx.Settings) error {
	var dcb windows.DCB
	if err := windows.GetCommState(d.h, &dcb); err != nil {
		return errors.New("not a serial port")
	}
	want := dcbFor(dcb, s)
	if err := windows.SetCommState(d.h, &want); err != nil {
		return fmt.Errorf("the port does not support these settings: %w", err)
	}
	return nil
}

func (d *commDevice) Apply(s serialx.Settings) error {
	if !d.acquire() {
		return io.ErrClosedPipe
	}
	defer d.release()
	return d.applyHandle(s)
}

// Break holds BREAK for dur; the clear runs whatever happens.
func (d *commDevice) Break(ctx context.Context, dur time.Duration) error {
	if !d.acquire() {
		return io.ErrClosedPipe
	}
	defer d.release()
	if err := windows.EscapeCommFunction(d.h, windows.SETBREAK); err != nil {
		return fmt.Errorf("setting BREAK: %w", err)
	}
	t := time.NewTimer(dur)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
	if err := windows.EscapeCommFunction(d.h, windows.CLRBREAK); err != nil {
		return fmt.Errorf("clearing BREAK: %w", err)
	}
	return ctx.Err()
}

// ovFile is overlapped I/O on a handle with a Close that cancels pending
// operations and waits for them before the handle is closed. It is
// separate from the comm settings so that it can be tested on a pipe.
type ovFile struct {
	h         windows.Handle
	closeEv   windows.Handle // manual-reset, set by Close
	mu        sync.Mutex
	cond      *sync.Cond
	active    int
	closed    bool
	closeOnce sync.Once
	closeErr  error
}

func newOVFile(h windows.Handle) (*ovFile, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("creating event: %w", err)
	}
	f := &ovFile{h: h, closeEv: ev}
	f.cond = sync.NewCond(&f.mu)
	return f, nil
}

// acquire registers an operation; false once Close has begun.
func (f *ovFile) acquire() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return false
	}
	f.active++
	return true
}

func (f *ovFile) release() {
	f.mu.Lock()
	f.active--
	if f.active == 0 {
		f.cond.Broadcast()
	}
	f.mu.Unlock()
}

// isClosed reports whether Close has begun.
func (f *ovFile) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

// wait finishes one overlapped call that returned err (nil, or
// ERROR_IO_PENDING): it waits for completion or for Close, cancelling on
// Close, and returns the byte count.
func (f *ovFile) wait(err error, ov *windows.Overlapped) (uint32, error) {
	if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	if err != nil {
		ev, werr := windows.WaitForMultipleObjects([]windows.Handle{ov.HEvent, f.closeEv}, false, windows.INFINITE)
		if werr != nil {
			_ = windows.CancelIoEx(f.h, ov)
			var n uint32
			_ = windows.GetOverlappedResult(f.h, ov, &n, true)
			return 0, werr
		}
		if ev == windows.WAIT_OBJECT_0+1 {
			_ = windows.CancelIoEx(f.h, ov)
			var n uint32
			_ = windows.GetOverlappedResult(f.h, ov, &n, true)
			return 0, io.ErrClosedPipe
		}
	}
	var n uint32
	if err := windows.GetOverlappedResult(f.h, ov, &n, true); err != nil {
		// Close's own cancel may have finished the operation before the
		// close event was looked at.
		if errors.Is(err, windows.ERROR_OPERATION_ABORTED) && f.isClosed() {
			return n, io.ErrClosedPipe
		}
		return n, err
	}
	return n, nil
}

// Read reads at least one byte, waiting as long as it takes.
func (f *ovFile) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !f.acquire() {
		return 0, io.ErrClosedPipe
	}
	defer f.release()
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, fmt.Errorf("creating event: %w", err)
	}
	defer func() { _ = windows.CloseHandle(ev) }()
	for {
		ov := windows.Overlapped{HEvent: ev}
		_ = windows.ResetEvent(ev)
		var n uint32
		rerr := windows.ReadFile(f.h, p, &n, &ov)
		n, rerr = f.wait(rerr, &ov)
		switch {
		case rerr == nil && n > 0:
			return int(n), nil
		case rerr == nil:
			// The driver's wait slice ended; wait again unless closing.
			if f.isClosed() {
				return 0, io.ErrClosedPipe
			}
		case errors.Is(rerr, windows.ERROR_BROKEN_PIPE), errors.Is(rerr, windows.ERROR_HANDLE_EOF):
			return 0, io.EOF
		default:
			return int(n), rerr
		}
	}
}

// Write writes all of p, or fails when no byte goes out for the driver's
// write timeout.
func (f *ovFile) Write(p []byte) (int, error) {
	if !f.acquire() {
		return 0, io.ErrClosedPipe
	}
	defer f.release()
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, fmt.Errorf("creating event: %w", err)
	}
	defer func() { _ = windows.CloseHandle(ev) }()
	done := 0
	for done < len(p) {
		ov := windows.Overlapped{HEvent: ev}
		_ = windows.ResetEvent(ev)
		var n uint32
		werr := windows.WriteFile(f.h, p[done:], &n, &ov)
		n, werr = f.wait(werr, &ov)
		if werr != nil {
			return done + int(n), werr
		}
		if n == 0 {
			return done, errors.New("the port accepted no data (flow control?)")
		}
		done += int(n)
	}
	return done, nil
}

// Close cancels pending operations, waits for them, then closes the
// handle. It is safe to call twice.
func (f *ovFile) Close() error {
	f.closeOnce.Do(func() {
		f.mu.Lock()
		f.closed = true
		f.mu.Unlock()
		_ = windows.SetEvent(f.closeEv)
		_ = windows.CancelIoEx(f.h, nil)
		f.mu.Lock()
		for f.active > 0 {
			f.cond.Wait()
		}
		f.mu.Unlock()
		f.closeErr = windows.CloseHandle(f.h)
		_ = windows.CloseHandle(f.closeEv)
	})
	return f.closeErr
}
