//go:build windows

package desktop

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/lumarack/lumarack/internal/core/serialx"
)

func TestComNumber(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{"COM1": true, "COM9": true, "COM10": true, "COM256": true, "COM257": false,
		"COM0": false, "COM01": false, "com3": false, "COM": false, "COM1000": false, `\\.\COM3`: false,
		"COM3 ": false, "COM3\x00": false, "C:": false, "NUL": false, "CON": false, "": false, `COM3\..\COM4`: false} {
		if _, ok := comNumber(name); ok != want {
			t.Errorf("comNumber(%q) = %v, want %v", name, ok, want)
		}
	}
}

func TestWindowsEnumerate(t *testing.T) {
	t.Parallel()
	b := &winSerial{readComm: func() (map[string]string, error) {
		return map[string]string{
			`\Device\Serial0`: "COM1", `\Device\USBSER000`: "COM11", `\Device\VCP0`: "COM3",
			`\Device\Dup`: "COM3", `\Device\Evil`: `\\.\PhysicalDrive0`, `\Device\Odd`: "COM999", `\Device\Lower`: "com4",
		}, nil
	}}
	got, err := b.Enumerate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var labels []string
	for _, p := range got {
		labels = append(labels, p.Label)
		if p.Ref != p.Label {
			t.Errorf("ref %q != label %q", p.Ref, p.Label)
		}
	}
	if fmt.Sprint(labels) != "[COM1 COM3 COM11]" {
		t.Fatalf("labels = %v", labels)
	}
	b.readComm = func() (map[string]string, error) { return nil, errors.New("boom") }
	if _, err := b.Enumerate(t.Context()); err == nil {
		t.Fatal("error swallowed")
	}
}

func TestWindowsOpenRefusals(t *testing.T) {
	t.Parallel()
	opened := 0
	b := &winSerial{open: func(string) (windows.Handle, error) { opened++; return 0, serialx.ErrBusy }}
	for _, ref := range []string{`\\.\PhysicalDrive0`, "C:", "NUL", "COM0", "COM257", `COM3\..\COM4`, "", "com3"} {
		if _, err := b.Open(t.Context(), serialx.Found{Label: ref, Ref: ref}, serialx.Default()); err == nil {
			t.Errorf("ref %q opened", ref)
		}
	}
	if opened != 0 {
		t.Fatalf("backend open called %d times for refused names", opened)
	}
	if _, err := b.Open(t.Context(), serialx.Found{Label: "COM3", Ref: "COM3"}, serialx.Default()); !errors.Is(err, serialx.ErrBusy) {
		t.Fatalf("busy not passed on: %v", err)
	}
	bad := serialx.Default()
	bad.Baud = 5
	if _, err := b.Open(t.Context(), serialx.Found{Label: "COM3", Ref: "COM3"}, bad); !errors.Is(err, serialx.ErrInvalid) {
		t.Fatalf("settings not validated: %v", err)
	}
}

func TestWindowsOpenErrMap(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]error{windows.ERROR_ACCESS_DENIED: serialx.ErrBusy, windows.ERROR_SHARING_VIOLATION: serialx.ErrBusy,
		windows.ERROR_FILE_NOT_FOUND: serialx.ErrGone, windows.ERROR_GEN_FAILURE: serialx.ErrGone} {
		if got := mapWinOpenErr(err); !errors.Is(got, want) {
			t.Errorf("%v -> %v, want %v", err, got, want)
		}
	}
}

func TestDCBFor(t *testing.T) {
	t.Parallel()
	d := dcbFor(windows.DCB{Flags: 0xFFFFFFFF}, serialx.Settings{Baud: 115200, DataBits: 7, Parity: serialx.ParityEven, StopBits: 2, Flow: serialx.FlowNone})
	if d.BaudRate != 115200 || d.ByteSize != 7 || d.Parity != evenParity || d.StopBits != twoStopBits || d.DCBlength == 0 {
		t.Fatalf("dcb = %+v", d)
	}
	if d.Flags&dcbBinary == 0 || d.Flags&dcbParity == 0 || d.Flags&dcbOutxCTS != 0 || d.Flags&(dcbOutX|dcbInX) != 0 ||
		d.Flags>>dcbRTSShift&3 != rtsEnable || d.Flags>>dcbDTRShift&3 != dtrEnable || d.Flags&dcbAbortOnError != 0 {
		t.Fatalf("flags = %#x", d.Flags)
	}
	d = dcbFor(windows.DCB{}, serialx.Settings{Baud: 9600, DataBits: 8, Parity: serialx.ParityNone, StopBits: 1, Flow: serialx.FlowRTSCTS})
	if d.Parity != noParity || d.StopBits != oneStopBit || d.Flags&dcbParity != 0 || d.Flags&dcbOutxCTS == 0 || d.Flags>>dcbRTSShift&3 != rtsHandshake {
		t.Fatalf("rtscts dcb = %+v flags %#x", d, d.Flags)
	}
	d = dcbFor(windows.DCB{}, serialx.Settings{Baud: 9600, DataBits: 8, Parity: serialx.ParityOdd, StopBits: 1, Flow: serialx.FlowXonXoff})
	if d.Parity != oddParity || d.Flags&dcbOutX == 0 || d.Flags&dcbInX == 0 || d.XonChar != 0x11 || d.XoffChar != 0x13 {
		t.Fatalf("xonxoff dcb = %+v", d)
	}
}

var pipeSeq atomic.Int64

// A named pipe stands in for the device: ovFile is plain overlapped I/O.
func pipePair(t *testing.T) (*ovFile, *os.File) {
	t.Helper()
	name, _ := windows.UTF16PtrFromString(fmt.Sprintf(`\\.\pipe\lumarack-serial-test-%d-%d`, os.Getpid(), pipeSeq.Add(1)))
	srv, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT, 1, 1<<16, 1<<16, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := os.OpenFile(windows.UTF16PtrToString(name), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	f, err := newOVFile(srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close(); _ = cli.Close() })
	return f, cli
}

func TestOVFileReadWrite(t *testing.T) {
	t.Parallel()
	f, cli := pipePair(t)
	if _, err := cli.Write([]byte("Router>")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := f.Read(buf)
	if err != nil || string(buf[:n]) != "Router>" {
		t.Fatalf("read = %q, %v", buf[:n], err)
	}
	if n, err := f.Write([]byte("enable\r")); err != nil || n != 7 {
		t.Fatalf("write = %d, %v", n, err)
	}
	n, err = cli.Read(buf)
	if err != nil || string(buf[:n]) != "enable\r" {
		t.Fatalf("device saw %q, %v", buf[:n], err)
	}
	// A bulk write larger than the pipe buffer completes while the device reads.
	big := make([]byte, 1<<20)
	go func() { _, _ = io.Copy(io.Discard, cli) }()
	if n, err := f.Write(big); err != nil || n != len(big) {
		t.Fatalf("big write = %d, %v", n, err)
	}
}

func TestOVFileCloseUnblocksRead(t *testing.T) {
	t.Parallel()
	f, _ := pipePair(t)
	done := make(chan error, 1)
	go func() { _, err := f.Read(make([]byte, 8)); done <- err }()
	time.Sleep(100 * time.Millisecond)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("read err = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not unblock Read")
	}
	if err := f.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if _, err := f.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("read after close: %v", err)
	}
	if _, err := f.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write after close: %v", err)
	}
}

// Close's cancel can finish a read before the reader sees the close event:
// the read still ends as closed, not as aborted. The order is forced here.
func TestOVFileCancelledByCloseReadsAsClosed(t *testing.T) {
	t.Parallel()
	f, _ := pipePair(t)
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(ev) }()
	ov := windows.Overlapped{HEvent: ev}
	var n uint32
	rerr := windows.ReadFile(f.h, make([]byte, 8), &n, &ov)
	if !errors.Is(rerr, windows.ERROR_IO_PENDING) {
		t.Fatalf("read did not wait: %v", rerr)
	}
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	if err := windows.CancelIoEx(f.h, &ov); err != nil {
		t.Fatal(err)
	}
	if _, err := windows.WaitForSingleObject(ev, 5000); err != nil {
		t.Fatal(err)
	}
	if _, err := f.wait(rerr, &ov); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("read err = %v", err)
	}
}

func TestOVFileEOF(t *testing.T) {
	t.Parallel()
	f, cli := pipePair(t)
	_ = cli.Close()
	if _, err := f.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
		t.Fatalf("read after peer closed: %v", err)
	}
}

// openCOM on a name that is not a port must not hand out a handle.
func TestWindowsRealEnumerateAndMissingPort(t *testing.T) {
	t.Parallel()
	ports, err := NewSerialBackend().Enumerate(t.Context())
	if err != nil {
		t.Fatalf("enumerate: %v", err)
	}
	for _, p := range ports {
		if _, ok := comNumber(p.Ref); !ok {
			t.Errorf("enumerated %q", p.Ref)
		}
	}
	// COM256 is very unlikely to exist; either way no handle leaks.
	if h, err := openCOM("COM256"); err == nil {
		_ = windows.CloseHandle(h)
	} else if !errors.Is(err, serialx.ErrGone) && !errors.Is(err, serialx.ErrBusy) {
		t.Logf("open COM256: %v", err)
	}
}
