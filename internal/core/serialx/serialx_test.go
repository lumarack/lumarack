package serialx

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

type authz struct{ deny error }

func (a authz) Authorize(context.Context, string, rbac.Permission, string) error { return a.deny }

// fakeDevice is a Device on a pipe-like buffer.
type fakeDevice struct {
	mu       sync.Mutex
	rd       chan []byte
	rest     []byte
	written  bytes.Buffer
	applied  []Settings
	breaks   []time.Duration
	breakErr error
	closed   bool
	done     chan struct{}
	once     sync.Once
	maxRead  int
}

func newDevice() *fakeDevice {
	return &fakeDevice{rd: make(chan []byte, 64), done: make(chan struct{})}
}

func (d *fakeDevice) Read(p []byte) (int, error) {
	d.mu.Lock()
	d.maxRead = max(d.maxRead, len(p))
	d.mu.Unlock()
	if len(d.rest) == 0 {
		select {
		case b := <-d.rd:
			d.rest = b
		case <-d.done:
			return 0, io.ErrClosedPipe
		}
	}
	n := copy(p, d.rest)
	d.rest = d.rest[n:]
	return n, nil
}

func (d *fakeDevice) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.written.Write(p)
}

func (d *fakeDevice) Apply(s Settings) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.applied = append(d.applied, s)
	return nil
}

func (d *fakeDevice) Break(_ context.Context, dur time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.breaks = append(d.breaks, dur)
	return d.breakErr
}

func (d *fakeDevice) Close() error {
	d.once.Do(func() { close(d.done); d.mu.Lock(); d.closed = true; d.mu.Unlock() })
	return nil
}

type fakeBackend struct {
	mu      sync.Mutex
	found   []Found
	openErr error
	opened  []*fakeDevice
	refs    []string
}

func (b *fakeBackend) Enumerate(context.Context) ([]Found, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Found(nil), b.found...), nil
}

func (b *fakeBackend) Open(_ context.Context, f Found, _ Settings) (Device, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.openErr != nil {
		return nil, b.openErr
	}
	d := newDevice()
	b.opened = append(b.opened, d)
	b.refs = append(b.refs, f.Ref)
	return d, nil
}

type env struct {
	s   *Service
	b   *fakeBackend
	log *audit.Log
	now *time.Time
	mu  *sync.Mutex
}

func newEnv(t *testing.T, az Authorizer) *env {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	log := audit.New(db.DB)
	b := &fakeBackend{found: []Found{{Label: "usb-FTDI_A", Ref: "/dev/ttyUSB0"}, {Label: "ttyS0", Ref: "/dev/ttyS0"},
		{Label: "usb-CP210x", Ref: "/dev/ttyUSB1"}, {Label: "usb-PL2303", Ref: "/dev/ttyUSB2"}, {Label: "ttyACM0", Ref: "/dev/ttyACM0"}}}
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	e := &env{b: b, log: log, now: &now, mu: &sync.Mutex{}}
	if az == nil {
		az = authz{}
	}
	s, err := New(Config{Backend: b, Audit: log, Authz: az, Now: func() time.Time {
		e.mu.Lock()
		defer e.mu.Unlock()
		return *e.now
	}})
	if err != nil {
		t.Fatal(err)
	}
	e.s = s
	return e
}

func (e *env) advance(d time.Duration) {
	e.mu.Lock()
	*e.now = e.now.Add(d)
	e.mu.Unlock()
}

func (e *env) events(t *testing.T, action string) []audit.Record {
	t.Helper()
	recs, err := e.log.Records(t.Context(), 0, audit.MaxRecords)
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Record
	for _, r := range recs {
		if r.Action == action {
			out = append(out, r)
		}
	}
	return out
}

func (e *env) open(t *testing.T, label string) (*Session, *fakeDevice) {
	t.Helper()
	ports, err := e.s.Ports(t.Context(), "u1", "w1")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ports {
		if p.Label == label {
			n := len(e.b.opened)
			s, err := e.s.Open(t.Context(), OpenRequest{ActorID: "u1", WorkspaceID: "w1", PortID: p.ID, Settings: Default()})
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			return s, e.b.opened[n]
		}
	}
	t.Fatalf("no port %q", label)
	return nil, nil
}

func TestSettingsValidate(t *testing.T) {
	t.Parallel()
	ok := Default()
	if err := ok.Validate(); err != nil {
		t.Fatalf("default: %v", err)
	}
	for _, b := range Bauds {
		s := ok
		s.Baud = b
		if err := s.Validate(); err != nil {
			t.Errorf("baud %d: %v", b, err)
		}
	}
	bad := map[string]func(*Settings){
		"baud 0":       func(s *Settings) { s.Baud = 0 },
		"baud 250":     func(s *Settings) { s.Baud = 250 },
		"baud 9601":    func(s *Settings) { s.Baud = 9601 },
		"baud 1M":      func(s *Settings) { s.Baud = 1000000 },
		"baud neg":     func(s *Settings) { s.Baud = -9600 },
		"data 5":       func(s *Settings) { s.DataBits = 5 },
		"data 9":       func(s *Settings) { s.DataBits = 9 },
		"parity mark":  func(s *Settings) { s.Parity = "mark" },
		"parity empty": func(s *Settings) { s.Parity = "" },
		"parity case":  func(s *Settings) { s.Parity = "None" },
		"stop 0":       func(s *Settings) { s.StopBits = 0 },
		"stop 3":       func(s *Settings) { s.StopBits = 3 },
		"flow dsr":     func(s *Settings) { s.Flow = "dsrdtr" },
		"flow empty":   func(s *Settings) { s.Flow = "" },
	}
	for name, mut := range bad {
		s := ok
		mut(&s)
		if err := s.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	for _, par := range []string{ParityNone, ParityEven, ParityOdd} {
		for _, fl := range []string{FlowNone, FlowRTSCTS, FlowXonXoff} {
			for _, db := range []int{7, 8} {
				for _, sb := range []int{1, 2} {
					s := Settings{Baud: 115200, DataBits: db, Parity: par, StopBits: sb, Flow: fl}
					if err := s.Validate(); err != nil {
						t.Errorf("%+v: %v", s, err)
					}
				}
			}
		}
	}
}

func TestUnknownPortID(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ports, err := e.s.Ports(t.Context(), "u1", "w1")
	if err != nil || len(ports) != 5 {
		t.Fatalf("ports = %v, %v", ports, err)
	}
	for _, id := range []string{"", "/dev/ttyUSB0", "ttyUSB0", "COM3", "../../dev/mem", strings.Repeat("a", 32), ports[0].Label} {
		_, err := e.s.Open(t.Context(), OpenRequest{ActorID: "u1", WorkspaceID: "w1", PortID: id, Settings: Default()})
		if !errors.Is(err, ErrUnknownPort) {
			t.Errorf("id %q: err = %v, want ErrUnknownPort", id, err)
		}
	}
	if len(e.b.opened) != 0 {
		t.Fatal("backend opened for an unknown id")
	}
	// Ids are random and do not reveal paths.
	for _, p := range ports {
		if len(p.ID) != 32 || strings.Contains(p.ID, "tty") {
			t.Errorf("id %q", p.ID)
		}
	}
	// An id stops working at the next enumeration.
	old := ports[0].ID
	if _, err := e.s.Ports(t.Context(), "u1", "w1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Open(t.Context(), OpenRequest{ActorID: "u1", WorkspaceID: "w1", PortID: old, Settings: Default()}); !errors.Is(err, ErrUnknownPort) {
		t.Fatalf("stale id: %v", err)
	}
}

func TestPortsFiltersLabels(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.b.found = []Found{{Label: "ok", Ref: "/dev/ttyS0"}, {Label: "bad\x1b[2Jname", Ref: "/dev/ttyS1"},
		{Label: "", Ref: "/dev/ttyS2"}, {Label: "noref", Ref: ""}, {Label: strings.Repeat("x", MaxLabel+1), Ref: "/dev/ttyS3"}}
	ports, err := e.s.Ports(t.Context(), "u1", "w1")
	if err != nil || len(ports) != 1 || ports[0].Label != "ok" {
		t.Fatalf("ports = %v, %v", ports, err)
	}
}

func TestOpenCloseAudit(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	sess, dev := e.open(t, "usb-FTDI_A")
	dev.rd <- []byte("hello")
	buf := make([]byte, 100)
	n, err := sess.Read(buf)
	if err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("read = %q, %v", buf[:n], err)
	}
	if _, err := sess.Write([]byte("secret-password\r")); err != nil {
		t.Fatal(err)
	}
	if err := sess.Apply(Settings{Baud: 115200, DataBits: 8, Parity: ParityEven, StopBits: 2, Flow: FlowRTSCTS}); err != nil {
		t.Fatal(err)
	}
	if err := sess.Apply(Settings{Baud: 1, DataBits: 8, Parity: ParityNone, StopBits: 1, Flow: FlowNone}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid apply: %v", err)
	}
	if len(dev.applied) != 1 {
		t.Fatalf("applied = %v", dev.applied)
	}
	if err := sess.Close(EndClosed); err != nil {
		t.Fatal(err)
	}
	if err := sess.Close(EndClosed); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if !dev.closed || e.s.Count() != 0 {
		t.Fatalf("closed = %v, count = %d", dev.closed, e.s.Count())
	}
	evs := e.events(t, ActionSession)
	if len(evs) != 2 {
		t.Fatalf("session events = %d, want 2", len(evs))
	}
	end := evs[1].Details
	for _, want := range []string{`"phase":"end"`, `"bytes_in":5`, `"bytes_out":16`, `"reason":"closed"`, `"port":"usb-FTDI_A"`,
		`"baud":115200`, `"parity":"even"`} {
		if !strings.Contains(end, want) {
			t.Errorf("end event %s lacks %s", end, want)
		}
	}
	if evs[1].Target != "serial:usb-FTDI_A" {
		t.Errorf("target = %q", evs[1].Target)
	}
	recs, _ := e.log.Records(t.Context(), 0, audit.MaxRecords)
	for _, r := range recs {
		for _, f := range []string{r.Details, r.Target} {
			if strings.Contains(f, "secret") || strings.Contains(f, "hello") || strings.Contains(f, "/dev/") {
				t.Errorf("event holds content or a device path: %s %s", r.Target, r.Details)
			}
		}
	}
}

func TestSecondOpenBusyAndCap(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	a, _ := e.open(t, "usb-FTDI_A")
	ports, _ := e.s.Ports(t.Context(), "u1", "w1")
	var id string
	for _, p := range ports {
		if p.Label == "usb-FTDI_A" {
			id = p.ID
		}
	}
	if _, err := e.s.Open(t.Context(), OpenRequest{ActorID: "u1", WorkspaceID: "w1", PortID: id, Settings: Default()}); !errors.Is(err, ErrBusy) {
		t.Fatalf("second open: %v", err)
	}
	e.open(t, "ttyS0")
	e.open(t, "usb-CP210x")
	e.open(t, "usb-PL2303")
	if e.s.Count() != MaxSessions {
		t.Fatalf("count = %d", e.s.Count())
	}
	ports, _ = e.s.Ports(t.Context(), "u1", "w1")
	for _, p := range ports {
		if p.Label == "ttyACM0" {
			id = p.ID
		}
	}
	if _, err := e.s.Open(t.Context(), OpenRequest{ActorID: "u1", WorkspaceID: "w1", PortID: id, Settings: Default()}); !errors.Is(err, ErrTooManySession) {
		t.Fatalf("fifth open: %v", err)
	}
	// Closing frees the port and the slot.
	if err := a.Close(EndClosed); err != nil {
		t.Fatal(err)
	}
	e.open(t, "usb-FTDI_A")
}

func TestBackendRefusals(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		err  error
		code string
	}{{ErrBusy, "busy"}, {ErrPermission, "permission_denied"}, {ErrGone, "gone"}, {ErrUnsupported, "unsupported"}} {
		e := newEnv(t, nil)
		e.b.openErr = c.err
		ports, _ := e.s.Ports(t.Context(), "u1", "w1")
		for range 3 {
			_, err := e.s.Open(t.Context(), OpenRequest{ActorID: "u1", WorkspaceID: "w1", PortID: ports[0].ID, Settings: Default()})
			if !errors.Is(err, c.err) {
				t.Fatalf("%s: err = %v", c.code, err)
			}
		}
		// Audited once a minute per reason.
		evs := e.events(t, ActionOpen)
		if len(evs) != 1 || !strings.Contains(evs[0].Details, `"error":"`+c.code+`"`) || evs[0].Result != "failure" {
			t.Fatalf("%s: events = %+v", c.code, evs)
		}
		e.advance(2 * time.Minute)
		_, _ = e.s.Open(t.Context(), OpenRequest{ActorID: "u1", WorkspaceID: "w1", PortID: ports[0].ID, Settings: Default()})
		if n := len(e.events(t, ActionOpen)); n != 2 {
			t.Fatalf("%s: after window events = %d", c.code, n)
		}
		// A failed open releases the slot.
		if e.s.Count() != 0 {
			t.Fatalf("count = %d", e.s.Count())
		}
	}
}

func TestOpenRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t, authz{deny: rbac.ErrForbidden})
	if _, err := e.s.Ports(t.Context(), "u1", "w1"); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("ports: %v", err)
	}
	if _, err := e.s.Open(t.Context(), OpenRequest{ActorID: "u1", WorkspaceID: "w1", PortID: "x", Settings: Default()}); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("open: %v", err)
	}
	e = newEnv(t, nil)
	ports, _ := e.s.Ports(t.Context(), "u1", "w1")
	bad := Default()
	bad.Baud = 7
	for name, req := range map[string]OpenRequest{
		"settings": {ActorID: "u1", WorkspaceID: "w1", PortID: ports[0].ID, Settings: bad},
		"idle":     {ActorID: "u1", WorkspaceID: "w1", PortID: ports[0].ID, Settings: Default(), Idle: MaxIdle + 1},
		"negidle":  {ActorID: "u1", WorkspaceID: "w1", PortID: ports[0].ID, Settings: Default(), Idle: -1},
	} {
		if _, err := e.s.Open(t.Context(), req); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	if len(e.b.opened) != 0 {
		t.Fatal("backend opened")
	}
}

func TestReadWriteBounds(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	sess, dev := e.open(t, "ttyS0")
	// A hostile 10 MiB burst is read in chunks of at most MaxChunk.
	const burst = 10 << 20
	go func() {
		chunk := bytes.Repeat([]byte{'A'}, 1<<20)
		for range burst / len(chunk) {
			select {
			case dev.rd <- chunk:
			case <-dev.done:
				return
			}
		}
	}()
	buf := make([]byte, 1<<20) // a caller's oversized buffer
	var total, biggest int
	for total < burst {
		n, err := sess.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		total += n
		biggest = max(biggest, n)
	}
	if biggest > MaxChunk || dev.maxRead > MaxChunk {
		t.Fatalf("read of %d bytes (device saw buffer %d), limit %d", biggest, dev.maxRead, MaxChunk)
	}
	if in, _ := sess.Counts(); in != burst {
		t.Fatalf("bytes in = %d", in)
	}
	if _, err := sess.Write(make([]byte, MaxWrite+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("big write: %v", err)
	}
	if n, err := sess.Write(make([]byte, MaxWrite)); err != nil || n != MaxWrite {
		t.Fatalf("max write = %d, %v", n, err)
	}
}

func TestBreak(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	sess, dev := e.open(t, "ttyS0")
	for range 3 {
		if err := sess.SendBreak(t.Context(), false); !errors.Is(err, ErrBreakUnconfirm) {
			t.Fatalf("unconfirmed: %v", err)
		}
	}
	if evs := e.events(t, ActionBreak); len(evs) != 1 || evs[0].Result != "failure" ||
		!strings.Contains(evs[0].Details, "break_unconfirmed") {
		t.Fatalf("unconfirmed break events = %+v", evs)
	}
	if len(dev.breaks) != 0 {
		t.Fatal("BREAK sent without confirmation")
	}
	if err := sess.SendBreak(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if len(dev.breaks) != 1 || dev.breaks[0] != 250*time.Millisecond {
		t.Fatalf("breaks = %v", dev.breaks)
	}
	if n := len(e.events(t, ActionBreak)); n != 2 {
		t.Fatalf("break events = %d", n)
	}
	dev.breakErr = errors.New("boom")
	if err := sess.SendBreak(t.Context(), true); err == nil {
		t.Fatal("break error swallowed")
	}
	evs := e.events(t, ActionBreak)
	if len(evs) != 3 || evs[2].Result != "failure" {
		t.Fatalf("events = %+v", evs)
	}
	_ = sess.Close(EndClosed)
	if err := sess.SendBreak(t.Context(), true); !errors.Is(err, ErrClosed) {
		t.Fatalf("after close: %v", err)
	}
	end := e.events(t, ActionSession)[1].Details
	if !strings.Contains(end, `"breaks":1`) {
		t.Errorf("end = %s", end)
	}
}

func TestCloseAllAndDeviceEnd(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	a, da := e.open(t, "ttyS0")
	_, db := e.open(t, "usb-FTDI_A")
	if err := e.s.CloseAll(EndLocked); err != nil {
		t.Fatal(err)
	}
	if !da.closed || !db.closed || e.s.Count() != 0 {
		t.Fatal("ports still open after CloseAll")
	}
	if _, err := a.Read(make([]byte, 4)); err == nil {
		t.Fatal("read after close")
	}
	for _, ev := range e.events(t, ActionSession) {
		if strings.Contains(ev.Details, `"phase":"end"`) && !strings.Contains(ev.Details, `"reason":"locked"`) {
			t.Errorf("end event %s", ev.Details)
		}
	}
	// A device that fails (unplugged) ends the session as "device".
	s, d := e.open(t, "ttyS0")
	_ = d.Close()
	if _, err := s.Read(make([]byte, 4)); err == nil {
		t.Fatal("read of closed device")
	}
	if s.EndReason() != EndDevice {
		t.Fatalf("reason = %q", s.EndReason())
	}
	_ = s.Close(EndClosed)
	evs := e.events(t, ActionSession)
	if last := evs[len(evs)-1].Details; !strings.Contains(last, `"reason":"device"`) {
		t.Fatalf("last = %s", last)
	}
}

func TestIdleLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	// Without a limit nothing ends a quiet session.
	s, _ := e.open(t, "ttyS0")
	time.Sleep(30 * time.Millisecond)
	if s.EndReason() != "" {
		t.Fatal("ended without a limit")
	}
	_ = s.Close(EndClosed)
	ports, _ := e.s.Ports(t.Context(), "u1", "w1")
	var id string
	for _, p := range ports {
		if p.Label == "ttyS0" {
			id = p.ID
		}
	}
	s, err := e.s.Open(t.Context(), OpenRequest{ActorID: "u1", WorkspaceID: "w1", PortID: id, Settings: Default(), Idle: 40 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	e.advance(time.Hour)
	deadline := time.After(5 * time.Second)
	for s.EndReason() != EndIdle {
		select {
		case <-deadline:
			t.Fatal("idle limit did not end the session")
		case <-time.After(10 * time.Millisecond):
		}
	}
	_ = s.Close(EndClosed)
}

func TestSessionNeverFormatsContent(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	s, _ := e.open(t, "ttyS0")
	if got := s.String(); strings.Contains(got, "/dev") {
		t.Fatalf("String = %q", got)
	}
}

// blockingBackend holds Open until released, to race it with CloseAll.
type blockingBackend struct {
	*fakeBackend
	entered, release chan struct{}
}

func (b *blockingBackend) Open(ctx context.Context, f Found, s Settings) (Device, error) {
	close(b.entered)
	<-b.release
	return b.fakeBackend.Open(ctx, f, s)
}

// A Lock (CloseAll) during an open in progress must neither panic nor
// leave the port open afterwards.
func TestCloseAllDuringOpen(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	bb := &blockingBackend{fakeBackend: e.b, entered: make(chan struct{}), release: make(chan struct{})}
	e.s.cfg.Backend = bb
	ports, _ := e.s.Ports(t.Context(), "u1", "w1")
	res := make(chan error, 1)
	go func() {
		_, err := e.s.Open(t.Context(), OpenRequest{ActorID: "u1", WorkspaceID: "w1", PortID: ports[0].ID, Settings: Default()})
		res <- err
	}()
	<-bb.entered
	if err := e.s.CloseAll(EndLocked); err != nil {
		t.Fatal(err)
	}
	close(bb.release)
	if err := <-res; !errors.Is(err, ErrClosed) {
		t.Fatalf("open across CloseAll: %v, want ErrClosed", err)
	}
	if len(e.b.opened) != 1 || !e.b.opened[0].closed || e.s.Count() != 0 {
		t.Fatal("port left open after Lock")
	}
	// The slot and the port are free again.
	e.s.cfg.Backend = e.b
	ports, _ = e.s.Ports(t.Context(), "u1", "w1")
	if _, err := e.s.Open(t.Context(), OpenRequest{ActorID: "u1", WorkspaceID: "w1", PortID: ports[0].ID, Settings: Default()}); err != nil {
		t.Fatalf("reopen: %v", err)
	}
}

// TestLabel: the label of an enumerated port is readable before it is
// opened; a made-up or replaced id has none, and reading it touches nothing.
func TestLabel(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := t.Context()
	first, err := e.s.Ports(ctx, "u", "w")
	if err != nil {
		t.Fatal(err)
	}
	if l, ok := e.s.Label(first[0].ID); !ok || l != first[0].Label {
		t.Fatalf("label %q %v", l, ok)
	}
	if _, ok := e.s.Label("deadbeef"); ok {
		t.Error("a made-up id has a label")
	}
	if _, err := e.s.Ports(ctx, "u", "w"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.s.Label(first[0].ID); ok {
		t.Error("an id of an earlier enumeration has a label")
	}
	if len(e.b.opened) != 0 {
		t.Error("a port was opened")
	}
}
