package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/prefs"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/recording"
	"github.com/lumarack/lumarack/internal/core/serialx"
)

// fakeSerialDevice is an open port: out is what the device sends, got what
// was written to it.
type fakeSerialDevice struct {
	out    chan []byte
	closed chan struct{}
	once   sync.Once

	mu      sync.Mutex
	got     []byte
	breaks  int
	applied []serialx.Settings
}

func (d *fakeSerialDevice) Read(p []byte) (int, error) {
	select {
	case b := <-d.out:
		return copy(p, b), nil
	case <-d.closed:
		return 0, io.EOF
	}
}

func (d *fakeSerialDevice) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.got = append(d.got, p...)
	return len(p), nil
}

func (d *fakeSerialDevice) Apply(s serialx.Settings) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.applied = append(d.applied, s)
	return nil
}

func (d *fakeSerialDevice) Break(context.Context, time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.breaks++
	return nil
}

func (d *fakeSerialDevice) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

func (d *fakeSerialDevice) received() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return string(d.got)
}

func (d *fakeSerialDevice) breakCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.breaks
}

// fakeSerialBackend enumerates two ports and opens fake devices.
type fakeSerialBackend struct {
	mu      sync.Mutex
	devices []*fakeSerialDevice
	opened  []serialx.Settings
}

func (b *fakeSerialBackend) Enumerate(context.Context) ([]serialx.Found, error) {
	return []serialx.Found{
		{Label: "usb-FTDI_console-0", Detail: "ttyUSB0", Ref: "/dev/ttyUSB0"},
		{Label: "COM-spare", Ref: "/dev/ttyUSB1"},
	}, nil
}

func (b *fakeSerialBackend) Open(_ context.Context, _ serialx.Found, s serialx.Settings) (serialx.Device, error) {
	d := &fakeSerialDevice{out: make(chan []byte, 8), closed: make(chan struct{})}
	d.out <- []byte("OUTPUT-boot-5c2a\r\nswitch> ")
	b.mu.Lock()
	b.devices = append(b.devices, d)
	b.opened = append(b.opened, s)
	b.mu.Unlock()
	return d, nil
}

func (b *fakeSerialBackend) device(t *testing.T) *fakeSerialDevice {
	t.Helper()
	waitUntil(t, "serial device", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(b.devices) > 0
	})
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.devices[len(b.devices)-1]
}

type serialRig struct {
	desktopTerminal
	svc *serialx.Service
	be  *fakeSerialBackend
}

func newSerialRig(t *testing.T) serialRig { return newSerialRigAs(t, false) }

// newSerialRigAs serves as the operator, or as root (who may lock).
func newSerialRigAs(t *testing.T, asRoot bool) serialRig {
	t.Helper()
	th := newTerminalHarness(t)
	token := th.ops
	if asRoot {
		token = th.root
	}
	be := &fakeSerialBackend{}
	svc, err := serialx.New(serialx.Config{Backend: be, Audit: audit.New(th.db.DB), Authz: th.rbac})
	if err != nil {
		t.Fatal(err)
	}
	dt := newDesktopTerminalAs(t, th, token, func(cfg *Config) {
		cfg.Serial = svc
		cfg.SerialPrefs = prefs.New(th.db.DB)
	})
	return serialRig{desktopTerminal: dt, svc: svc, be: be}
}

func (r serialRig) base() string { return "/api/workspaces/" + r.a.ID }

// ports lists the ports as the page does, and returns the first one's ID.
func (r serialRig) ports(t *testing.T) []serialPortJSON {
	t.Helper()
	rec := r.call(t, http.MethodGet, r.base()+"/serial/ports", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("ports: %d %s", rec.Code, rec.Body)
	}
	return decodeInto[[]serialPortJSON](t, rec.Body.Bytes())
}

// open lists the ports, opens the first one with query extra and returns
// the socket.
func (r serialRig) open(t *testing.T, extra string) *websocket.Conn {
	t.Helper()
	c, _ := r.openAt(t, r.ports(t)[0].ID, extra)
	return c
}

func (r serialRig) openAt(t *testing.T, portID, extra string) (*websocket.Conn, int) {
	t.Helper()
	path := r.base() + "/serial/" + portID + "/terminal"
	c, status := r.dial(t, DesktopHost, "http://"+DesktopHost, path+"?cols=80&rows=24"+extra,
		r.protocols(r.ticket(t, path))...)
	return c, status
}

// TestSerialRoutesNotOnServer: the web server never opens a serial port of
// its own machine (T94).
func TestSerialRoutesNotOnServer(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	for _, p := range []string{"/serial/ports", "/serial/abcdef/terminal?cols=80&rows=24"} {
		if rec := th.do(t, req{method: "GET", path: "/api/workspaces/" + th.a.ID + p, cookie: th.ops}); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s on the server: %d", p, rec.Code)
		}
	}
	// A web server handed a serial service still has no routes: they are
	// registered in desktop mode only.
	be := &fakeSerialBackend{}
	svc, err := serialx.New(serialx.Config{Backend: be, Audit: audit.New(th.db.DB), Authz: th.rbac})
	if err != nil {
		t.Fatal(err)
	}
	cfg := *th.cfg
	cfg.Serial = svc
	srv := NewServer(cfg)
	for _, p := range []string{"/serial/ports", "/serial/abcdef/terminal?cols=80&rows=24"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/workspaces/"+th.a.ID+p, nil)
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: th.ops}) // #nosec G124 -- request side
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s on a server with a serial service: %d", p, rec.Code)
		}
	}
	if len(be.devices) != 0 {
		t.Error("a port was opened")
	}
	// Desktop mode without a serial service has no routes either.
	dt := newDesktopTerminal(t, false)
	if rec := dt.call(t, http.MethodGet, "/api/workspaces/"+dt.a.ID+"/serial/ports", ""); rec.Code != http.StatusNotFound {
		t.Errorf("ports without a service: %d", rec.Code)
	}
}

// TestSerialTerminal: ports come with labels and opaque ids; a terminal
// shows the device's output, takes typed input, applies settings, sends
// BREAK only when confirmed, and nothing typed reaches an event or the log.
func TestSerialTerminal(t *testing.T) {
	t.Parallel()
	r := newSerialRig(t)
	ports := r.ports(t)
	if len(ports) != 2 || ports[0].Label != "usb-FTDI_console-0" || len(ports[0].ID) != 32 || strings.Contains(ports[0].ID, "ttyUSB") {
		t.Fatalf("ports %+v", ports)
	}
	c := r.open(t, "&baud=115200&parity=even&flow=rtscts")
	typ, b := read(t, c)
	if typ != websocket.MessageText ||
		string(b) != `{"type":"connected","recording":false,"port":"usb-FTDI_console-0","settings":{"baud":115200,"data_bits":8,"parity":"even","stop_bits":1,"flow":"rtscts"}}` {
		t.Fatalf("first message %v %s", typ, b)
	}
	readUntil(t, c, "switch> ")
	dev := r.be.device(t)
	const marker = "TYPED-pw-3e8d"
	typeIn(t, c, marker+"\r")
	waitUntil(t, "device input", func() bool { return strings.Contains(dev.received(), marker) })
	send(t, c, websocket.MessageText, `{"type":"resize","cols":132,"rows":40}`)
	send(t, c, websocket.MessageText, `{"type":"active"}`)
	send(t, c, websocket.MessageText, `{"type":"stats","on":true}`)
	// BREAK without the confirmation does nothing and keeps the socket.
	send(t, c, websocket.MessageText, `{"type":"break"}`)
	send(t, c, websocket.MessageText, `{"type":"break","confirmed":false}`)
	send(t, c, websocket.MessageText, `{"type":"settings","settings":{"baud":9600,"data_bits":8,"parity":"none","stop_bits":1,"flow":"none"}}`)
	waitUntil(t, "settings", func() bool {
		dev.mu.Lock()
		defer dev.mu.Unlock()
		return len(dev.applied) == 1
	})
	if n := dev.breakCount(); n != 0 {
		t.Fatalf("%d breaks without confirmation", n)
	}
	send(t, c, websocket.MessageText, `{"type":"break","confirmed":true}`)
	waitUntil(t, "break", func() bool { return dev.breakCount() == 1 })
	_ = c.Close(websocket.StatusNormalClosure, "")
	waitUntil(t, "end event", func() bool { return len(r.events(t, serialx.ActionSession)) == 2 })
	evs := r.events(t, serialx.ActionSession, serialx.ActionBreak, serialx.ActionOpen)
	var sawBreak, sawRefusal bool
	for _, e := range evs {
		if strings.Contains(e.details, marker) || strings.Contains(e.details, "/dev/") {
			t.Errorf("event holds input or a device path: %s %s", e.action, e.details)
		}
		sawBreak = sawBreak || (e.action == serialx.ActionBreak && e.result == "success")
		sawRefusal = sawRefusal || (e.action == serialx.ActionBreak && strings.Contains(e.details, "break_unconfirmed"))
	}
	if !sawBreak || !sawRefusal {
		t.Errorf("events %+v", evs)
	}
	if r.svc.Count() != 0 {
		t.Error("session left open")
	}
}

// TestSerialRefusals: a made-up or stale port id, bad settings, a viewer,
// an unknown query field and a second open of a port in use are refused,
// each with its constant code.
func TestSerialRefusals(t *testing.T) {
	t.Parallel()
	r := newSerialRig(t)
	id := r.ports(t)[0].ID
	if c, status := r.openAt(t, "deadbeef", ""); c == nil {
		t.Fatalf("upgrade refused: %d", status)
	} else if e := refused(t, c); e.Code != "unknown_port" {
		t.Errorf("made-up id: %+v", e)
	}
	if c, status := r.openAt(t, "devttyUSB0", ""); c == nil {
		t.Fatalf("upgrade refused: %d", status)
	} else if e := refused(t, c); e.Code != "unknown_port" {
		t.Errorf("a path: %+v", e)
	}
	// Settings outside the fixed lists, and fields the route does not know,
	// are refused before the upgrade.
	for _, extra := range []string{"&baud=12345", "&parity=mark", "&data_bits=5", "&stop_bits=3", "&flow=dsrdtr",
		"&path=/dev/mem", "&baud=9600&baud=19200", "&baud=-1", "&confirm=yes"} {
		if c, status := r.openAt(t, id, extra); c != nil || status != http.StatusBadRequest {
			t.Errorf("%s: %d", extra, status)
		}
	}
	if n := len(r.be.devices); n != 0 {
		t.Fatalf("%d ports opened while refusing", n)
	}
	// A second open of a port in use: busy.
	first, _ := r.openAt(t, id, "")
	if first == nil {
		t.Fatal("first open refused")
	}
	read(t, first)
	if c, status := r.openAt(t, id, ""); c == nil {
		t.Fatalf("upgrade refused: %d", status)
	} else if e := refused(t, c); e.Code != "busy" {
		t.Errorf("second open: %+v", e)
	}
}

// TestSerialViewerRefused: a viewer has no connect, on the list and on the
// socket.
func TestSerialViewerRefused(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	be := &fakeSerialBackend{}
	svc, err := serialx.New(serialx.Config{Backend: be, Audit: audit.New(th.db.DB), Authz: th.rbac})
	if err != nil {
		t.Fatal(err)
	}
	dt := newDesktopTerminalAs(t, th, th.viewer, func(cfg *Config) { cfg.Serial = svc })
	if rec := dt.call(t, http.MethodGet, "/api/workspaces/"+dt.a.ID+"/serial/ports", ""); rec.Code != http.StatusForbidden {
		t.Errorf("viewer lists ports: %d %s", rec.Code, rec.Body)
	}
	path := "/api/workspaces/" + dt.a.ID + "/serial/abcdef/terminal"
	if c, status := dt.dial(t, DesktopHost, "http://"+DesktopHost, path+"?cols=80&rows=24",
		dt.protocols(dt.ticketAs(t, path, dt.origin, http.StatusOK).Ticket)...); c != nil || status != http.StatusForbidden {
		t.Errorf("viewer socket: %d", status)
	}
	if len(be.devices) != 0 {
		t.Error("a port was opened")
	}
}

// TestSerialHostTie: a tie to a host of another workspace or a missing
// host is not found; a tie to a prod host needs the typed confirmation
// (audited once), and a confirmed one opens.
func TestSerialHostTie(t *testing.T) {
	t.Parallel()
	r := newSerialRig(t)
	id := r.ports(t)[0].ID
	foreign, err := r.inv.CreateHost(t.Context(), "u-other", r.b.ID, inventory.NewHost{Name: "other-ws-host"})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{foreign.ID, "no-such-host"} {
		c, status := r.openAt(t, id, "&host="+host)
		if c == nil {
			t.Fatalf("upgrade refused: %d", status)
		}
		if e := refused(t, c); e.Code != "not_found" {
			t.Errorf("host %s: %+v", host, e)
		}
	}
	if n := len(r.events(t, serialx.ActionOpen)); n != 1 { // both refusals, once a minute
		t.Errorf("not_found audited %d times, want once a minute", n)
	}
	prod := "prod"
	if err := r.inv.SetHostSettings(t.Context(), "u-root", r.a.ID, r.host.ID, org.Settings{Environment: &prod,
		SSHCredentialProfile: r.profileOf(t)}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		c, _ := r.openAt(t, id, "&host="+r.host.ID)
		if c == nil {
			t.Fatal("upgrade refused")
		}
		if e := refused(t, c); e.Code != "prod_unconfirmed" {
			t.Errorf("unconfirmed prod: %+v", e)
		}
	}
	var refusals int
	for _, e := range r.events(t, serialx.ActionOpen) {
		if strings.Contains(e.details, "prod_unconfirmed") {
			refusals++
		}
	}
	if refusals != 1 {
		t.Errorf("prod_unconfirmed audited %d times, want once a minute", refusals)
	}
	if len(r.be.devices) != 0 {
		t.Fatal("a port was opened while refusing")
	}
	c, _ := r.openAt(t, id, "&host="+r.host.ID+"&confirm=prod")
	if c == nil {
		t.Fatal("upgrade refused")
	}
	if _, b := read(t, c); !strings.HasPrefix(string(b), `{"type":"connected"`) {
		t.Fatalf("confirmed prod: %s", b)
	}
	waitUntil(t, "start event", func() bool {
		for _, e := range r.events(t, serialx.ActionSession) {
			if strings.Contains(e.details, r.host.ID) {
				return true
			}
		}
		return false
	})
}

// TestSerialRecordingOutputOnly: policy all records an untied port, and
// the recording holds the device's output and never what was typed; the
// prod policy leaves a port without a host unrecorded.
func TestSerialRecordingOutputOnly(t *testing.T) {
	t.Parallel()
	r := newSerialRig(t)
	r.setRecording(t, "prod")
	c := r.open(t, "")
	if _, b := read(t, c); !strings.Contains(string(b), `"recording":false`) {
		t.Fatalf("prod policy, no host: %s", b)
	}
	_ = c.Close(websocket.StatusNormalClosure, "")
	waitUntil(t, "closed", func() bool { return r.svc.Count() == 0 })

	r.setRecording(t, "all")
	c = r.open(t, "")
	if _, b := read(t, c); !strings.Contains(string(b), `"recording":true`) {
		t.Fatalf("all policy: %s", b)
	}
	readUntil(t, c, "switch> ")
	const marker = "TYPED-secret-77ab"
	typeIn(t, c, marker+"\r")
	waitUntil(t, "device input", func() bool { return strings.Contains(r.be.device(t).received(), marker) })
	r.be.device(t).out <- []byte("ECHO-OUT-91\r\n")
	readUntil(t, c, "ECHO-OUT-91")
	_ = c.Close(websocket.StatusNormalClosure, "")
	waitUntil(t, "recording end", func() bool { return len(r.events(t, recording.ActionRecording)) == 2 })
	list := r.do(t, req{method: "GET", path: r.base() + "/recordings", cookie: r.ops})
	recs := decodeInto[[]recordingJSON](t, list.Body.Bytes())
	if len(recs) != 1 || recs[0].Status != "complete" || recs[0].HostName != "serial: usb-FTDI_console-0" {
		t.Fatalf("recordings %s", list.Body)
	}
	cast := r.do(t, req{method: "GET", path: r.castPath(recs[0].ID), cookie: r.ops, header: sameOrigin()})
	body := cast.Body.String()
	if cast.Code != http.StatusOK || !strings.Contains(body, "OUTPUT-boot-5c2a") || !strings.Contains(body, "ECHO-OUT-91") ||
		strings.Contains(body, marker) {
		t.Fatalf("cast %d %q", cast.Code, body)
	}
}

// TestSerialLockEndsPorts: Lock closes every port at once, with the
// session's end event.
func TestSerialLockEndsPorts(t *testing.T) {
	t.Parallel()
	r := newSerialRigAs(t, true)
	c := r.open(t, "")
	read(t, c)
	dev := r.be.device(t)
	if rec := r.call(t, http.MethodPost, "/api/desktop/lock", "{}"); rec.Code != http.StatusNoContent {
		t.Fatalf("lock: %d %s", rec.Code, rec.Body)
	}
	waitUntil(t, "port closed", func() bool {
		select {
		case <-dev.closed:
			return true
		default:
			return false
		}
	})
	waitUntil(t, "end event", func() bool { return len(r.events(t, serialx.ActionSession)) == 2 })
	if end := r.events(t, serialx.ActionSession)[1]; !strings.Contains(end.details, `"reason":"locked"`) {
		t.Errorf("end %s", end.details)
	}
}

// TestSerialEndsOnDeviceLoss: an unplugged adapter ends the terminal.
func TestSerialEndsOnDeviceLoss(t *testing.T) {
	t.Parallel()
	r := newSerialRig(t)
	c := r.open(t, "")
	read(t, c)
	_ = r.be.device(t).Close() // the adapter is unplugged
	for {
		if _, _, err := c.Read(t.Context()); err != nil {
			break
		}
	}
	waitUntil(t, "end event", func() bool { return len(r.events(t, serialx.ActionSession)) == 2 })
}

// TestSerialHostTieEndsOnDelete: deleting the tied host ends the terminal
// at the next recheck.
func TestSerialHostTieEndsOnDelete(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	be := &fakeSerialBackend{}
	svc, err := serialx.New(serialx.Config{Backend: be, Audit: audit.New(th.db.DB), Authz: th.rbac})
	if err != nil {
		t.Fatal(err)
	}
	dt := newDesktopTerminalAs(t, th, th.ops, func(cfg *Config) {
		cfg.Serial, cfg.terminalCheckInterval = svc, 20*time.Millisecond
	})
	r := serialRig{desktopTerminal: dt, svc: svc, be: be}
	c, _ := r.openAt(t, r.ports(t)[0].ID, "&host="+r.host.ID)
	if c == nil {
		t.Fatal("upgrade refused")
	}
	read(t, c)
	if err := r.inv.DeleteHost(t.Context(), "u-root", r.a.ID, r.host.ID); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "end event", func() bool { return len(r.events(t, serialx.ActionSession)) == 2 })
	if end := r.events(t, serialx.ActionSession)[1]; !strings.Contains(end.details, `"reason":"access_revoked"`) {
		t.Errorf("end %s", end.details)
	}
}

// TestSerialPrefsRoutes: remembered settings and ties are validated, kept per
// user and workspace, and need connect; the routes are desktop only.
func TestSerialPrefsRoutes(t *testing.T) {
	t.Parallel()
	r := newSerialRig(t)
	path := r.base() + "/serial/prefs"
	if rec := r.call(t, http.MethodGet, path, ""); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"ports":{}}` ||
		rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unset: %d %q", rec.Code, rec.Body)
	}
	body := `{"ports":{"COM3":{"settings":{"baud":115200,"data_bits":8,"parity":"none","stop_bits":1,"flow":"none"},"host":"` +
		r.host.ID + `","target":""}}}`
	if rec := r.call(t, http.MethodPut, path, body); rec.Code != http.StatusNoContent {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}
	if rec := r.call(t, http.MethodGet, path, ""); !strings.Contains(rec.Body.String(), `"COM3"`) || !strings.Contains(rec.Body.String(), r.host.ID) {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	for name, bad := range map[string]string{
		"baud":    strings.Replace(body, "115200", "1234", 1),
		"host":    strings.Replace(body, r.host.ID, "/dev/mem", 1),
		"unknown": `{"ports":{},"x":1}`,
		"path":    strings.Replace(body, `"target":""`, `"target":"a\u0000b"`, 1),
	} {
		if rec := r.call(t, http.MethodPut, path, bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	// A body over the cap is refused.
	big := `{"ports":{},"pad":"` + strings.Repeat("a", maxSerialPrefsBody) + `"}`
	if rec := r.call(t, http.MethodPut, path, big); rec.Code != http.StatusRequestEntityTooLarge && rec.Code != http.StatusBadRequest {
		t.Errorf("oversized: %d", rec.Code)
	}
	// Another workspace of the same user keeps its own set.
	if rec := r.call(t, http.MethodGet, "/api/workspaces/"+r.b.ID+"/serial/prefs", ""); rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), "COM3") {
		t.Errorf("prefs leaked across workspaces: %s", rec.Body)
	}
	// A viewer has no connect.
	th := newTerminalHarness(t)
	dt := newDesktopTerminalAs(t, th, th.viewer, func(cfg *Config) { cfg.SerialPrefs = prefs.New(th.db.DB); cfg.Serial = r.svc })
	for _, m := range []string{http.MethodGet, http.MethodPut} {
		if rec := dt.call(t, m, "/api/workspaces/"+dt.a.ID+"/serial/prefs", `{"ports":{}}`); rec.Code != http.StatusForbidden {
			t.Errorf("viewer %s: %d", m, rec.Code)
		}
	}
	// Not on the web server.
	if rec := th.do(t, req{method: "GET", path: "/api/workspaces/" + th.a.ID + "/serial/prefs", cookie: th.ops}); rec.Code != http.StatusNotFound {
		t.Errorf("server: %d", rec.Code)
	}
}

// TestSerialRecordingBeforeOpen: a recording that is required and cannot
// start refuses the terminal before the port is opened, so DTR and RTS are
// never asserted and no session is audited (T10.5b L3). An id that is not in
// the list is still answered as unknown.
func TestSerialRecordingBeforeOpen(t *testing.T) {
	t.Parallel()
	r := newSerialRig(t)
	r.setRecording(t, "all")
	r.free.Store(0)
	c := r.open(t, "")
	if e := refused(t, c); e.Code != "recording_unavailable" {
		t.Fatalf("refusal %+v", e)
	}
	// The port was never opened, so this event is the attempt's only trace.
	if evs := r.events(t, serialx.ActionOpen); len(evs) != 1 || !strings.Contains(evs[0].details, "recording_unavailable") {
		t.Errorf("open events %+v", evs)
	}
	if c, _ := r.openAt(t, "deadbeef", ""); c == nil {
		t.Fatal("upgrade refused")
	} else if e := refused(t, c); e.Code != "unknown_port" {
		t.Errorf("unknown id: %+v", e)
	}
	r.be.mu.Lock()
	defer r.be.mu.Unlock()
	if len(r.be.devices) != 0 {
		t.Error("a port was opened")
	}
	if n := len(r.events(t, serialx.ActionSession)); n != 0 {
		t.Errorf("%d session events", n)
	}
}

// TestSerialProdTieRecorded: under the policy prod, a port tied to a prod
// host is recorded under that host's name (T10.5b L7).
func TestSerialProdTieRecorded(t *testing.T) {
	t.Parallel()
	r := newSerialRig(t)
	prod := "prod"
	if err := r.inv.SetHostSettings(t.Context(), "u-root", r.a.ID, r.host.ID, org.Settings{Environment: &prod,
		SSHCredentialProfile: r.profileOf(t)}); err != nil {
		t.Fatal(err)
	}
	r.setRecording(t, "prod")
	c := r.open(t, "&host="+r.host.ID+"&confirm=prod")
	if _, b := read(t, c); !strings.Contains(string(b), `"recording":true`) {
		t.Fatalf("prod tie under prod policy: %s", b)
	}
	readUntil(t, c, "switch> ")
	_ = c.Close(websocket.StatusNormalClosure, "")
	waitUntil(t, "recording end", func() bool { return len(r.events(t, recording.ActionRecording)) == 2 })
	list := r.do(t, req{method: "GET", path: r.base() + "/recordings", cookie: r.ops})
	recs := decodeInto[[]recordingJSON](t, list.Body.Bytes())
	if len(recs) != 1 || recs[0].HostName != "db-01" {
		t.Fatalf("recordings %s", list.Body)
	}
}

// TestSerialScopedMemberRefused: a folder-scoped member has no serial
// console, even with an operator grant on the folder of the host a port
// would be tied to: a port has no folder (T10.5b L7).
func TestSerialScopedMemberRefused(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	ctx := t.Context()
	for _, q := range []string{
		`INSERT INTO users (id, username) VALUES ('u-scoped', 'scoped')`,
		`INSERT INTO folders (id, workspace_id, name) VALUES ('f-a', '` + th.a.ID + `', 'FA')`,
		`UPDATE hosts SET folder_id = 'f-a' WHERE id = '` + th.host.ID + `'`,
	} {
		if _, err := th.db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := th.rbac.SetScopedMembership(ctx, "u-root", "u-scoped", th.a.ID, rbac.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if err := th.rbac.SetGrant(ctx, "u-root", "u-scoped", th.a.ID, "f-a", rbac.RoleOperator, true); err != nil {
		t.Fatal(err)
	}
	if err := th.rbac.AuthorizeHost(ctx, "u-scoped", rbac.PermConnect, th.a.ID, th.host.ID); err != nil {
		t.Fatalf("the member should connect to the host itself: %v", err)
	}
	be := &fakeSerialBackend{}
	svc, err := serialx.New(serialx.Config{Backend: be, Audit: audit.New(th.db.DB), Authz: th.rbac})
	if err != nil {
		t.Fatal(err)
	}
	token, _ := th.auth.newSession("scoped", false)
	dt := newDesktopTerminalAs(t, th, token, func(cfg *Config) {
		cfg.Serial, cfg.SerialPrefs = svc, prefs.New(th.db.DB)
	})
	base := "/api/workspaces/" + dt.a.ID + "/serial/"
	for _, m := range []struct{ method, path, body string }{
		{http.MethodGet, "ports", ""}, {http.MethodGet, "prefs", ""}, {http.MethodPut, "prefs", `{"ports":{}}`},
	} {
		if rec := dt.call(t, m.method, base+m.path, m.body); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s: %d %s", m.method, m.path, rec.Code, rec.Body)
		}
	}
	for _, q := range []string{"", "&host=" + th.host.ID} {
		path := base + "abcdef/terminal"
		c, status := dt.dial(t, DesktopHost, "http://"+DesktopHost, path+"?cols=80&rows=24"+q,
			dt.protocols(dt.ticketAs(t, path, dt.origin, http.StatusOK).Ticket)...)
		if c != nil || status != http.StatusForbidden {
			t.Errorf("socket %q: %d", q, status)
		}
	}
	if len(be.devices) != 0 {
		t.Error("a port was opened")
	}
}

// TestSerialRoleChangeEnds: a member who loses connect loses the open
// serial terminal at the next recheck (T10.5b L7).
func TestSerialRoleChangeEnds(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	be := &fakeSerialBackend{}
	svc, err := serialx.New(serialx.Config{Backend: be, Audit: audit.New(th.db.DB), Authz: th.rbac})
	if err != nil {
		t.Fatal(err)
	}
	dt := newDesktopTerminalAs(t, th, th.ops, func(cfg *Config) {
		cfg.Serial, cfg.terminalCheckInterval = svc, 20*time.Millisecond
	})
	r := serialRig{desktopTerminal: dt, svc: svc, be: be}
	c := r.open(t, "")
	read(t, c)
	if err := th.rbac.SetMembership(t.Context(), "u-root", "u-ops", th.a.ID, rbac.RoleViewer); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "end event", func() bool { return len(r.events(t, serialx.ActionSession)) == 2 })
	if end := r.events(t, serialx.ActionSession)[1]; !strings.Contains(end.details, `"reason":"access_revoked"`) {
		t.Errorf("end %s", end.details)
	}
	select {
	case <-r.be.device(t).closed:
	default:
		t.Error("port left open")
	}
}

// TestSerialOversized: a query, port id or host id over its bound is
// refused before the upgrade, and no port is opened (T10.5b L7).
func TestSerialOversized(t *testing.T) {
	t.Parallel()
	r := newSerialRig(t)
	id := r.ports(t)[0].ID
	for _, tc := range []struct {
		name, port, extra string
		want              int
	}{
		{"query", id, "&x=" + strings.Repeat("a", maxSerialQuery), http.StatusNotFound},
		{"port id", strings.Repeat("a", maxPathID+1), "", http.StatusNotFound},
		{"host id", id, "&host=" + strings.Repeat("a", maxPathID+1), http.StatusBadRequest},
		{"value", id, "&flow=" + strings.Repeat("a", 65), http.StatusBadRequest},
	} {
		if c, status := r.openAt(t, tc.port, tc.extra); c != nil || status != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, status, tc.want)
		}
	}
	if len(r.be.devices) != 0 {
		t.Error("a port was opened")
	}
}
