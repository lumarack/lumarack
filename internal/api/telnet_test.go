package api

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/recording"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/telnetx"
)

// telnetDevice is a Telnet device on a loopback listener: it greets with a
// banner, never echoes, answers each read with "ack\r\n" and keeps what it
// received. Telnet commands from the client (IAC and two bytes) are
// dropped.
type telnetDevice struct {
	ln net.Listener

	mu    sync.Mutex
	got   bytes.Buffer
	dials []string
}

const telnetBanner = "OUTPUT-banner-4e1a\r\nlogin: "

func newTelnetDevice(t *testing.T) *telnetDevice {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	d := &telnetDevice{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go d.serve(c)
		}
	}()
	return d
}

func (d *telnetDevice) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte(telnetBanner)); err != nil {
		return
	}
	buf := make([]byte, 4096)
	skip := 0
	for {
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		var data []byte
		for _, b := range buf[:n] {
			switch {
			case skip > 0:
				skip--
			case b == 255:
				skip = 2
			case b != 0:
				data = append(data, b)
			}
		}
		if len(data) == 0 {
			continue
		}
		d.mu.Lock()
		d.got.Write(data)
		d.mu.Unlock()
		if _, err := c.Write([]byte("ack\r\n")); err != nil {
			return
		}
	}
}

// DialContext connects to the device whatever the address, and records it.
func (d *telnetDevice) DialContext(ctx context.Context, _, address string) (net.Conn, error) {
	d.mu.Lock()
	d.dials = append(d.dials, address)
	d.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, "tcp", d.ln.Addr().String())
}

func (d *telnetDevice) received() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.got.String()
}

func (d *telnetDevice) dialed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dials...)
}

// lateTelnet lets the harness hand the server a Telnet service built after
// the database exists.
type lateTelnet struct{ *telnetx.Service }

type telnetHarness struct {
	terminalHarness
	dev    *telnetDevice
	telnet *telnetx.Service
	target telnetx.Target
}

const telnetDeviceIP = "198.51.100.23"

func newTelnetHarness(t *testing.T) telnetHarness {
	t.Helper()
	late := &lateTelnet{}
	th := newTerminalHarnessWith(t, func(cfg *Config) { cfg.Telnet = late })
	dev := newTelnetDevice(t)
	late.Service = telnetx.New(telnetx.Config{DB: th.db.DB, Audit: audit.New(th.db.DB), Authz: th.rbac, Inventory: th.inv,
		SSH: telnetx.SSHDialer{S: th.ssh}, Vault: th.vault, Dialer: dev,
		Own: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}, nil }})
	h := telnetHarness{terminalHarness: th, dev: dev, telnet: late.Service}
	h.setPolicy(t, "on", http.StatusOK)
	h.target = h.mkTarget(t, telnetDeviceIP)
	return h
}

func (h telnetHarness) base() string { return "/api/workspaces/" + h.a.ID }

func (h telnetHarness) setPolicy(t *testing.T, mode string, want int) {
	t.Helper()
	rec := h.do(t, req{method: "PUT", path: h.base() + "/telnet-policy", cookie: h.root, body: `{"mode":"` + mode + `"}`})
	if rec.Code != want {
		t.Fatalf("set policy %s: %d %s", mode, rec.Code, rec.Body)
	}
}

func (h telnetHarness) mkTarget(t *testing.T, addr string) telnetx.Target {
	t.Helper()
	rec := h.do(t, req{method: "POST", path: h.base() + "/hosts/" + h.host.ID + "/telnet", cookie: h.root,
		body: `{"address":"` + addr + `"}`})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create target: %d %s", rec.Code, rec.Body)
	}
	j := decodeInto[telnetTargetJSON](t, rec.Body.Bytes())
	return telnetx.Target{ID: j.ID, HostID: j.HostID, Address: j.Address, Port: j.Port}
}

func (h telnetHarness) termPath(ws, host, target string) string {
	return "/api/workspaces/" + ws + "/hosts/" + host + "/telnet/" + target + "/terminal?cols=80&rows=24"
}

func (h telnetHarness) topts(cookie string) dialOpts {
	o := h.opts(cookie)
	o.path = h.termPath(h.a.ID, h.host.ID, h.target.ID)
	return o
}

// readUntil reads binary output until it contains want.
func readUntil(t *testing.T, c *websocket.Conn, want string) string {
	t.Helper()
	var all strings.Builder
	for !strings.Contains(all.String(), want) {
		typ, b := read(t, c)
		if typ != websocket.MessageBinary {
			t.Fatalf("message %v %s while waiting for %q", typ, b, want)
		}
		all.Write(b)
	}
	return all.String()
}

// TestTelnetTerminal: an operator opens a Telnet terminal on a target an
// admin created; the device's output arrives, typed input reaches the
// device and is not echoed by the client; a resize is taken (NAWS itself
// is tested in telnetx). No credential is read and no SSH connection is
// made on the direct path, and nothing typed reaches an event or the log.
func TestTelnetTerminal(t *testing.T) {
	t.Parallel()
	h := newTelnetHarness(t)
	usedBefore := h.usedProfiles(t)
	c, _, err := h.dial(t, h.topts(h.ops))
	if err != nil {
		t.Fatal(err)
	}
	if typ, b := read(t, c); typ != websocket.MessageText || string(b) != `{"type":"connected","recording":false,"path":"direct"}` {
		t.Fatalf("first message %v %s", typ, b)
	}
	readUntil(t, c, "login: ")
	const marker = "TYPED-pw-91c3"
	typeIn(t, c, marker+"\r")
	readUntil(t, c, "ack")
	waitUntil(t, "device input", func() bool { return strings.Contains(h.dev.received(), marker) })
	send(t, c, websocket.MessageText, `{"type":"resize","cols":132,"rows":40}`)
	send(t, c, websocket.MessageText, `{"type":"active"}`)
	send(t, c, websocket.MessageText, `{"type":"stats","on":true}`)
	if dials := h.dev.dialed(); len(dials) != 1 || dials[0] != telnetDeviceIP+":23" {
		t.Errorf("dialed %v", dials)
	}
	_ = c.Close(websocket.StatusNormalClosure, "")
	waitUntil(t, "end event", func() bool { return len(h.events(t, telnetx.ActionSession)) == 2 })
	for _, e := range h.events(t, telnetx.ActionConnect, telnetx.ActionSession) {
		if e.result != "success" || strings.Contains(e.details, marker) {
			t.Errorf("event %s %s %s", e.action, e.result, e.details)
		}
	}
	if end := h.events(t, telnetx.ActionSession)[1]; !strings.Contains(end.details, `"reason":"client_closed"`) {
		t.Errorf("end %s", end.details)
	}
	if evs := h.events(t, sshx.ActionConnect, "credential.reveal"); len(evs) != 0 {
		t.Errorf("a credential or SSH connection was used: %v", evs)
	}
	if used := h.usedProfiles(t); used != usedBefore {
		t.Errorf("a credential profile was used: %q, before %q", used, usedBefore)
	}
	if strings.Contains(h.logs.String(), marker) {
		t.Error("typed input reached the log")
	}
}

// usedProfiles lists when each credential profile last authenticated.
func (h telnetHarness) usedProfiles(t *testing.T) string {
	t.Helper()
	var out string
	if err := h.db.QueryRowContext(t.Context(), `SELECT coalesce(group_concat(id || '=' || coalesce(last_used_at, '')), '')
		FROM credential_profiles`).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestTelnetRecordedOutputOnly: with the recording policy at all, the
// recording holds the device's output and never what was typed.
func TestTelnetRecordedOutputOnly(t *testing.T) {
	t.Parallel()
	h := newTelnetHarness(t)
	h.setRecording(t, "all")
	c, _, err := h.dial(t, h.topts(h.ops))
	if err != nil {
		t.Fatal(err)
	}
	if _, b := read(t, c); string(b) != `{"type":"connected","recording":true,"path":"direct"}` {
		t.Fatalf("first message %s", b)
	}
	readUntil(t, c, "login: ")
	const marker = "TYPED-secret-0b7e"
	typeIn(t, c, marker+"\r")
	readUntil(t, c, "ack")
	_ = c.Close(websocket.StatusNormalClosure, "")
	waitUntil(t, "recording end", func() bool { return len(h.events(t, recording.ActionRecording)) == 2 })
	list := h.do(t, req{method: "GET", path: h.base() + "/recordings", cookie: h.ops})
	recs := decodeInto[[]recordingJSON](t, list.Body.Bytes())
	if len(recs) != 1 || recs[0].EndpointID != h.target.ID || recs[0].Status != "complete" {
		t.Fatalf("recordings %s", list.Body)
	}
	r := h.do(t, req{method: "GET", path: h.castPath(recs[0].ID), cookie: h.ops, header: sameOrigin()})
	body := r.Body.String()
	if r.Code != http.StatusOK || !strings.Contains(body, "OUTPUT-banner-4e1a") || !strings.Contains(body, "ack") ||
		strings.Contains(body, marker) {
		t.Fatalf("cast %d %q", r.Code, body)
	}
}

// TestTelnetRefusals: policy off, a sealed vault, a target of another
// host or workspace, a viewer, and a denied address are refused before or
// at the open, each with its constant code and nothing dialed.
func TestTelnetRefusals(t *testing.T) {
	t.Parallel()
	h := newTelnetHarness(t)
	open := func(t *testing.T, o dialOpts) terminalError {
		t.Helper()
		c, _, err := h.dial(t, o)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		return refused(t, c)
	}

	h.setPolicy(t, "off", http.StatusOK)
	if e := open(t, h.topts(h.ops)); e.Code != "telnet_disabled" || e.Message != msgTelnetDisabled {
		t.Errorf("policy off: %+v", e)
	}
	h.setPolicy(t, "on", http.StatusOK)

	h.vault.Seal()
	if e := open(t, h.topts(h.ops)); e.Code != "sealed" {
		t.Errorf("sealed: %+v", e)
	}
	if err := h.vault.UnsealWithKey(t.Context(), bytes.Repeat([]byte{9}, 32)); err != nil {
		t.Fatal(err)
	}

	// Another host's ID with this target: not found.
	other, err := h.inv.CreateHost(t.Context(), "u-root", h.a.ID, inventory.NewHost{Name: "sw-02"})
	if err != nil {
		t.Fatal(err)
	}
	o := h.topts(h.ops)
	o.path = h.termPath(h.a.ID, other.ID, h.target.ID)
	if e := open(t, o); e.Code != "not_found" {
		t.Errorf("other host: %+v", e)
	}
	// The other workspace's member, through its own workspace (Telnet on
	// there too): not found; through this one: refused at the upgrade.
	if _, err := h.db.ExecContext(t.Context(), `INSERT INTO telnet_policies (workspace_id, mode, updated_at, updated_by)
		VALUES (?, 'on', '2026-12-12T00:00:00Z', 'u-root')`, h.b.ID); err != nil {
		t.Fatal(err)
	}
	o = h.topts(h.otherTeam)
	o.path = h.termPath(h.b.ID, h.host.ID, h.target.ID)
	if c, status, err := h.dial(t, o); err != nil {
		t.Errorf("other workspace's member in its workspace: %d %v", status, err)
	} else if e := refused(t, c); e.Code != "not_found" {
		t.Errorf("other workspace: %+v", e)
	}
	if _, status, _ := h.dial(t, h.topts(h.otherTeam)); status != http.StatusForbidden && status != http.StatusNotFound {
		t.Errorf("other team on this workspace: %d", status)
	}
	// A viewer has no connect: refused at the upgrade.
	if _, status, _ := h.dial(t, h.topts(h.viewer)); status != http.StatusForbidden {
		t.Errorf("viewer: %d", status)
	}
	if n := len(h.dev.dialed()); n != 0 {
		t.Fatalf("dialed %d times while refusing", n)
	}
	// A name that resolves to Lumarack's own address.
	if _, err := h.telnet.CreateTarget(t.Context(), "u-root", h.a.ID, h.host.ID, "192.0.2.1", 0); err == nil ||
		telnetx.Code(err) != "denied_address" {
		t.Errorf("own address: %v", err)
	}
}

// TestTelnetJumpHostUsesPins: with a jump host whose key is not confirmed,
// the open goes through sshx's pinned chain and is refused; the device is
// never dialed directly.
func TestTelnetJumpHostUsesPins(t *testing.T) {
	t.Parallel()
	h := newTelnetHarness(t)
	jump, err := h.inv.CreateHost(t.Context(), "u-root", h.a.ID, inventory.NewHost{Name: "bastion"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.inv.CreateEndpoint(t.Context(), "u-root", h.a.ID, jump.ID,
		inventory.NewEndpoint{Kind: "ssh", Address: "198.51.100.30"}); err != nil {
		t.Fatal(err)
	}
	if err := h.inv.SetHostSettings(t.Context(), "u-root", h.a.ID, h.host.ID, org.Settings{JumpHost: &jump.ID}); err != nil {
		t.Fatal(err)
	}
	c, _, err := h.dial(t, h.topts(h.ops))
	if err != nil {
		t.Fatal(err)
	}
	if e := refused(t, c); !strings.HasPrefix(e.Code, "jump_") {
		t.Errorf("unpinned jump host: %+v", e)
	}
	if n := len(h.dev.dialed()); n != 0 {
		t.Errorf("dialed the device directly through a jump host's settings: %d", n)
	}
	evs := h.events(t, telnetx.ActionConnect)
	if len(evs) == 0 || !strings.Contains(evs[len(evs)-1].details, `"path":"jump"`) {
		t.Errorf("connect events %v", evs)
	}
}

// TestTelnetEndsOnRecheck: turning the policy off or deleting the target
// ends an open terminal at the next check, with the reason.
func TestTelnetEndsOnRecheck(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]struct {
		do     func(t *testing.T, h telnetHarness)
		reason string
	}{
		"policy off": {func(t *testing.T, h telnetHarness) { h.setPolicy(t, "off", http.StatusOK) }, "telnet_disabled"},
		"target deleted": {func(t *testing.T, h telnetHarness) {
			rec := h.do(t, req{method: "DELETE", path: h.base() + "/hosts/" + h.host.ID + "/telnet/" + h.target.ID, cookie: h.root})
			if rec.Code != http.StatusNoContent {
				t.Fatalf("delete %d %s", rec.Code, rec.Body)
			}
		}, "target_changed"},
		"sealed": {func(_ *testing.T, h telnetHarness) { h.vault.Seal() }, "sealed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newTelnetHarness(t)
			c, _, err := h.dial(t, h.topts(h.ops))
			if err != nil {
				t.Fatal(err)
			}
			read(t, c)
			go drain(c)
			end.do(t, h)
			waitUntil(t, "end event", func() bool { return len(h.events(t, telnetx.ActionSession)) == 2 })
			if e := h.events(t, telnetx.ActionSession)[1]; !strings.Contains(e.details, `"reason":"`+end.reason+`"`) {
				t.Errorf("end %s", e.details)
			}
		})
	}
}

// TestTelnetTargetsAdminOnly: an operator cannot create, change or delete
// a target (T9.7 Decision 1); a viewer lists them; another workspace sees
// none; refusals carry constant codes only.
func TestTelnetTargetsAdminOnly(t *testing.T) {
	t.Parallel()
	h := newTelnetHarness(t)
	hostPath := h.base() + "/hosts/" + h.host.ID + "/telnet"
	for _, r := range []req{
		{method: "POST", path: hostPath, body: `{"address":"198.51.100.40"}`},
		{method: "PATCH", path: hostPath + "/" + h.target.ID, body: `{"port":2323}`},
		{method: "DELETE", path: hostPath + "/" + h.target.ID},
		{method: "PUT", path: h.base() + "/telnet-policy", body: `{"mode":"off"}`},
	} {
		r.cookie = h.ops
		if rec := h.do(t, r); rec.Code != http.StatusForbidden {
			t.Errorf("operator %s %s: %d %s", r.method, r.path, rec.Code, rec.Body)
		}
	}
	rec := h.do(t, req{method: "GET", path: hostPath, cookie: h.viewer})
	if list := decodeInto[[]telnetTargetJSON](t, rec.Body.Bytes()); rec.Code != http.StatusOK || len(list) != 1 ||
		list[0].Address != telnetDeviceIP || list[0].Port != 23 {
		t.Errorf("viewer list %d %s", rec.Code, rec.Body)
	}
	rec = h.do(t, req{method: "GET", path: h.base() + "/telnet-policy", cookie: h.viewer})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mode":"on"`) {
		t.Errorf("viewer policy %d %s", rec.Code, rec.Body)
	}
	rec = h.do(t, req{method: "GET", path: "/api/workspaces/" + h.b.ID + "/hosts/" + h.host.ID + "/telnet", cookie: h.otherTeam})
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Errorf("other workspace list %d %s", rec.Code, rec.Body)
	}
	for body, code := range map[string]string{
		`{"address":"127.0.0.1"}`:               "invalid_address",
		`{"address":"198.51.100.41","port":0}`:  "invalid_port",
		`{"address":"198.51.100.41","port":-1}`: "invalid_port",
		`{"address":"192.0.2.1"}`:               "denied_address",
	} {
		rec := h.do(t, req{method: "POST", path: hostPath, cookie: h.root, body: body})
		if got := decodeInto[map[string]string](t, rec.Body.Bytes()); rec.Code/100 != 4 || got["code"] != code {
			t.Errorf("%s: %d %s", body, rec.Code, rec.Body)
		}
	}
	rec = h.do(t, req{method: "PATCH", path: hostPath + "/" + h.target.ID, cookie: h.root, body: `{"port":2323}`})
	if j := decodeInto[telnetTargetJSON](t, rec.Body.Bytes()); rec.Code != http.StatusOK || j.Port != 2323 {
		t.Errorf("update %d %s", rec.Code, rec.Body)
	}
	h.setPolicy(t, "maybe", http.StatusBadRequest)
	h.setPolicy(t, "off", http.StatusOK)
	rec = h.do(t, req{method: "POST", path: hostPath, cookie: h.root, body: `{"address":"198.51.100.42"}`})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"telnet_disabled"`) {
		t.Errorf("create while off %d %s", rec.Code, rec.Body)
	}
	// A deleted target while off works; its terminal is gone.
	rec = h.do(t, req{method: "DELETE", path: hostPath + "/" + h.target.ID, cookie: h.root})
	if rec.Code != http.StatusNoContent {
		t.Errorf("delete while off %d %s", rec.Code, rec.Body)
	}
}
