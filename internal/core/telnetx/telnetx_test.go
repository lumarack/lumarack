package telnetx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/id"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

type allowAll struct{}

func (allowAll) Authorize(context.Context, string, rbac.Permission, string) error { return nil }

type fakeVault struct{ sealed atomic.Bool }

func (v *fakeVault) Status(context.Context) (vault.Status, error) {
	if v.sealed.Load() {
		return vault.Status{State: vault.StateSealed}, nil
	}
	return vault.Status{State: vault.StateUnsealed}, nil
}

// fakeNet resolves names from a script, one answer per lookup, and serves
// dials with a handler per address.
type fakeNet struct {
	mu      sync.Mutex
	answers map[string][][]netip.Addr
	lookups int
	dials   []string
	serve   func(net.Conn)
}

func (n *fakeNet) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.lookups++
	a := n.answers[host]
	if len(a) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	first := a[0]
	if len(a) > 1 {
		n.answers[host] = a[1:]
	}
	return first, nil
}

func (n *fakeNet) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.dials = append(n.dials, address)
	if n.serve == nil {
		return nil, errors.New("connection refused")
	}
	// A real loopback connection, so that both sides have buffers as on a
	// network; the address dialed is only recorded.
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer func() { _ = ln.Close() }()
	client, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		return nil, err
	}
	server, err := ln.Accept()
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	go n.serve(server)
	return client, nil
}

func (n *fakeNet) state() (int, []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.lookups, append([]string(nil), n.dials...)
}

// fakeSSH records DialThrough calls and serves them like fakeNet.
type fakeSSH struct {
	mu    sync.Mutex
	calls []string
	// forHosts are the forHostID of each call, in order.
	forHosts []string
	net      *fakeNet
	err      error
	recheck  atomic.Pointer[error]
}

// fakeTunnel is a Tunnel whose recheck returns what the test sets.
type fakeTunnel struct {
	net.Conn
	recheck *atomic.Pointer[error]
}

func (f fakeTunnel) Recheck(context.Context) error {
	if p := f.recheck.Load(); p != nil {
		return *p
	}
	return nil
}

func (fakeTunnel) ConnectionID() string { return "conn-1" }

func (f *fakeSSH) DialThrough(_ context.Context, actorID, workspaceID, forHostID, jumpHostID string, dest sshx.Destination) (Tunnel, error) {
	f.mu.Lock()
	f.calls = append(f.calls, actorID+"|"+workspaceID+"|"+jumpHostID+"|"+dest.String())
	f.forHosts = append(f.forHosts, forHostID)
	f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	c, err := f.net.DialContext(context.Background(), "tcp", dest.String())
	if err != nil {
		return nil, sshx.ErrUnreachable
	}
	return fakeTunnel{Conn: c, recheck: &f.recheck}, nil
}

const (
	own      = "192.0.2.1"
	deviceIP = "198.51.100.23"
)

type env struct {
	s                   *Service
	db                  *store.DB
	inv                 *inventory.Service
	rbac                *rbac.Service
	vault               *fakeVault
	net                 *fakeNet
	ssh                 *fakeSSH
	ws, ws2             string
	host, host2         string
	admin, oper, viewer string
	now                 atomic.Pointer[time.Time]
}

func newEnv(t *testing.T) *env {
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
	authz := rbac.New(db.DB, log)
	o := org.New(db.DB, log, allowAll{})
	e := &env{db: db, inv: inventory.New(db.DB, log, allowAll{}), rbac: authz, vault: &fakeVault{},
		net: &fakeNet{answers: map[string][][]netip.Addr{}}}
	e.ssh = &fakeSSH{net: e.net}
	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	e.now.Store(&start)
	e.s = New(Config{DB: db.DB, Audit: log, Authz: authz, Inventory: e.inv, SSH: e.ssh, Vault: e.vault,
		Resolver: e.net, Dialer: e.net, Now: func() time.Time { return *e.now.Load() },
		Own: func() ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix(own + "/24"), netip.MustParsePrefix("2001:db8::1/64")}, nil
		}})
	for i, ws := range []*string{&e.ws, &e.ws2} {
		w, err := o.CreateWorkspace(t.Context(), "actor", []string{"w1", "w2"}[i], "")
		if err != nil {
			t.Fatal(err)
		}
		*ws = w.ID
	}
	e.admin, e.oper, e.viewer = e.member(t, e.ws, rbac.RoleAdmin), e.member(t, e.ws, rbac.RoleOperator),
		e.member(t, e.ws, rbac.RoleViewer)
	e.host, e.host2 = e.mkHost(t, e.ws, "switch-01"), e.mkHost(t, e.ws2, "switch-02")
	return e
}

func (e *env) member(t *testing.T, ws string, role rbac.Role) string {
	t.Helper()
	u := "u-" + id.New()
	if _, err := e.db.ExecContext(t.Context(), `INSERT INTO users (id, username) VALUES (?, ?)`, u, u); err != nil {
		t.Fatal(err)
	}
	if err := e.rbac.SetMembership(t.Context(), "actor", u, ws, role); err != nil {
		t.Fatal(err)
	}
	return u
}

func (e *env) mkHost(t *testing.T, ws, name string) string {
	t.Helper()
	h, err := e.inv.CreateHost(t.Context(), "actor", ws, inventory.NewHost{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return h.ID
}

func (e *env) on(t *testing.T) {
	t.Helper()
	if err := e.s.SetPolicy(t.Context(), e.admin, e.ws, ModeOn); err != nil {
		t.Fatal(err)
	}
}

func (e *env) target(t *testing.T, addr string) Target {
	t.Helper()
	tg, err := e.s.CreateTarget(t.Context(), e.admin, e.ws, e.host, addr, 0)
	if err != nil {
		t.Fatalf("create %s: %v", addr, err)
	}
	return tg
}

func (e *env) advance(d time.Duration) {
	n := e.now.Load().Add(d)
	e.now.Store(&n)
}

type event struct {
	action, result, target string
	details                map[string]any
	raw                    string
}

func (e *env) events(t *testing.T, after int64) []event {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT action, result, target, details FROM audit_events
		WHERE seq > ? ORDER BY seq`, after)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []event
	for rows.Next() {
		var ev event
		if err := rows.Scan(&ev.action, &ev.result, &ev.target, &ev.raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(ev.raw), &ev.details); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

func (e *env) seq(t *testing.T) int64 {
	t.Helper()
	var n int64
	if err := e.db.QueryRowContext(t.Context(), `SELECT coalesce(max(seq), 0) FROM audit_events`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *env) last(t *testing.T, action, result string) event {
	t.Helper()
	evs := e.events(t, e.seq(t)-1)
	if len(evs) != 1 || evs[0].action != action || evs[0].result != result {
		t.Fatalf("last event %+v, want %s/%s", evs, action, result)
	}
	return evs[0]
}

// The policy is off by default; only workspace admins change it, audited
// with the old and new mode, refusals included.
func TestPolicy(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if m, err := e.s.Policy(t.Context(), e.ws); err != nil || m != ModeOff {
		t.Fatalf("default %q, %v", m, err)
	}
	if err := e.s.SetPolicy(t.Context(), e.oper, e.ws, ModeOn); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("operator: %v", err)
	}
	if ev := e.last(t, ActionPolicy, "failure"); ev.details["error"] != "forbidden" {
		t.Fatalf("refusal %s", ev.raw)
	}
	if err := e.s.SetPolicy(t.Context(), e.admin, e.ws, "maybe"); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("invalid: %v", err)
	}
	e.on(t)
	if ev := e.last(t, ActionPolicy, "success"); ev.details["mode"] != "on" || ev.details["old_mode"] != "off" {
		t.Fatalf("event %s", ev.raw)
	}
	if m, _ := e.s.Policy(t.Context(), e.ws); m != ModeOn {
		t.Fatalf("mode %q", m)
	}
	if m, _ := e.s.Policy(t.Context(), e.ws2); m != ModeOff {
		t.Fatalf("other workspace %q", m)
	}
}

// Only workspace admins create, change and delete targets, only while the
// policy is on (delete also while off); addresses are checked as for
// endpoints, the server's own addresses are refused, and a host has at
// most 4 (T9.7 Decision 1, M5).
func TestTargets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if _, err := e.s.CreateTarget(ctx, e.admin, e.ws, e.host, deviceIP, 0); !errors.Is(err, ErrDisabled) {
		t.Fatalf("policy off: %v", err)
	}
	if ev := e.last(t, ActionTargetCreate, "failure"); ev.details["error"] != "telnet_disabled" {
		t.Fatalf("refusal %s", ev.raw)
	}
	e.on(t)
	for _, actor := range []string{e.oper, e.viewer, "u-stranger"} {
		if _, err := e.s.CreateTarget(ctx, actor, e.ws, e.host, deviceIP, 0); !errors.Is(err, rbac.ErrForbidden) &&
			!errors.Is(err, rbac.ErrNotMember) {
			t.Fatalf("%s create: %v", actor, err)
		}
	}
	for _, tc := range []struct {
		addr string
		port int
		want error
	}{
		{"127.0.0.1", 0, ErrInvalidAddress},
		{"169.254.169.254", 0, ErrInvalidAddress},
		{"localhost", 0, ErrInvalidAddress},
		{"telnet://10.0.0.1", 0, ErrInvalidAddress},
		{"root@10.0.0.1", 0, ErrInvalidAddress},
		{own, 0, ErrDeniedAddress},
		{"2001:db8::1", 0, ErrDeniedAddress},
		{deviceIP, 65536, ErrInvalidPort},
		{deviceIP, -1, ErrInvalidPort},
	} {
		if _, err := e.s.CreateTarget(ctx, e.admin, e.ws, e.host, tc.addr, tc.port); !errors.Is(err, tc.want) {
			t.Errorf("%s:%d: %v, want %v", tc.addr, tc.port, err, tc.want)
		}
	}
	// Another workspace's host is not found.
	if _, err := e.s.CreateTarget(ctx, e.admin, e.ws, e.host2, deviceIP, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other workspace's host: %v", err)
	}
	tg, err := e.s.CreateTarget(ctx, e.admin, e.ws, e.host, "PDU-01.Example.net", 0)
	if err != nil {
		t.Fatal(err)
	}
	if tg.Port != 23 || tg.Address != "pdu-01.example.net" {
		t.Fatalf("target %+v", tg)
	}
	if ev := e.last(t, ActionTargetCreate, "success"); ev.target != "telnet:"+tg.ID || ev.details["address"] != tg.Address ||
		ev.details["port"] != 23.0 || ev.details["host"] != e.host {
		t.Fatalf("event %+v", ev)
	}
	for i := range MaxTargets - 1 {
		e.target(t, "198.51.100."+string(rune('1'+i)))
	}
	if _, err := e.s.CreateTarget(ctx, e.admin, e.ws, e.host, deviceIP, 0); !errors.Is(err, ErrTooManyTargets) {
		t.Fatalf("fifth: %v", err)
	}
	list, err := e.s.Targets(ctx, e.ws, e.host)
	if err != nil || len(list) != MaxTargets {
		t.Fatalf("list %d, %v", len(list), err)
	}
	if other, _ := e.s.Targets(ctx, e.ws2, e.host); len(other) != 0 {
		t.Fatalf("listed from another workspace: %+v", other)
	}
	if _, err := e.s.Target(ctx, e.ws2, e.host, tg.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("read from another workspace: %v", err)
	}

	port := 2323
	if _, err := e.s.UpdateTarget(ctx, e.oper, e.ws, e.host, tg.ID, TargetUpdate{Port: &port}); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("operator update: %v", err)
	}
	if _, err := e.s.UpdateTarget(ctx, e.admin, e.ws2, e.host, tg.ID, TargetUpdate{Port: &port}); err == nil {
		t.Fatal("updated through another workspace")
	}
	addr := own
	if _, err := e.s.UpdateTarget(ctx, e.admin, e.ws, e.host, tg.ID, TargetUpdate{Address: &addr}); !errors.Is(err, ErrDeniedAddress) {
		t.Fatalf("own address: %v", err)
	}
	up, err := e.s.UpdateTarget(ctx, e.admin, e.ws, e.host, tg.ID, TargetUpdate{Port: &port})
	if err != nil || up.Port != port || up.Address != tg.Address {
		t.Fatalf("update %+v, %v", up, err)
	}
	if ev := e.last(t, ActionTargetUpdate, "success"); ev.details["old_port"] != 23.0 || ev.details["port"] != 2323.0 {
		t.Fatalf("event %s", ev.raw)
	}

	// Off: listed, not changed, still deleted.
	if err := e.s.SetPolicy(ctx, e.admin, e.ws, ModeOff); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.UpdateTarget(ctx, e.admin, e.ws, e.host, tg.ID, TargetUpdate{Port: &port}); !errors.Is(err, ErrDisabled) {
		t.Fatalf("update while off: %v", err)
	}
	if err := e.s.DeleteTarget(ctx, e.oper, e.ws, e.host, tg.ID); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("operator delete: %v", err)
	}
	if err := e.s.DeleteTarget(ctx, e.admin, e.ws, e.host, tg.ID); err != nil {
		t.Fatalf("delete while off: %v", err)
	}
	if ev := e.last(t, ActionTargetDelete, "success"); ev.details["address"] != tg.Address {
		t.Fatalf("event %s", ev.raw)
	}
	if err := e.s.DeleteTarget(ctx, e.admin, e.ws, e.host, tg.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}

	// Targets go with their host.
	if err := e.inv.DeleteHost(ctx, "actor", e.ws, e.host); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.db.QueryRowContext(ctx, `SELECT count(*) FROM telnet_endpoints`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows after host delete: %d, %v", n, err)
	}
}

// The schema refuses a target whose host is in another workspace, even if
// the service were bypassed (T12).
func TestSchemaTiesTargetToWorkspace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, err := e.db.ExecContext(t.Context(), `INSERT INTO telnet_endpoints (id, workspace_id, host_id, address, port, created_at)
		VALUES ('t-x', ?, ?, '198.51.100.1', 23, 'now')`, e.ws, e.host2)
	if err == nil {
		t.Fatal("the schema accepted another workspace's host")
	}
}

// device is a minimal Telnet server: it asks for NAWS and offers ECHO and
// SGA, records what it receives after the negotiation, and echoes data.
type device struct {
	mu    sync.Mutex
	got   bytes.Buffer
	sizes [][2]int
}

func (d *device) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte{cmdIAC, cmdWILL, optECHO, cmdIAC, cmdWILL, optSGA, cmdIAC, cmdDO, optNAWS}); err != nil {
		return
	}
	buf := make([]byte, 4096)
	var sb []byte
	inSB := false
	for {
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		data := buf[:n]
		for i := 0; i < len(data); i++ {
			b, rest := data[i], data[i:]
			switch {
			case inSB:
				sb = append(sb, b)
				if len(sb) >= 2 && sb[len(sb)-2] == cmdIAC && sb[len(sb)-1] == cmdSE {
					inSB = false
					if len(sb) == 7 && sb[0] == optNAWS {
						d.mu.Lock()
						d.sizes = append(d.sizes, [2]int{int(sb[1])<<8 | int(sb[2]), int(sb[3])<<8 | int(sb[4])})
						d.mu.Unlock()
					}
				}
			case b == cmdIAC && len(rest) > 1 && rest[1] == cmdSB:
				inSB, sb = true, sb[:0]
				i++
			case b == cmdIAC && len(rest) > 2 && rest[1] >= cmdWILL:
				i += 2
			default:
				d.mu.Lock()
				d.got.WriteByte(b)
				d.mu.Unlock()
				if _, err := c.Write([]byte{b}); err != nil {
					return
				}
			}
		}
	}
}

func (d *device) state() (string, [][2]int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.got.String(), append([][2]int(nil), d.sizes...)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	// A bound for a failure, not a pace: a loaded machine is slow, not wrong.
	deadline := time.Now().Add(time.Minute)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func readUntil(t *testing.T, r io.Reader, want string) {
	t.Helper()
	var got []byte
	buf := make([]byte, 256)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !strings.Contains(string(got), want) {
			n, err := r.Read(buf)
			got = append(got, buf[:n]...)
			if err != nil {
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out reading %q", want)
	}
	if !strings.Contains(string(got), want) {
		t.Fatalf("read %q, want %q", got, want)
	}
}

// A direct session dials the checked address, negotiates NAWS with the
// pane's size and updates it on resize, passes typed input and output,
// and writes telnet.connect and telnet.session start and end with counts,
// never content. No credential is involved: the service has no credential
// dependency at all.
func TestOpenDirect(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.on(t)
	d := &device{}
	e.net.serve = d.serve
	tg := e.target(t, "switch.example.net")
	e.net.answers["switch.example.net"] = [][]netip.Addr{{netip.MustParseAddr(deviceIP)}}
	seq := e.seq(t)
	sess, err := e.s.Open(t.Context(), e.oper, e.ws, e.host, tg.ID, Size{Cols: 120, Rows: 40})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if sess.Path != PathDirect || sess.Dialed != deviceIP+":23" {
		t.Fatalf("session %+v", sess)
	}
	const secret = "hunter2-typed"
	if _, err := sess.Write([]byte(secret + "\r")); err != nil {
		t.Fatal(err)
	}
	readUntil(t, sess, secret+"\r")
	waitFor(t, "naws", func() bool { _, s := d.state(); return len(s) == 1 })
	if err := sess.Resize(Size{Cols: 200, Rows: 50}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "resize", func() bool { _, s := d.state(); return len(s) == 2 })
	got, sizes := d.state()
	if sizes[0] != [2]int{120, 40} || sizes[1] != [2]int{200, 50} {
		t.Fatalf("sizes %v", sizes)
	}
	if got != secret+"\r\x00" {
		t.Fatalf("device got %q", got)
	}
	if err := sess.Close(EndClientClosed); err != nil {
		t.Fatal(err)
	}
	_ = sess.Close(EndError)
	var acts []string
	evs := e.events(t, seq)
	for _, ev := range evs {
		acts = append(acts, ev.action+"/"+ev.result)
		if strings.Contains(ev.raw, "hunter2") {
			t.Fatalf("event holds typed input: %s", ev.raw)
		}
		if ev.details["session"] != sess.ID || ev.target != "telnet:"+tg.ID {
			t.Fatalf("event %s", ev.raw)
		}
	}
	if strings.Join(acts, ",") != "telnet.connect/success,telnet.session/success,telnet.session/success" {
		t.Fatalf("events %v", acts)
	}
	if evs[0].details["path"] != "direct" || evs[0].details["dialed"] != deviceIP+":23" {
		t.Fatalf("connect %s", evs[0].raw)
	}
	end := evs[2].details
	if end["phase"] != "end" || end["reason"] != "client_closed" || end["bytes_in"] != float64(len(secret)+1) ||
		end["bytes_out"].(float64) < float64(len(secret)+1) {
		t.Fatalf("end %s", evs[2].raw)
	}
	if strings.Contains(sess.String(), "switch") {
		t.Fatalf("formats with address: %v", sess)
	}
}

// The name is resolved once and only the checked address is dialed, so a
// rebinding name cannot swap it; a name resolving to a denied address or to
// the server's own is refused without a dial (T9.7 Decision 4).
func TestOpenResolution(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.on(t)
	e.net.serve = (&device{}).serve
	tg := e.target(t, "rebind.example.net")
	e.net.answers["rebind.example.net"] = [][]netip.Addr{{netip.MustParseAddr(deviceIP)}, {netip.MustParseAddr("127.0.0.1")}}
	sess, err := e.s.Open(t.Context(), e.oper, e.ws, e.host, tg.ID, Size{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatal(err)
	}
	_ = sess.Close(EndClientClosed)
	lookups, dials := e.net.state()
	if lookups != 1 || len(dials) != 1 || dials[0] != deviceIP+":23" {
		t.Fatalf("lookups %d, dials %v", lookups, dials)
	}
	for i, answer := range []string{"127.0.0.1", "169.254.169.254", own, "::ffff:127.0.0.1", "2001:db8::1"} {
		name := "bad" + string(rune('a'+i)) + ".example.net"
		tg := e.target(t, name)
		e.net.answers[name] = [][]netip.Addr{{netip.MustParseAddr(deviceIP), netip.MustParseAddr(answer)}}
		e.advance(refusalWindow)
		if _, err := e.s.Open(t.Context(), e.oper, e.ws, e.host, tg.ID, Size{}); !errors.Is(err, ErrDeniedAddress) {
			t.Errorf("%s: %v", answer, err)
		}
		if ev := e.last(t, ActionConnect, "failure"); ev.details["error"] != "denied_address" {
			t.Errorf("%s: event %s", answer, ev.raw)
		}
		_ = e.s.DeleteTarget(t.Context(), e.admin, e.ws, e.host, tg.ID)
	}
	if _, dials := e.net.state(); len(dials) != 1 {
		t.Fatalf("dialed a refused address: %v", dials)
	}
}

// Policy off, a sealed vault, no connect permission, another workspace's
// target and an unreachable device are refused and audited with a
// constant reason, once per user, target and reason a minute.
func TestOpenRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.on(t)
	tg := e.target(t, deviceIP)
	if err := e.s.SetPolicy(t.Context(), e.admin, e.ws, ModeOff); err != nil {
		t.Fatal(err)
	}
	open := func(actor, ws string) error {
		s, err := e.s.Open(t.Context(), actor, ws, e.host, tg.ID, Size{})
		if s != nil {
			_ = s.Close(EndClientClosed)
		}
		return err
	}
	seq := e.seq(t)
	if err := open(e.oper, e.ws); !errors.Is(err, ErrDisabled) {
		t.Fatalf("off: %v", err)
	}
	if err := open(e.oper, e.ws); !errors.Is(err, ErrDisabled) {
		t.Fatalf("off again: %v", err)
	}
	if evs := e.events(t, seq); len(evs) != 1 || evs[0].details["error"] != "telnet_disabled" {
		t.Fatalf("events %+v", evs)
	}
	e.advance(refusalWindow)
	if err := open(e.oper, e.ws); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
	if evs := e.events(t, seq); len(evs) != 2 {
		t.Fatalf("after the window: %d events", len(evs))
	}
	e.on(t)
	e.vault.sealed.Store(true)
	if err := open(e.oper, e.ws); !errors.Is(err, ErrSealed) {
		t.Fatalf("sealed: %v", err)
	}
	if ev := e.last(t, ActionConnect, "failure"); ev.details["error"] != "sealed" {
		t.Fatalf("sealed event %s", ev.raw)
	}
	e.vault.sealed.Store(false)
	if err := open(e.viewer, e.ws); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	outsider := e.member(t, e.ws2, rbac.RoleAdmin)
	if err := open(outsider, e.ws2); !errors.Is(err, ErrDisabled) {
		t.Fatalf("other workspace, off: %v", err)
	}
	if err := e.s.SetPolicy(t.Context(), outsider, e.ws2, ModeOn); err != nil {
		t.Fatal(err)
	}
	if err := open(outsider, e.ws2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other workspace's target: %v", err)
	}
	// Outcomes after a dial are always audited.
	seq = e.seq(t)
	for range 2 {
		if err := open(e.oper, e.ws); !errors.Is(err, ErrUnreachable) {
			t.Fatalf("unreachable: %v", err)
		}
	}
	if evs := e.events(t, seq); len(evs) != 2 || evs[1].details["error"] != "unreachable" {
		t.Fatalf("unreachable events %+v", evs)
	}
	// Made-up target IDs do not add refusals past the limit.
	seq = e.seq(t)
	for i := range 3 {
		if _, err := e.s.Open(t.Context(), e.viewer, e.ws, e.host, "made-up-"+string(rune('a'+i)), Size{}); err == nil {
			t.Fatal("viewer opened")
		}
	}
	if evs := e.events(t, seq); len(evs) != 0 {
		t.Fatalf("made-up IDs added %d events", len(evs))
	}
	if _, dials := e.net.state(); len(dials) != 2 {
		t.Fatalf("dials %v", dials)
	}
}

// With a resolved jump host the target is reached through
// sshx.DialThrough as the user, never dialed directly; its refusals are
// passed on (T9.7 Decision 4).
func TestOpenThroughJumpHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.on(t)
	e.net.serve = (&device{}).serve
	jump := e.mkHost(t, e.ws, "bastion")
	if err := e.inv.SetHostSettings(t.Context(), "actor", e.ws, e.host, org.Settings{JumpHost: &jump}); err != nil {
		t.Fatal(err)
	}
	tg := e.target(t, "console.internal")
	seq := e.seq(t)
	sess, err := e.s.Open(t.Context(), e.oper, e.ws, e.host, tg.ID, Size{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatal(err)
	}
	if sess.Path != PathJump || sess.Via != jump || sess.Connection != "conn-1" {
		t.Fatalf("session %+v", sess)
	}
	if r, err := e.s.Recheck(t.Context(), sess); r != "" || err != nil {
		t.Fatalf("recheck %q, %v", r, err)
	}
	revoked := error(sshx.ErrPinRevoked)
	e.ssh.recheck.Store(&revoked)
	if r, _ := e.s.Recheck(t.Context(), sess); r != EndPinRevoked {
		t.Fatalf("pin reset: %q", r)
	}
	e.ssh.recheck.Store(nil)
	// Another jump host, or none, is another path.
	other := e.mkHost(t, e.ws, "bastion-2")
	if err := e.inv.SetHostSettings(t.Context(), "actor", e.ws, e.host, org.Settings{JumpHost: &other}); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.s.Recheck(t.Context(), sess); r != EndTargetChanged {
		t.Fatalf("jump host changed: %q", r)
	}
	if err := sess.Close(EndClientClosed); err != nil {
		t.Fatal(err)
	}
	if err := e.inv.SetHostSettings(t.Context(), "actor", e.ws, e.host, org.Settings{JumpHost: &jump}); err != nil {
		t.Fatal(err)
	}
	if lookups, _ := e.net.state(); lookups != 0 {
		t.Fatalf("resolved a name on the jump path: %d", lookups)
	}
	// The tunnel is for the target's host, which the user needs connect on;
	// the jump host is transit (T10.1b2).
	if len(e.ssh.calls) != 1 || e.ssh.calls[0] != e.oper+"|"+e.ws+"|"+jump+"|console.internal:23" ||
		len(e.ssh.forHosts) != 1 || e.ssh.forHosts[0] != e.host {
		t.Fatalf("calls %v", e.ssh.calls)
	}
	evs := e.events(t, seq)
	if evs[0].details["path"] != "jump" || evs[0].details["via"] != jump || evs[0].details["connection"] != "conn-1" {
		t.Fatalf("connect %s", evs[0].raw)
	}
	e.ssh.err = sshx.ErrHostKeyUnconfirmed
	if _, err := e.s.Open(t.Context(), e.oper, e.ws, e.host, tg.ID, Size{}); !errors.Is(err, sshx.ErrHostKeyUnconfirmed) {
		t.Fatalf("unpinned jump host: %v", err)
	}
	if ev := e.last(t, ActionConnect, "failure"); ev.details["error"] != "jump_host_key_unconfirmed" {
		t.Fatalf("event %s", ev.raw)
	}
}

// A session without traffic either way ends after the idle limit, and
// Recheck ends one whose policy, access, vault or target changed.
func TestIdleAndRecheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.on(t)
	e.net.serve = (&device{}).serve
	tg := e.target(t, deviceIP)
	e.s.idle = 40 * time.Millisecond
	sess, err := e.s.Open(t.Context(), e.oper, e.ws, e.host, tg.ID, Size{})
	if err != nil {
		t.Fatal(err)
	}
	e.advance(time.Hour)
	waitFor(t, "idle end", func() bool { return sess.EndReason() == EndIdle })
	if _, err := sess.Read(make([]byte, 16)); err == nil {
		// The negotiation may still be buffered; the next read fails.
		if _, err := sess.Read(make([]byte, 16)); err == nil {
			t.Fatal("read after idle end")
		}
	}
	seq := e.seq(t)
	_ = sess.Close(EndClientClosed)
	if ev := e.events(t, seq); len(ev) != 1 || ev[0].details["reason"] != "idle" {
		t.Fatalf("end %+v", ev)
	}

	e.s.idle = time.Hour
	sess, err = e.s.Open(t.Context(), e.oper, e.ws, e.host, tg.ID, Size{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close(EndClientClosed) }()
	if r, err := e.s.Recheck(t.Context(), sess); r != "" || err != nil {
		t.Fatalf("recheck %q, %v", r, err)
	}
	e.vault.sealed.Store(true)
	if r, _ := e.s.Recheck(t.Context(), sess); r != EndSealed {
		t.Fatalf("sealed %q", r)
	}
	e.vault.sealed.Store(false)
	port := 2323
	if _, err := e.s.UpdateTarget(t.Context(), e.admin, e.ws, e.host, tg.ID, TargetUpdate{Port: &port}); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.s.Recheck(t.Context(), sess); r != EndTargetChanged {
		t.Fatalf("moved %q", r)
	}
	if err := e.s.SetPolicy(t.Context(), e.admin, e.ws, ModeOff); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.s.Recheck(t.Context(), sess); r != EndDisabled {
		t.Fatalf("off %q", r)
	}
	if err := e.rbac.SetMembership(t.Context(), "actor", e.oper, e.ws, rbac.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.s.Recheck(t.Context(), sess); r != EndAccessRevoked {
		t.Fatalf("revoked %q", r)
	}
}

// Addresses of Lumarack that are not interface addresses (Reserved: the
// configured listen and advertised addresses, trusted proxies, the
// container's gateway) are refused as targets and after resolution, mapped
// or not, and an error listing them refuses the check (T9.7 deferred L4).
func TestReservedAddresses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.on(t)
	e.net.serve = (&device{}).serve
	var fail atomic.Bool
	e.s.cfg.Reserved = func(context.Context) ([]netip.Prefix, error) {
		if fail.Load() {
			return nil, errors.New("boom")
		}
		return []netip.Prefix{netip.MustParsePrefix("203.0.113.0/28"), netip.MustParsePrefix("::ffff:198.18.0.5/128")}, nil
	}
	for _, addr := range []string{"203.0.113.1", "203.0.113.15", "198.18.0.5", "::ffff:203.0.113.2"} {
		if _, err := e.s.CreateTarget(t.Context(), e.admin, e.ws, e.host, addr, 0); !errors.Is(err, ErrDeniedAddress) &&
			!errors.Is(err, ErrInvalidAddress) {
			t.Errorf("create %s: %v", addr, err)
		}
	}
	ok := e.target(t, "203.0.113.16")
	if _, err := e.s.UpdateTarget(t.Context(), e.admin, e.ws, e.host, ok.ID, TargetUpdate{Address: new("203.0.113.3")}); !errors.Is(err, ErrDeniedAddress) {
		t.Errorf("update: %v", err)
	}
	tg := e.target(t, "lumarack.example.net")
	e.net.answers["lumarack.example.net"] = [][]netip.Addr{{netip.MustParseAddr("198.18.0.5")}}
	if _, err := e.s.Open(t.Context(), e.oper, e.ws, e.host, tg.ID, Size{}); !errors.Is(err, ErrDeniedAddress) {
		t.Errorf("open resolving to a reserved address: %v", err)
	}
	if _, dials := e.net.state(); len(dials) != 0 {
		t.Fatalf("dialed a reserved address: %v", dials)
	}
	fail.Store(true)
	if _, err := e.s.CreateTarget(t.Context(), e.admin, e.ws, e.host, deviceIP, 0); err == nil || Code(err) != "internal" {
		t.Errorf("create while Reserved fails: %v", err)
	}
	fail.Store(false)
	sess, err := e.s.Open(t.Context(), e.oper, e.ws, e.host, ok.ID, Size{})
	if err != nil {
		t.Fatalf("open an address outside every reserved prefix: %v", err)
	}
	_ = sess.Close(EndClientClosed)
}
