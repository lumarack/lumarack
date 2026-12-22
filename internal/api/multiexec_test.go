package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// gid is a valid group ID: 16 bytes of n, base64url.
func gid(n byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{n}, groupIDBytes))
}

// readText reads up to the next text message, skipping output.
func readText(t *testing.T, c *websocket.Conn) []byte {
	t.Helper()
	for {
		typ, b := read(t, c)
		if typ == websocket.MessageText {
			return b
		}
	}
}

// readOutput reads up to the next output message, skipping text.
func readOutput(t *testing.T, c *websocket.Conn) string {
	t.Helper()
	for {
		typ, b := read(t, c)
		if typ == websocket.MessageBinary {
			return string(b)
		}
	}
}

// joinGroup sends a join and returns the answer.
func joinGroup(t *testing.T, c *websocket.Conn, id, confirm string) groupMessage {
	t.Helper()
	m := map[string]any{"type": "group", "group": id}
	if confirm != "" {
		m["confirm"] = confirm
	}
	b, _ := json.Marshal(m)
	send(t, c, websocket.MessageText, string(b))
	return decodeInto[groupMessage](t, readText(t, c))
}

func (th terminalHarness) linesPath(ws string) string {
	return "/api/workspaces/" + ws + "/multiexec/lines"
}

type linesAnswer struct {
	Members []lineResult `json:"members"`
	Code    string       `json:"code"`
}

// sendLine posts a line and returns the status and answer.
func (th terminalHarness) sendLine(t *testing.T, cookie, ws, body string) (int, linesAnswer) {
	t.Helper()
	r := th.do(t, req{method: "POST", path: th.linesPath(ws), cookie: cookie, body: body})
	var a linesAnswer
	_ = json.Unmarshal(r.Body.Bytes(), &a)
	return r.Code, a
}

func lineBody(group, line string, more ...string) string {
	b := fmt.Sprintf(`{"group":%q,"line":%q`, group, line)
	for _, m := range more {
		b += "," + m
	}
	return b + "}"
}

// newSessionOf makes another app session for user.
func (th terminalHarness) newSessionOf(user string) string {
	fa := th.auth
	fa.mu.Lock()
	defer fa.mu.Unlock()
	tok, _ := fa.newSession(user, user == "root")
	return tok
}

// openAt opens a terminal on a host and endpoint of ws.
func (th terminalHarness) openAt(t *testing.T, cookie, ws, host, ep string) *websocket.Conn {
	t.Helper()
	o := th.opts(cookie)
	o.path = th.path(ws, host, ep)
	c, _, err := th.dial(t, o)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if typ, b := read(t, c); typ != websocket.MessageText || string(b) != `{"type":"connected"}` {
		t.Fatalf("first message %v %s", typ, b)
	}
	return c
}

// multiEvents returns the details of the ssh.multiexec events with phase.
func (th terminalHarness) multiEvents(t *testing.T, phase string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, e := range th.events(t, ActionMultiExec) {
		d := decodeInto[map[string]any](t, []byte(e.details))
		if d["phase"] == phase {
			d["result"] = e.result
			out = append(out, d)
		}
	}
	return out
}

// TestMultiExecAcceptance: two terminals join a group; a line reaches
// exactly them, once each, and is audited with its hash and text; a
// secret line is audited by length only; a member that leaves or ends no
// longer receives lines.
func TestMultiExecAcceptance(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	th.grantFleet(t)
	c1, c2, out := th.open(t, th.ops), th.open(t, th.ops), th.open(t, th.ops)
	g := gid(1)
	for _, c := range []*websocket.Conn{c1, c2} {
		if m := joinGroup(t, c, g, ""); m.State != "joined" || m.Group == nil || *m.Group != g || m.Live {
			t.Fatalf("join %+v", m)
		}
	}
	code, a := th.sendLine(t, th.ops, th.a.ID, lineBody(g, "LINE-7a1"))
	if code != http.StatusOK || len(a.Members) != 2 || a.Members[0].Result != lineSent || a.Members[1].Result != lineSent {
		t.Fatalf("line %d %+v", code, a)
	}
	for _, c := range []*websocket.Conn{c1, c2} {
		if o := readOutput(t, c); o != "echo: LINE-7a1\r\n" {
			t.Fatalf("member output %q", o)
		}
	}
	// The terminal outside the group got nothing before its own input.
	typeIn(t, out, "own\n")
	if o := readOutput(t, out); o != "echo: own\r\n" {
		t.Fatalf("outsider output %q", o)
	}

	evs := th.multiEvents(t, "line")
	if len(evs) != 1 || evs[0]["text"] != "LINE-7a1" || evs[0]["text_truncated"] != false ||
		len(evs[0]["sha256"].(string)) != 64 || evs[0]["secret"] != false || len(evs[0]["members"].([]any)) != 2 {
		t.Fatalf("line event %+v", evs)
	}
	if joins := th.multiEvents(t, "join"); len(joins) != 2 || joins[0]["connection"] == joins[1]["connection"] {
		t.Fatalf("join events %+v", joins)
	}

	const pw = "s3cret-Pw-91" // #nosec G101 -- a test value that must not reach the audit log
	if code, a = th.sendLine(t, th.ops, th.a.ID, lineBody(g, pw, `"secret":true`)); code != http.StatusOK || len(a.Members) != 2 {
		t.Fatalf("secret %d %+v", code, a)
	}
	evs = th.multiEvents(t, "line")
	if len(evs) != 2 || evs[1]["secret"] != true || evs[1]["length"] != float64(len(pw)) ||
		evs[1]["text"] != nil || evs[1]["sha256"] != nil {
		t.Fatalf("secret event %+v", evs[1])
	}
	for _, c := range []*websocket.Conn{c1, c2} {
		readOutput(t, c)
	}

	send(t, c2, websocket.MessageText, `{"type":"group","group":null}`)
	if m := decodeInto[groupMessage](t, readText(t, c2)); m.State != "left" || m.Reason != leaveUser {
		t.Fatalf("leave %+v", m)
	}
	if code, a = th.sendLine(t, th.ops, th.a.ID, lineBody(g, "after-leave")); code != http.StatusOK || len(a.Members) != 1 {
		t.Fatalf("after leave %d %+v", code, a)
	}
	typeIn(t, c1, "exit\n")
	closed(t, c1)
	waitUntil(t, "group gone", func() bool {
		code, _ := th.sendLine(t, th.ops, th.a.ID, lineBody(g, "after-exit"))
		return code == http.StatusNotFound
	})
	if leaves := th.multiEvents(t, "leave"); len(leaves) != 2 {
		t.Fatalf("leave events %+v", leaves)
	}
	typeIn(t, c2, "c2\n")
	if o := readOutput(t, c2); o != "echo: c2\r\n" {
		t.Fatalf("left member got %q", o)
	}

	var all strings.Builder
	for _, e := range th.events(t, ActionMultiExec, sshx.ActionSession, ActionAccessDenied) {
		all.WriteString(e.details)
	}
	if strings.Contains(all.String(), pw) || strings.Contains(th.logs.String(), pw) ||
		strings.Contains(th.logs.String(), "LINE-7a1") {
		t.Fatal("a secret line reached an event, or a line reached the log")
	}
}

// TestMultiExecPermission: without run_fleet a join is refused and
// audited, and the lines route answers 403; a revoked grant stops the
// route at once and removes the member at its next recheck.
func TestMultiExecPermission(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	c := th.open(t, th.ops)
	g := gid(2)
	if m := joinGroup(t, c, g, ""); m.State != "refused" || m.Code != "forbidden" {
		t.Fatalf("join without grant %+v", m)
	}
	if evs := th.multiEvents(t, "join"); len(evs) != 1 || evs[0]["result"] != "denied" || evs[0]["reason"] != "forbidden" {
		t.Fatalf("refusal event %+v", evs)
	}
	if code, _ := th.sendLine(t, th.ops, th.a.ID, lineBody(g, "x")); code != http.StatusForbidden {
		t.Fatalf("line without grant %d", code)
	}

	th.grantFleet(t)
	if m := joinGroup(t, c, g, ""); m.State != "joined" {
		t.Fatalf("join %+v", m)
	}
	no := false
	if err := th.rbac.SetMembershipFleet(t.Context(), "u-root", "u-ops", th.a.ID, rbac.RoleOperator, &no); err != nil {
		t.Fatal(err)
	}
	if code, _ := th.sendLine(t, th.ops, th.a.ID, lineBody(g, "after-revoke")); code != http.StatusForbidden {
		t.Fatalf("line after revoke %d", code)
	}
	if m := decodeInto[groupMessage](t, readText(t, c)); m.State != "left" || m.Reason != leaveRevoked {
		t.Fatalf("revoked member %+v", m)
	}
	// Live mode needs membership.
	send(t, c, websocket.MessageText, `{"type":"live","on":true}`)
	if m := decodeInto[liveMessage](t, readText(t, c)); m.On || m.Reason != "not_member" {
		t.Fatalf("live outside a group %+v", m)
	}
}

// TestMultiExecIsolation: a group holds only its own user's and app
// session's terminals: the same group ID in another session or of another
// user is another group, and a line reaches none of its terminals.
func TestMultiExecIsolation(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	th.grantFleet(t)
	other := th.newSessionOf("ops")
	g := gid(3)
	mine, otherSess, root := th.open(t, th.ops), th.open(t, other), th.open(t, th.root)
	for _, c := range []*websocket.Conn{mine, otherSess, root} {
		if m := joinGroup(t, c, g, ""); m.State != "joined" {
			t.Fatalf("join %+v", m)
		}
	}
	code, a := th.sendLine(t, th.ops, th.a.ID, lineBody(g, "only-mine"))
	if code != http.StatusOK || len(a.Members) != 1 {
		t.Fatalf("line %d %+v", code, a)
	}
	if o := readOutput(t, mine); o != "echo: only-mine\r\n" {
		t.Fatalf("member output %q", o)
	}
	for _, c := range []*websocket.Conn{otherSess, root} {
		typeIn(t, c, "own\n")
		if o := readOutput(t, c); o != "echo: own\r\n" {
			t.Fatalf("another session's or user's terminal got %q", o)
		}
	}
	// The group is not found in another workspace's route.
	if err := th.rbac.SetMembership(t.Context(), "u-root", "u-ops", th.b.ID, rbac.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if code, a := th.sendLine(t, th.ops, th.b.ID, lineBody(g, "x")); code != http.StatusNotFound || a.Code != "no_group" {
		t.Fatalf("other workspace %d %+v", code, a)
	}
}

// hostIn makes a host with a confirmed SSH endpoint and a root profile in
// ws, as the harness does in workspace A.
func (th terminalHarness) hostIn(t *testing.T, ws, name string) (inventory.Host, inventory.Endpoint) {
	t.Helper()
	h, err := th.inv.CreateHost(t.Context(), "u-root", ws, inventory.NewHost{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	ep, err := th.inv.CreateEndpoint(t.Context(), "u-root", ws, h.ID, inventory.NewEndpoint{Kind: "ssh", Address: "198.51.100.11"})
	if err != nil {
		t.Fatal(err)
	}
	p := th.mkProfile(t, th.root, ws, `{"name":"root-`+name+`","kind":"ssh","username":"root","secret":"right-pw"}`)
	if err := th.inv.SetHostSettings(t.Context(), "u-root", ws, h.ID, org.Settings{SSHCredentialProfile: &p.ID}); err != nil {
		t.Fatal(err)
	}
	res, _ := th.ssh.ScanHostKey(t.Context(), "u-root", ws, h.ID, ep.ID)
	if err := th.ssh.ConfirmHostKey(t.Context(), "u-root", ws, h.ID, ep.ID, res.Fingerprint); err != nil {
		t.Fatal(err)
	}
	return h, ep
}

// TestMultiExecWorkspaceAndProd: a group holds one workspace's terminals;
// a prod terminal joins only with the typed confirmation; a member whose
// host becomes prod after joining without one is removed.
func TestMultiExecWorkspaceAndProd(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	if err := th.rbac.SetMembership(t.Context(), "u-root", "u-root", th.b.ID, rbac.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	hb, eb := th.hostIn(t, th.b.ID, "web-b")
	g := gid(4)
	inA := th.open(t, th.root)
	inB := th.openAt(t, th.root, th.b.ID, hb.ID, eb.ID)
	if m := joinGroup(t, inA, g, ""); m.State != "joined" {
		t.Fatalf("join A %+v", m)
	}
	if m := joinGroup(t, inB, g, ""); m.State != "refused" || m.Code != "workspace" {
		t.Fatalf("join B %+v", m)
	}

	hp, ep := th.hostIn(t, th.a.ID, "db-prod")
	prod := "prod"
	own, _, err := th.inv.HostSettings(t.Context(), th.a.ID, hp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := th.inv.SetHostSettings(t.Context(), "u-root", th.a.ID, hp.ID,
		org.Settings{Environment: &prod, SSHCredentialProfile: own.SSHCredentialProfile}); err != nil {
		t.Fatal(err)
	}
	p := th.openAt(t, th.root, th.a.ID, hp.ID, ep.ID)
	if m := joinGroup(t, p, g, ""); m.State != "refused" || m.Code != "confirm_prod" {
		t.Fatalf("prod without confirmation %+v", m)
	}
	if m := joinGroup(t, p, g, "PROD"); m.State != "refused" || m.Code != "invalid" {
		t.Fatalf("wrong confirmation %+v", m)
	}
	if m := joinGroup(t, p, g, "prod"); m.State != "joined" {
		t.Fatalf("prod confirmed %+v", m)
	}
	if evs := th.multiEvents(t, "join"); evs[len(evs)-1]["confirmed_prod"] != true || evs[len(evs)-1]["prod"] != true {
		t.Fatalf("prod join event %+v", evs[len(evs)-1])
	}

	// db-01 joined without a confirmation and becomes prod.
	if err := th.inv.SetHostSettings(t.Context(), "u-root", th.a.ID, th.host.ID,
		org.Settings{Environment: &prod, SSHCredentialProfile: th.profileOf(t)}); err != nil {
		t.Fatal(err)
	}
	if m := decodeInto[groupMessage](t, readText(t, inA)); m.State != "left" || m.Reason != leaveEnvironment {
		t.Fatalf("became prod %+v", m)
	}
	if code, a := th.sendLine(t, th.root, th.a.ID, lineBody(g, "to-prod")); code != http.StatusOK ||
		len(a.Members) != 1 || a.Members[0].HostID != hp.ID {
		t.Fatalf("line %d %+v", code, a)
	}
}

// TestMultiExecLimits: four groups per user, 60 lines a minute per group
// and 120 per user, line bounds, and the destructive confirmation.
func TestMultiExecLimits(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	th.grantFleet(t)
	for i := range 5 {
		c := th.open(t, th.ops)
		m := joinGroup(t, c, gid(byte(10+i)), "")
		if i < maxGroupsPerUser && m.State != "joined" {
			t.Fatalf("group %d: %+v", i, m)
		}
		if i == maxGroupsPerUser && (m.State != "refused" || m.Code != "groups") {
			t.Fatalf("fifth group %+v", m)
		}
		drain(c)
	}
	g := gid(10)
	for _, bad := range []string{
		lineBody(g, ""), lineBody(g, "a\nb"), lineBody(g, "a\rb"), lineBody(g, "a\x00b"),
		lineBody(g, strings.Repeat("x", maxLineBytes+1)), lineBody("short", "x"),
		lineBody(g, "-rf /data\x01rm "), lineBody(g, "ls\x0fid"), lineBody(g, "\x1b[H"), lineBody(g, "a\x7f"), lineBody(g, "a\u0085"), `{"group":"` + g + `","line":"x","extra":1}`,
	} {
		if code, _ := th.sendLine(t, th.ops, th.a.ID, bad); code != http.StatusBadRequest {
			t.Fatalf("%.40q: %d", bad, code)
		}
	}
	if code, a := th.sendLine(t, th.ops, th.a.ID, lineBody(g, "sudo reboot")); code != http.StatusPreconditionRequired ||
		a.Code != "confirm_destructive" {
		t.Fatalf("destructive %d %+v", code, a)
	}
	if code, _ := th.sendLine(t, th.ops, th.a.ID, lineBody(g, "sudo reboot", `"confirmDestructive":true`)); code != http.StatusOK {
		t.Fatalf("destructive confirmed %d", code)
	}
	evs := th.multiEvents(t, "line")
	if last := evs[len(evs)-1]; last["result"] != "success" || last["confirmed_destructive"] != true {
		t.Fatalf("destructive event %+v", last)
	}
	for i := 1; i < linesPerGroup; i++ {
		if code, _ := th.sendLine(t, th.ops, th.a.ID, lineBody(g, "l")); code != http.StatusOK {
			t.Fatalf("line %d: %d", i, code)
		}
	}
	if code, _ := th.sendLine(t, th.ops, th.a.ID, lineBody(g, "l")); code != http.StatusTooManyRequests {
		t.Fatalf("61st line %d", code)
	}
	for i := 0; i < linesPerUser-linesPerGroup; i++ {
		if code, _ := th.sendLine(t, th.ops, th.a.ID, lineBody(gid(11), "l")); code != http.StatusOK {
			t.Fatalf("second group line %d: %d", i, code)
		}
	}
	if code, _ := th.sendLine(t, th.ops, th.a.ID, lineBody(gid(12), "l")); code != http.StatusTooManyRequests {
		t.Fatalf("121st line of the user %d", code)
	}
}

// TestMultiExecMirror: mirror frames reach a terminal only while it is in
// a group with live mode on; elsewhere they are dropped and counted. Live
// mode is audited with byte counts, never keystroke text. An untagged
// frame closes the socket.
func TestMultiExecMirror(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	th.grantFleet(t)
	c1, c2, out := th.open(t, th.ops), th.open(t, th.ops), th.open(t, th.ops)
	g := gid(5)
	joinGroup(t, c1, g, "")
	joinGroup(t, c2, g, "")
	const keys = "MIRROR-k3y\n"
	send(t, c2, websocket.MessageBinary, "\x01"+keys) // live is off
	typeIn(t, c2, "typed\n")
	if o := readOutput(t, c2); o != "echo: typed\r\n" {
		t.Fatalf("mirror with live off reached the shell: %q", o)
	}
	send(t, c1, websocket.MessageText, `{"type":"live","on":true}`)
	for _, c := range []*websocket.Conn{c1, c2} {
		if m := decodeInto[liveMessage](t, readText(t, c)); !m.On || m.Group != g {
			t.Fatalf("live on %+v", m)
		}
	}
	send(t, c2, websocket.MessageBinary, "\x01"+keys)
	if o := readOutput(t, c2); o != "echo: MIRROR-k3y\r\n" {
		t.Fatalf("mirror with live on %q", o)
	}
	send(t, out, websocket.MessageBinary, "\x01"+keys) // not a member
	typeIn(t, out, "own\n")
	if o := readOutput(t, out); o != "echo: own\r\n" {
		t.Fatalf("mirror to a non-member reached the shell: %q", o)
	}
	send(t, c1, websocket.MessageText, `{"type":"live","on":false}`)
	for _, c := range []*websocket.Conn{c1, c2} {
		if m := decodeInto[liveMessage](t, readText(t, c)); m.On {
			t.Fatalf("live off %+v", m)
		}
	}
	on, off := th.multiEvents(t, "live_on"), th.multiEvents(t, "live_off")
	if len(on) != 1 || len(off) != 1 || off[0]["reason"] != "user" {
		t.Fatalf("live events %+v %+v", on, off)
	}
	ms := off[0]["members"].([]any)
	if len(ms) != 2 || ms[0].(map[string]any)["mirrored_bytes"] != float64(0) ||
		ms[1].(map[string]any)["mirrored_bytes"] != float64(len(keys)) {
		t.Fatalf("live_off members %+v", ms)
	}

	for _, bad := range []string{"", "\x02x", "plain\n"} {
		c := th.open(t, th.ops)
		send(t, c, websocket.MessageBinary, bad)
		if code, _ := closed(t, c); code != websocket.StatusPolicyViolation {
			t.Fatalf("frame %q: close %d", bad, code)
		}
	}
	for _, c := range []*websocket.Conn{c1, c2, out} {
		typeIn(t, c, "exit\n")
		closed(t, c)
	}
	// The log buffer is read only once every terminal (six) wrote its end
	// event: each logs before its end event, and nothing writes after.
	waitUntil(t, "every terminal ended", func() bool {
		n := 0
		for _, e := range th.events(t, sshx.ActionSession) {
			if strings.Contains(e.details, `"phase":"end"`) {
				n++
			}
		}
		return n == 6
	})
	if !strings.Contains(th.logs.String(), "mirror frames dropped") {
		t.Fatal("the dropped mirror frames were not logged")
	}
	var all strings.Builder
	for _, e := range th.events(t, ActionMultiExec, sshx.ActionSession) {
		all.WriteString(e.details)
	}
	if strings.Contains(all.String(), "MIRROR") || strings.Contains(th.logs.String(), "MIRROR") {
		t.Fatal("keystroke text reached an event or the log")
	}
}

// TestMultiExecLiveIdle: live mode turns itself off after ten minutes
// without mirrored input, at a member's recheck.
func TestMultiExecLiveIdle(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	mx := newMultiExec(discardLogger(), func() time.Time { return now })
	mx.authz, mx.hosts = allowAll{}, devHosts{}
	ht := &heldTerminal{term: &sshx.Terminal{Connection: "c-1", HostID: "h-1"}, user: "u-1", ws: "w-1", host: "h-1",
		live: liveSession{key: "s-1"}, ctx: t.Context(), ending: make(chan struct{})}
	key := groupKey{user: "u-1", session: "s-1", id: gid(6)}
	g := &multiGroup{key: key, ws: "w-1", members: []*groupMember{{t: ht}}}
	mx.reg.groups[key], mx.reg.byTerm[ht], mx.reg.perUser["u-1"] = g, g, 1
	mx.switchLive(t.Context(), key, true, "user")
	if !mx.mirror(ht, 3) {
		t.Fatal("mirror refused while live")
	}
	now = now.Add(liveIdle - time.Second)
	mx.recheck(t.Context(), ht)
	if !g.live {
		t.Fatal("live ended early")
	}
	now = now.Add(time.Second)
	mx.recheck(t.Context(), ht)
	if g.live || mx.mirror(ht, 1) {
		t.Fatal("live still on after ten idle minutes")
	}
}

type allowAll struct{}

func (allowAll) Authorize(context.Context, string, rbac.Permission, string) error { return nil }

type devHosts struct{}

func (devHosts) Host(context.Context, string, string) (inventory.HostView, []inventory.Endpoint, error) {
	dev := "dev"
	return inventory.HostView{Environment: org.Resolved[string]{Value: &dev}}, nil, nil
}

// TestMultiExecEventSizes: the largest line, live and join events fit
// under the audit log's 4 KiB details limit (T9.4 Decision 2).
func TestMultiExecEventSizes(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	log := audit.New(th.db.DB)
	conn := strings.Repeat("c", 64)
	results := make([]lineResult, maxGroupMembers)
	snaps := make([]memberSnap, maxGroupMembers)
	for i := range results {
		results[i] = lineResult{Connection: conn, HostID: strings.Repeat("h", 64), Result: lineStalled}
		snaps[i] = memberSnap{connection: conn, mirrored: 1 << 62}
	}
	for _, line := range []string{
		strings.Repeat("x", maxLineBytes), strings.Repeat("<", maxLineBytes), strings.Repeat("\x1b", maxLineBytes),
		strings.Repeat(" ", maxLineBytes/3), strings.Repeat("𝕏", maxLineBytes/4), strings.Repeat(`"`, maxLineBytes),
	} {
		d := lineDetails(results, line, false, true)
		d["group"] = gid(7)
		// A line sent from a macro also names it (T9.5).
		d["macro"], d["macro_revision"] = "01a26be1-5cd9-75fa-975b-880fd7d5fc6b", 1<<31-1
		if err := log.Append(t.Context(), audit.Event{UserID: strings.Repeat("u", 64), WorkspaceID: th.a.ID,
			Target: "multiexec:" + gid(7), Action: ActionMultiExec, Result: "success", Details: d}); err != nil {
			t.Fatalf("line %.8q: %v", line, err)
		}
		if head := d["text"].(string); len(head) > lineHeadBytes || d["text_truncated"] != true {
			t.Fatalf("head %d bytes", len(head))
		}
	}
	for _, phase := range []string{"live_on", "live_off"} {
		d := liveDetails(phase, "empty", snaps)
		d["group"] = gid(7)
		if err := log.Append(t.Context(), audit.Event{UserID: "u", WorkspaceID: th.a.ID, Target: "multiexec:" + gid(7),
			Action: ActionMultiExec, Result: "success", Details: d}); err != nil {
			t.Fatalf("%s: %v", phase, err)
		}
	}
}

// TestMultiExecReviewBounds: live mode switches are rate limited; a member
// with a line still in flight is stalled at once instead of queuing one;
// a line whose member left before its write is dropped (security review
// M1, M2).
func TestMultiExecReviewBounds(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	mx := newMultiExec(discardLogger(), func() time.Time { return now })
	mx.authz, mx.hosts = allowAll{}, devHosts{}
	ht := &heldTerminal{term: &sshx.Terminal{Connection: "c-1", HostID: "h-1"}, user: "u-1", ws: "w-1", host: "h-1",
		live: liveSession{key: "s-1"}, ctx: t.Context(), ending: make(chan struct{})}
	key := groupKey{user: "u-1", session: "s-1", id: gid(8)}
	g := &multiGroup{key: key, ws: "w-1", members: []*groupMember{{t: ht, prodConfirmed: true}}}
	mx.reg.groups[key], mx.reg.byTerm[ht], mx.reg.perUser["u-1"] = g, g, 1
	for i := range liveTogglesPerUser {
		mx.setLive(t.Context(), ht, i%2 == 0, "user")
	}
	if g.live {
		t.Fatal("an even number of switches left live on")
	}
	mx.setLive(t.Context(), ht, true, "user")
	if g.live {
		t.Fatal("a switch past the limit turned live on")
	}

	snap := memberSnap{t: ht, connection: "c-1", host: "h-1", prodConfirmed: true}
	ht.lineBusy.Store(true)
	if r := mx.deliverOne(t.Context(), key, snap, []byte("x\r")); r != lineStalled {
		t.Fatalf("busy member: %s", r)
	}
	ht.lineBusy.Store(false)
	mx.leave(t.Context(), ht, leaveUser)
	// The terminal has no shell: a write would panic, so none may happen.
	if r := mx.deliverOne(t.Context(), key, snap, []byte("x\r")); r != lineRefused {
		t.Fatalf("member gone before the write: %s", r)
	}
	if mx.reg.perUser["u-1"] != 0 || len(mx.reg.groups) != 0 {
		t.Fatal("the empty group was kept")
	}
}

// A line to a member whose shell just ended is reported "ended", and input
// meeting an ended shell leaves the reason it ended with.
func TestMultiExecLineToEndedShell(t *testing.T) {
	t.Parallel()
	gone := make(chan struct{})
	close(gone)
	got := (&multiExec{}).deliverOne(t.Context(), groupKey{}, memberSnap{t: &heldTerminal{ending: gone}}, []byte("x\n"))
	if got != lineEnded {
		t.Fatalf("a line to an ended shell: %q", got)
	}

	th := newTerminalHarness(t)
	th.grantFleet(t)
	c := th.open(t, th.ops)
	g := gid(9)
	joinGroup(t, c, g, "")
	typeIn(t, c, "exit\n")
	// Lines race the end; none may change why the session ended.
	for range 20 {
		th.sendLine(t, th.ops, th.a.ID, lineBody(g, "late"))
	}
	closed(t, c)
	var end []eventRow
	waitUntil(t, "the end event", func() bool {
		end = end[:0]
		for _, e := range th.events(t, sshx.ActionSession) {
			if strings.Contains(e.details, `"phase":"end"`) {
				end = append(end, e)
			}
		}
		return len(end) == 1
	})
	if !strings.Contains(end[0].details, `"reason":"`+string(sshx.EndRemoteExit)+`"`) {
		t.Fatalf("end event %s", end[0].details)
	}
}
