package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/recording"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// attachOpts are the options of a window taking over a terminal with the
// reattach ticket v.
func (th terminalHarness) attachOpts(cookie, v string) dialOpts {
	o := th.opts(cookie)
	o.path = strings.TrimSuffix(th.path(th.a.ID, th.host.ID, th.ep.ID), "?cols=80&rows=24") + "/attach"
	o.protocols = append(o.protocols, reattachProtocol+v)
	return o
}

// detachTerm sends the detach message on c and returns the ticket.
func detachTerm(t *testing.T, c *websocket.Conn) string {
	t.Helper()
	send(t, c, websocket.MessageText, `{"type":"detach"}`)
	typ, b := read(t, c)
	m := decodeInto[detachedMessage](t, b)
	if typ != websocket.MessageText || m.Type != "detached" || len(m.Ticket) != 43 {
		t.Fatalf("detached message %v %s", typ, b)
	}
	return m.Ticket
}

// attach dials the attach route and waits for the connected message.
func (th terminalHarness) attach(t *testing.T, cookie, v string) *websocket.Conn {
	t.Helper()
	c, _, err := th.dial(t, th.attachOpts(cookie, v))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if typ, b := read(t, c); typ != websocket.MessageText || string(b) != `{"type":"connected"}` {
		t.Fatalf("first message %v %s", typ, b)
	}
	return c
}

func echo(t *testing.T, c *websocket.Conn, marker string) {
	t.Helper()
	typeIn(t, c, marker+"\n")
	if typ, b := read(t, c); typ != websocket.MessageBinary || string(b) != "echo: "+marker+"\r\n" {
		t.Fatalf("echo %v %q", typ, b)
	}
}

// phases returns the phases of the ssh.session events, checking that they
// all carry the connection of the one ssh.connect event.
func (th terminalHarness) phases(t *testing.T) []string {
	t.Helper()
	conns := th.events(t, sshx.ActionConnect)
	if len(conns) != 1 {
		t.Fatalf("%d ssh.connect events", len(conns))
	}
	conn := decodeInto[map[string]any](t, []byte(conns[0].details))["connection"]
	var out []string
	for _, e := range th.events(t, sshx.ActionSession) {
		d := decodeInto[map[string]any](t, []byte(e.details))
		if d["connection"] != conn || conn == nil {
			t.Fatalf("event %s, connection %v", e.details, conn)
		}
		p := d["phase"].(string)
		if e.result != "success" {
			p += "!" + d["error"].(string)
		}
		out = append(out, p)
	}
	return out
}

// TestTerminalMove: a window detaches its terminal, another attaches it
// with the ticket, and the shell goes on: one SSH connection, one login,
// the old socket closed with closeMoved, and detach and attach events with
// the terminal's connection (T9.2a).
func TestTerminalMove(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	c1 := th.open(t, th.ops)
	echo(t, c1, "before")
	v := detachTerm(t, c1)
	c2 := th.attach(t, th.ops, v)
	if code, reason := closed(t, c1); code != closeMoved || reason != closeMovedReason {
		t.Fatalf("old socket close %d %q", code, reason)
	}
	send(t, c2, websocket.MessageText, `{"type":"resize","cols":100,"rows":30}`)
	echo(t, c2, "after")
	if conns, _ := th.shell.state(); conns != 1 {
		t.Fatalf("%d SSH connections", conns)
	}
	// It moves again, and back.
	v = detachTerm(t, c2)
	c3 := th.attach(t, th.ops, v)
	echo(t, c3, "again")
	typeIn(t, c3, "exit\n")
	if code, reason := closed(t, c3); code != websocket.StatusNormalClosure || reason != "remote_exit" {
		t.Fatalf("close %d %q", code, reason)
	}
	waitUntil(t, "end event", func() bool { return len(th.events(t, sshx.ActionSession)) == 6 })
	if got := strings.Join(th.phases(t), ","); got != "start,detach,attach,detach,attach,end" {
		t.Fatalf("phases %s", got)
	}
	for _, e := range th.events(t, sshx.ActionSession, sshx.ActionConnect) {
		if strings.Contains(e.details, v) {
			t.Fatal("a ticket reached an event")
		}
	}
	if strings.Contains(th.logs.String(), v) {
		t.Fatal("a ticket reached the log")
	}
}

// Every attach that is not the same user and session, with an unused
// ticket for this route's workspace, host and endpoint, offered as a
// subprotocol, is refused with one code; the refusal uses the ticket up,
// and the terminal ends when nobody attached it in time.
func TestTerminalAttachRefused(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts func(*testing.T, terminalHarness, string) dialOpts
	}{
		{"another user", func(_ *testing.T, th terminalHarness, v string) dialOpts { return th.attachOpts(th.root, v) }},
		{"another session", func(_ *testing.T, th terminalHarness, v string) dialOpts {
			th.auth.mu.Lock()
			tok, _ := th.auth.newSession("ops", false)
			th.auth.mu.Unlock()
			return th.attachOpts(tok, v)
		}},
		{"query string", func(_ *testing.T, th terminalHarness, v string) dialOpts {
			o := th.attachOpts(th.ops, v)
			o.path += "?ticket=" + v
			o.protocols = o.protocols[:2]
			return o
		}},
		{"query string and subprotocol", func(_ *testing.T, th terminalHarness, v string) dialOpts {
			o := th.attachOpts(th.ops, v)
			o.path += "?ticket=" + v
			return o
		}},
		{"two tickets", func(_ *testing.T, th terminalHarness, v string) dialOpts {
			o := th.attachOpts(th.ops, v)
			o.protocols = append(o.protocols, reattachProtocol+strings.Repeat("B", len(v)))
			return o
		}},
		{"no ticket", func(_ *testing.T, th terminalHarness, v string) dialOpts {
			o := th.attachOpts(th.ops, v)
			o.protocols = o.protocols[:2]
			return o
		}},
		{"another endpoint", func(t *testing.T, th terminalHarness, v string) dialOpts {
			ep, err := th.inv.CreateEndpoint(t.Context(), "u-root", th.a.ID, th.host.ID,
				inventory.NewEndpoint{Kind: "ssh", Address: "198.51.100.11"})
			if err != nil {
				t.Fatal(err)
			}
			o := th.attachOpts(th.ops, v)
			o.path = strings.Replace(o.path, th.ep.ID, ep.ID, 1)
			return o
		}},
		{"another host", func(t *testing.T, th terminalHarness, v string) dialOpts {
			h, err := th.inv.CreateHost(t.Context(), "u-root", th.a.ID, inventory.NewHost{Name: "db-02"})
			if err != nil {
				t.Fatal(err)
			}
			o := th.attachOpts(th.ops, v)
			o.path = strings.Replace(o.path, th.host.ID, h.ID, 1)
			return o
		}},
		{"another workspace", func(t *testing.T, th terminalHarness, v string) dialOpts {
			if err := th.rbac.SetMembership(t.Context(), "u-root", "u-ops", th.b.ID, rbac.RoleOperator); err != nil {
				t.Fatal(err)
			}
			o := th.attachOpts(th.ops, v)
			o.path = strings.Replace(o.path, th.a.ID, th.b.ID, 1)
			return o
		}},
		{"forged ticket", func(_ *testing.T, th terminalHarness, v string) dialOpts {
			return th.attachOpts(th.ops, strings.Repeat("A", len(v)))
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// The refused attach must land before the detached terminal
			// expires, on the slowest machine too: the test ends the window.
			over := make(chan struct{})
			th := newTerminalHarnessWith(t, func(c *Config) { c.terminalAttachTimeout, c.terminalAttachOver = time.Hour, over })
			c1 := th.open(t, th.ops)
			v := detachTerm(t, c1)
			c, _, err := th.dial(t, tc.opts(t, th, v))
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			if e := refused(t, c); e.Code != "attach_refused" || e.Message != msgAttachRefused {
				t.Fatalf("refusal %+v", e)
			}
			if tc.name != "forged ticket" && tc.name != "no ticket" && tc.name != "query string" {
				// The refusal used the ticket up.
				c, _, err = th.dial(t, th.attachOpts(th.ops, v))
				if err != nil {
					t.Fatalf("dial: %v", err)
				}
				refused(t, c)
			}
			close(over)
			// The old socket gets the end reason; the chain closes.
			if code, reason := closed(t, c1); code != websocket.StatusNormalClosure || reason != "detach_expired" {
				t.Fatalf("close %d %q", code, reason)
			}
			waitUntil(t, "chain closed", func() bool { _, open := th.shell.state(); return open == 0 })
			// A valid ticket from the wrong user, session or route is
			// audited on the terminal; a ticket that is not valid cannot
			// name one.
			want := "start,detach,end"
			switch tc.name {
			case "another user", "another session", "another endpoint", "another host", "another workspace":
				want = "start,detach,attach!ticket_mismatch,end"
			}
			n := strings.Count(want, ",") + 1
			waitUntil(t, "end event", func() bool { return len(th.events(t, sshx.ActionSession)) == n })
			if got := strings.Join(th.phases(t), ","); got != want {
				t.Fatalf("phases %s, want %s", got, want)
			}
			if evs := th.events(t, sshx.ActionSession); !strings.Contains(evs[n-1].details, `"reason":"detach_expired"`) {
				t.Fatalf("end %s", evs[n-1].details)
			}
		})
	}
}

// A ticket works once: the second attach with it is refused, and the
// terminal stays with the first.
func TestTerminalAttachOnce(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	c1 := th.open(t, th.ops)
	v := detachTerm(t, c1)
	c2 := th.attach(t, th.ops, v)
	c3, _, err := th.dial(t, th.attachOpts(th.ops, v))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	refused(t, c3)
	echo(t, c2, "still-here")
}

// Logout, a revoked session and shutdown end a detached terminal at once,
// under the app session that opened it.
func TestTerminalDetachedEnds(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, reason string
		end          func(*testing.T, terminalHarness)
	}{
		{"logout", "session_ended", func(t *testing.T, th terminalHarness) {
			if rec := th.do(t, req{method: "POST", path: "/api/logout", cookie: th.ops}); rec.Code != http.StatusNoContent {
				t.Fatalf("logout: %d %s", rec.Code, rec.Body)
			}
		}},
		{"session revoked", "session_ended", func(t *testing.T, th terminalHarness) {
			if err := th.auth.Revoke(t.Context(), th.ops); err != nil {
				t.Fatal(err)
			}
		}},
		{"vault sealed", "sealed", func(_ *testing.T, th terminalHarness) { th.vault.Seal() }},
		{"membership removed", "access_revoked", func(t *testing.T, th terminalHarness) {
			if err := th.rbac.RemoveMembership(t.Context(), "u-root", "u-ops", th.a.ID); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			th := newTerminalHarness(t) // the 30 s attach deadline never fires here
			c1 := th.open(t, th.ops)
			v := detachTerm(t, c1)
			_ = c1.CloseNow() // the window closed; the terminal waits
			tc.end(t, th)
			waitUntil(t, "chain closed", func() bool { _, open := th.shell.state(); return open == 0 })
			waitUntil(t, "end event", func() bool {
				evs := th.events(t, sshx.ActionSession)
				return len(evs) == 3 && strings.Contains(evs[2].details, `"reason":"`+tc.reason+`"`)
			})
			if tc.name == "vault sealed" || tc.name == "membership removed" {
				return
			}
			// The ticket is gone with the terminal.
			th.auth.mu.Lock()
			tok, _ := th.auth.newSession("ops", false)
			th.auth.mu.Unlock()
			c, _, err := th.dial(t, th.attachOpts(tok, v))
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			refused(t, c)
		})
	}
}

// After a detach, anything the old socket sends closes it and never reaches
// the shell; the terminal stays detached for its next window.
func TestTerminalDetachedInput(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	c1 := th.open(t, th.ops)
	v := detachTerm(t, c1)
	typeIn(t, c1, "LATE-INPUT\n")
	if code, _ := closed(t, c1); code != websocket.StatusPolicyViolation {
		t.Fatalf("close %d", code)
	}
	c2 := th.attach(t, th.ops, v)
	echo(t, c2, "next")
	for _, line := range th.shell.ran() {
		if strings.Contains(line, "LATE-INPUT") {
			t.Fatal("input after the detach reached the shell")
		}
	}
}

// The recording runs on across a move: one recording with the output of
// both windows and the new window's resize (T8.D3).
func TestTerminalMoveRecorded(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	th.setRecording(t, "all")
	c1, _, err := th.dial(t, th.opts(th.ops))
	if err != nil {
		t.Fatal(err)
	}
	if _, b := read(t, c1); string(b) != `{"type":"connected","recording":true}` {
		t.Fatalf("first message %s", b)
	}
	echo(t, c1, "first-window")
	v := detachTerm(t, c1)
	c2, _, err := th.dial(t, th.attachOpts(th.ops, v))
	if err != nil {
		t.Fatal(err)
	}
	if _, b := read(t, c2); string(b) != `{"type":"connected","recording":true}` {
		t.Fatalf("first message %s", b)
	}
	send(t, c2, websocket.MessageText, `{"type":"resize","cols":120,"rows":33}`)
	echo(t, c2, "second-window")
	typeIn(t, c2, "exit\n")
	closed(t, c2)
	waitUntil(t, "recording end", func() bool { return len(th.events(t, recording.ActionRecording)) == 2 })
	list := th.do(t, req{method: "GET", path: "/api/workspaces/" + th.a.ID + "/recordings", cookie: th.ops})
	recs := decodeInto[[]recordingJSON](t, list.Body.Bytes())
	if len(recs) != 1 || recs[0].Status != "complete" {
		t.Fatalf("recordings %s", list.Body)
	}
	r := th.do(t, req{method: "GET", path: th.castPath(recs[0].ID), cookie: th.ops, header: sameOrigin()})
	body := r.Body.String()
	if !strings.Contains(body, "echo: first-window") || !strings.Contains(body, "echo: second-window") ||
		!strings.Contains(body, `"r", "120x33"`) {
		t.Fatalf("cast %q", body)
	}
}

// The ticket store: single use, bound, expiring, one per terminal.
func TestReattachTickets(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	st := newReattachTickets(func() time.Time { return now })
	a, b := &heldTerminal{}, &heldTerminal{}
	tk := reattachTicket{user: "u", session: "s", ws: "w", host: "h", ep: "e", held: a}
	v := st.issue(tk)
	if got, ok := st.redeem(v); !ok || got.held != a || !got.matches("u", "s", "w", "h", "e") {
		t.Fatal("a fresh ticket was refused")
	}
	if _, ok := st.redeem(v); ok {
		t.Fatal("a ticket worked twice")
	}
	for _, m := range [][5]string{{"x", "s", "w", "h", "e"}, {"u", "x", "w", "h", "e"}, {"u", "s", "x", "h", "e"},
		{"u", "s", "w", "x", "e"}, {"u", "s", "w", "h", "x"}} {
		if tk.matches(m[0], m[1], m[2], m[3], m[4]) {
			t.Fatalf("matches %v", m)
		}
	}
	v = st.issue(tk)
	now = now.Add(reattachTicketTTL)
	if _, ok := st.redeem(v); ok {
		t.Fatal("an expired ticket worked")
	}
	now = now.Add(time.Second)
	old := st.issue(tk)
	newer := st.issue(tk)
	if _, ok := st.redeem(old); ok {
		t.Fatal("a replaced ticket worked")
	}
	other := st.issue(reattachTicket{held: b})
	st.drop(a)
	if _, ok := st.redeem(newer); ok {
		t.Fatal("a dropped terminal's ticket worked")
	}
	if _, ok := st.redeem(other); !ok {
		t.Fatal("drop removed another terminal's ticket")
	}
	for _, bad := range []string{"", "short", strings.Repeat("A", 44)} {
		if _, ok := st.redeem(bad); ok {
			t.Fatalf("redeemed %q", bad)
		}
	}
}

// The attach route is a declared WebSocket route, so on desktop its
// upgrade needs the loopback's socket ticket too (T8.D2).
func TestTerminalAttachRouteDeclared(t *testing.T) {
	t.Parallel()
	rt := newRouter(&fakeAuth{}, denyAll{}, logOnlyAudit{}, nil, time.Now)
	newTerminalHandlers(nil, newTerminalRegistry(), nil, time.Now).register(rt)
	r, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
		"http://"+DesktopHost+"/api/workspaces/w/hosts/h/endpoints/e/terminal/attach", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !rt.isWebSocketRoute(r) {
		t.Fatal("the attach route is not a declared WebSocket route")
	}
}

// On desktop the attach upgrade needs the loopback's socket ticket beside
// the reattach ticket, and Lock (endLocal) ends a detached terminal
// (T9.2a, T8.D2).
func TestDesktopTerminalMove(t *testing.T) {
	t.Parallel()
	dt := newDesktopTerminal(t, false)
	origin := "http://" + DesktopHost
	c1, _ := dt.dial(t, DesktopHost, origin, dt.path(dt.a.ID, dt.host.ID, dt.ep.ID), dt.protocols(dt.ticket(t, dt.path(dt.a.ID, dt.host.ID, dt.ep.ID)))...)
	if c1 == nil {
		t.Fatal("open refused")
	}
	if _, b := read(t, c1); string(b) != `{"type":"connected"}` {
		t.Fatalf("first message %s", b)
	}
	attachPath := "/api/workspaces/" + dt.a.ID + "/hosts/" + dt.host.ID + "/endpoints/" + dt.ep.ID + "/terminal/attach"
	v := detachTerm(t, c1)
	if c, status := dt.dial(t, DesktopHost, origin, attachPath, append(dt.protocols(""), reattachProtocol+v)...); c != nil ||
		status != http.StatusForbidden {
		t.Fatalf("attach without a socket ticket: connected %v, status %d", c != nil, status)
	}
	c2, _ := dt.dial(t, DesktopHost, origin, attachPath, append(dt.protocols(dt.ticket(t, attachPath)), reattachProtocol+v)...)
	if c2 == nil {
		t.Fatal("attach refused")
	}
	if _, b := read(t, c2); string(b) != `{"type":"connected"}` {
		t.Fatalf("first message %s", b)
	}
	echo(t, c2, "desktop")
	detachTerm(t, c2)
	dt.s.endLocal(sessionRef(dt.token))
	if code, reason := closed(t, c2); code != websocket.StatusNormalClosure || reason != "session_ended" {
		t.Fatalf("close %d %q", code, reason)
	}
	waitUntil(t, "end event", func() bool {
		evs := dt.events(t, sshx.ActionSession)
		return len(evs) > 0 && strings.Contains(evs[len(evs)-1].details, `"reason":"session_ended"`)
	})
}
