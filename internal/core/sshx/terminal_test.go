package sshx

import (
	"golang.org/x/crypto/ssh"

	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// terminalEnv pins the endpoint's key and serves an echo shell on it.
func terminalEnv(t *testing.T, d *device) (*env, *device) {
	t.Helper()
	e := newEnv(t)
	p := e.profile(t, "root", "root", credential.SecretPassword, []byte("right"))
	e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &p})
	d.key, d.user, d.password = edKey(t), "root", "right"
	e.pin(t, d.key)
	return e, e.at(epAddr+":22", d)
}

func (e *env) open(t *testing.T, actor string, size TerminalSize) (*Terminal, error) {
	t.Helper()
	term, err := e.s.OpenTerminal(t.Context(), actor, e.ws, e.host.ID, e.ep.ID, size)
	if term != nil {
		t.Cleanup(func() { _ = term.Close(EndClientClosed) })
	}
	return term, err
}

// events returns the action, result and details of every event after seq.
func (e *env) eventsAfter(t *testing.T, seq int64) []event {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT action, result, details FROM audit_events WHERE seq > ?
		ORDER BY seq`, seq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []event
	for rows.Next() {
		var ev event
		if err := rows.Scan(&ev.action, &ev.result, &ev.raw); err != nil {
			t.Fatal(err)
		}
		ev.details = decodeDetails(t, ev.raw)
		out = append(out, ev)
	}
	return out
}

func (e *env) lastSeq(t *testing.T) int64 {
	t.Helper()
	var seq int64
	if err := e.db.QueryRowContext(t.Context(), `SELECT coalesce(max(seq), 0) FROM audit_events`).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	return seq
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	// A bound for a failure, not a pace: a loaded machine is slow, not wrong.
	deadline := time.Now().Add(time.Minute)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A shell that ends without an exit status is a remote exit while the
// connection still answers, or once the host closed it in order (a logout).
// A connection that failed or went silent is an error, the only ending
// automatic reconnect follows (R0.10, T100). Input typed meanwhile does not
// change the reason.
func TestTerminalEndWithoutStatus(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		input string
		deaf  bool
		want  EndReason
	}{
		"channel closed":    {input: "nostatus", want: EndRemoteExit},
		"connection closed": {input: "bye", want: EndRemoteExit},
		"connection reset":  {input: "lose", want: EndError},
		"silent":            {input: "nostatus", deaf: true, want: EndError},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, _ := terminalEnv(t, &device{deaf: c.deaf})
			e.s.probeWait = 200 * time.Millisecond
			term, err := e.open(t, e.oper, TerminalSize{Cols: 80, Rows: 24})
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if _, err := io.WriteString(term, c.input+"\n"); err != nil {
				t.Fatal(err)
			}
			deadline := time.After(10 * time.Second)
			for ended := false; !ended; {
				select {
				case <-term.Done():
					ended = true
				case <-deadline:
					t.Fatal("terminal did not end")
				case <-time.After(10 * time.Millisecond):
					// Input the shell no longer takes is never reported
					// as delivered, nor as another reason to end.
					if _, err := io.WriteString(term, "x"); err != nil && !errors.Is(err, ErrTerminalEnded) {
						t.Fatalf("input: %v", err)
					}
				}
			}
			if r := term.EndReason(); r != c.want {
				t.Fatalf("reason %q, want %q", r, c.want)
			}
			if _, err := io.WriteString(term, "x"); !errors.Is(err, ErrTerminalEnded) {
				t.Fatalf("input after the end: %v", err)
			}
		})
	}
}

// A logout is told from a lost connection by how the chain stopped: the
// target closed it, or sent a disconnect message, and every jump host stayed.
func TestClosedInOrder(t *testing.T) {
	t.Parallel()
	for name, jumpLost := range map[string]bool{"jump up": false, "jump lost": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			target, targetServer := pipeClient(t)
			jump, jumpServer := pipeClient(t)
			if jumpLost {
				_ = jumpServer.Close()
				_ = jump.Wait()
			}
			_ = targetServer.Close()
			c := &Client{client: target, jumps: []*ssh.Client{jump}}
			if got := closedInOrder(c); got == jumpLost {
				t.Fatalf("in order: %v", got)
			}
		})
	}
	// The text of x/crypto's unexported disconnect message.
	cfg := &ssh.ServerConfig{MaxAuthTries: 1, PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		return nil, errors.New("no")
	}}
	cfg.AddHostKey(edKey(t))
	client, server := net.Pipe()
	// The server closes on failure, which would drop the queued message.
	a := newAsyncConn(server)
	t.Cleanup(func() { _ = a.Close() })
	go func() { _, _, _, _ = ssh.NewServerConn(keepOpen{a}, cfg) }()
	_, _, _, err := ssh.NewClientConn(newAsyncConn(client), "x", &ssh.ClientConfig{User: "u",
		Auth:            []ssh.AuthMethod{ssh.RetryableAuthMethod(ssh.Password("a"), 3)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey()}) // #nosec G106 -- in-process test server
	if err == nil || !disconnected(err) {
		t.Fatalf("disconnect message not recognised: %v", err)
	}
}

type keepOpen struct{ net.Conn }

func (keepOpen) Close() error { return nil }

// pipeClient is an SSH client and its server's connection, in process.
func pipeClient(t *testing.T) (*ssh.Client, *ssh.ServerConn) {
	t.Helper()
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(edKey(t))
	client, server := net.Pipe()
	servers := make(chan *ssh.ServerConn, 1)
	go func() {
		sc, _, reqs, err := ssh.NewServerConn(newAsyncConn(server), cfg)
		if err == nil {
			go ssh.DiscardRequests(reqs)
		}
		servers <- sc
	}()
	conn, chans, reqs, err := ssh.NewClientConn(newAsyncConn(client), "x",
		&ssh.ClientConfig{User: "u", HostKeyCallback: ssh.InsecureIgnoreHostKey()}) // #nosec G106 -- in-process test server
	if err != nil {
		t.Fatal(err)
	}
	c := ssh.NewClient(conn, chans, reqs)
	t.Cleanup(func() { _ = c.Close() })
	return c, <-servers
}

// Closing a terminal while the connection is being probed keeps the reason
// it was closed for.
func TestTerminalCloseDuringProbe(t *testing.T) {
	t.Parallel()
	e, _ := terminalEnv(t, &device{deaf: true})
	term, err := e.open(t, e.oper, TerminalSize{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := io.WriteString(term, "nostatus\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := term.Close(EndSessionEnded); err != nil {
		t.Fatal(err)
	}
	if r := term.EndReason(); r != EndSessionEnded {
		t.Fatalf("reason %q", r)
	}
}

// An operator's terminal echoes input, resizes, ends when the shell exits,
// and writes ssh.connect and a start and an end event sharing one
// connection ID, without anything that was typed or shown.
func TestTerminalRoundTrip(t *testing.T) {
	t.Parallel()
	e, d := terminalEnv(t, &device{})
	seq := e.lastSeq(t)
	term, err := e.open(t, e.oper, TerminalSize{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	const marker = "MARKER-7c1e"
	if _, err := io.WriteString(term, marker+"\n"); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(term).ReadString('\n')
	if err != nil || line != "echo: "+marker+"\r\n" {
		t.Fatalf("read %q, %v", line, err)
	}
	if err := term.Resize(TerminalSize{Cols: 132, Rows: 40}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []TerminalSize{{0, 24}, {80, 0}, {MaxTerminalCols + 1, 24}, {80, MaxTerminalRows + 1}} {
		if err := term.Resize(bad); !errors.Is(err, ErrTerminalSize) {
			t.Errorf("resize %v: %v", bad, err)
		}
	}
	waitFor(t, "resize", func() bool { s, _, _ := d.state(); return len(s) == 2 })
	if s, _, _ := d.state(); s[0] != "80x24" || s[1] != "132x40" {
		t.Fatalf("sizes %v", s)
	}
	if _, err := io.WriteString(term, "exit\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-term.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("terminal did not end")
	}
	if r := term.EndReason(); r != EndRemoteExit {
		t.Fatalf("reason %q", r)
	}
	if _, err := io.ReadAll(term); err != nil {
		t.Fatalf("read after exit: %v", err)
	}
	if err := term.Close(term.EndReason()); err != nil {
		t.Fatal(err)
	}
	if err := term.Close(EndError); err != nil {
		t.Fatal(err)
	}

	evs := e.eventsAfter(t, seq)
	var got []string
	for _, ev := range evs {
		got = append(got, ev.action+"/"+ev.result+"/"+str(ev.details["phase"]))
		if strings.Contains(ev.raw, marker) || strings.Contains(ev.raw, "echo:") {
			t.Errorf("event holds terminal content: %s", ev.raw)
		}
	}
	if strings.Join(got, ",") != "ssh.connect/success/,ssh.session/success/start,ssh.session/success/end" {
		t.Fatalf("events %v", got)
	}
	conn := str(evs[0].details["connection"])
	if conn == "" || conn != term.Connection || str(evs[1].details["connection"]) != conn ||
		str(evs[2].details["connection"]) != conn {
		t.Fatalf("connection IDs: %s / %s / %s", evs[0].raw, evs[1].raw, evs[2].raw)
	}
	end := evs[2].details
	if end["reason"] != "remote_exit" || end["exit_status"] != float64(3) ||
		end["bytes_in"] != float64(len(marker)+1+len("exit\n")) || end["bytes_out"] != float64(len(line)) {
		t.Fatalf("end event %s", evs[2].raw)
	}
	if s := term.String(); strings.Contains(s, "right") || !strings.Contains(s, conn) {
		t.Fatalf("String %q", s)
	}
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// Closing a terminal closes its session and connection and records the
// reason.
func TestTerminalClose(t *testing.T) {
	t.Parallel()
	e, d := terminalEnv(t, &device{})
	term, err := e.open(t, e.oper, TerminalSize{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := term.Close(EndShutdown); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "session close", func() bool { _, n, c := d.state(); return n == 1 && c == 1 })
	if _, err := term.Read(make([]byte, 8)); !errors.Is(err, io.EOF) {
		t.Fatalf("read after close: %v", err)
	}
	if _, err := term.Write([]byte("x")); err == nil {
		t.Fatal("write after close")
	}
	ev := e.wantEvent(t, ActionSession, "success")
	if ev.details["phase"] != "end" || ev.details["reason"] != "shutdown" {
		t.Fatalf("event %s", ev.raw)
	}
	if _, ok := ev.details["exit_status"]; ok {
		t.Fatalf("exit status without exit: %s", ev.raw)
	}
}

// Refusals: a bad size dials nothing, a viewer is refused by Connect, and a
// device that refuses the PTY writes a failed start event and closes the
// connection.
func TestTerminalRefusals(t *testing.T) {
	t.Parallel()
	e, d := terminalEnv(t, &device{noPTY: true})
	dials := e.net.dialCount()
	if _, err := e.open(t, e.oper, TerminalSize{Cols: 0, Rows: 24}); !errors.Is(err, ErrTerminalSize) {
		t.Fatalf("bad size: %v", err)
	}
	if e.net.dialCount() != dials {
		t.Fatal("bad size dialed")
	}
	if _, err := e.open(t, e.viewer, TerminalSize{Cols: 80, Rows: 24}); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	e.wantEvent(t, ActionConnect, "failure")
	if _, err := e.open(t, e.oper, TerminalSize{Cols: 80, Rows: 24}); !errors.Is(err, ErrSessionRefused) {
		t.Fatalf("no pty: %v", err)
	}
	ev := e.wantEvent(t, ActionSession, "failure")
	if ev.details["phase"] != "start" || ev.details["error"] != ErrSessionRefused.Error() || ev.details["connection"] == "" {
		t.Fatalf("event %s", ev.raw)
	}
	waitFor(t, "session close", func() bool { _, n, c := d.state(); return n == 1 && c == 1 })
}

// A connection that stops answering keepalives ends the terminal.
func TestTerminalKeepalive(t *testing.T) {
	t.Parallel()
	e, _ := terminalEnv(t, &device{deaf: true})
	e.s.keepalive = 10 * time.Millisecond
	term, err := e.open(t, e.oper, TerminalSize{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	select {
	case <-term.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("terminal did not end")
	}
	if r := term.EndReason(); r != EndKeepalive {
		t.Fatalf("reason %q", r)
	}
}

// Recheck refuses once the user lost connect or the vault is sealed.
func TestTerminalRecheck(t *testing.T) {
	t.Parallel()
	e, _ := terminalEnv(t, &device{})
	term, err := e.open(t, e.oper, TerminalSize{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := term.Recheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := e.rbac.SetMembership(t.Context(), "actor", e.oper, e.ws, rbac.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if err := term.Recheck(t.Context()); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	if err := e.rbac.SetMembership(t.Context(), "actor", e.oper, e.ws, rbac.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if err := term.Recheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.vault.Seal()
	if err := term.Recheck(t.Context()); !errors.Is(err, ErrSealed) {
		t.Fatalf("sealed: %v", err)
	}
}

// Recheck refuses once a pin of the chain was reset or the endpoint is
// gone (G7).
func TestTerminalRecheckPins(t *testing.T) {
	t.Parallel()
	e, _ := terminalEnv(t, &device{})
	term, err := e.open(t, e.oper, TerminalSize{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := e.s.ResetHostKey(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID); err != nil {
		t.Fatal(err)
	}
	if err := term.Recheck(t.Context()); !errors.Is(err, ErrPinRevoked) {
		t.Fatalf("after reset: %v", err)
	}
	if err := e.inv.DeleteHost(t.Context(), "actor", e.ws, e.host.ID); err != nil {
		t.Fatal(err)
	}
	if err := term.Recheck(t.Context()); !errors.Is(err, ErrPinRevoked) {
		t.Fatalf("after delete: %v", err)
	}
}

func decodeDetails(t *testing.T, raw string) map[string]any {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// While detached, nothing is read: output the shell wrote meanwhile stays
// in the channel, and Read returns it only after Attach. Detach and attach
// write events with the terminal's connection; a second Detach or Attach is
// refused (T9.2a).
func TestTerminalDetachAttach(t *testing.T) {
	t.Parallel()
	e, _ := terminalEnv(t, &device{})
	term, err := e.open(t, e.oper, TerminalSize{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	seq := e.lastSeq(t)
	if err := term.Attach(t.Context()); !errors.Is(err, ErrDetached) {
		t.Fatalf("attach while attached: %v", err)
	}
	if err := term.Detach(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := term.Detach(t.Context()); !errors.Is(err, ErrDetached) {
		t.Fatalf("second detach: %v", err)
	}
	if _, err := io.WriteString(term, "while-detached\n"); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(term).ReadString('\n')
		got <- line
	}()
	select {
	case line := <-got:
		t.Fatalf("read %q while detached", line)
	case <-time.After(300 * time.Millisecond):
	}
	if term.bytesOut.Load() != 0 {
		t.Fatal("output was read while detached")
	}
	if err := term.Attach(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case line := <-got:
		if line != "echo: while-detached\r\n" {
			t.Fatalf("read %q", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no output after attach")
	}
	var phases []string
	for _, ev := range e.eventsAfter(t, seq) {
		if ev.action != ActionSession || str(ev.details["connection"]) != term.Connection {
			t.Fatalf("event %s", ev.raw)
		}
		phases = append(phases, str(ev.details["phase"]))
	}
	if strings.Join(phases, ",") != "detach,attach" {
		t.Fatalf("phases %v", phases)
	}
}

// A detached terminal that ends returns from Read at once.
func TestTerminalDetachedClose(t *testing.T) {
	t.Parallel()
	e, _ := terminalEnv(t, &device{})
	term, err := e.open(t, e.oper, TerminalSize{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := term.Detach(t.Context()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := term.Read(make([]byte, 8)); done <- err }()
	if err := term.Close(EndDetachExpired); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("read: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("read did not return")
	}
	ev := e.wantEvent(t, ActionSession, "success")
	if ev.details["reason"] != "detach_expired" {
		t.Fatalf("event %s", ev.raw)
	}
}
