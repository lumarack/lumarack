package sshx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

const forwardDest = "db.internal:5432"

// forwardEnv is terminalEnv with an echo service behind the device at
// forwardDest, which forwards reach.
func forwardEnv(t *testing.T) *env {
	t.Helper()
	e, _ := terminalEnv(t, &device{})
	e.net.serve(forwardDest, func(c net.Conn) {
		_, _ = io.Copy(c, c)
		_ = c.Close()
	})
	return e
}

func loopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func (e *env) forward(t *testing.T, actor string, opts ForwardOptions) (*Forward, error) {
	t.Helper()
	if opts.Listener == nil {
		opts.Listener = loopback(t)
	}
	if opts.Destination == (Destination{}) {
		opts.Destination = Destination{Host: "db.internal", Port: 5432}
	}
	f, err := e.s.OpenForward(t.Context(), actor, e.ws, e.host.ID, e.ep.ID, opts)
	if f != nil {
		t.Cleanup(func() { _ = f.Close(EndClientClosed) })
	}
	return f, err
}

// roundTrip sends msg through the forward and reads it back.
func roundTrip(t *testing.T, f *Forward, msg string) net.Conn {
	t.Helper()
	c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(t.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", f.LocalPort))
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
		t.Fatalf("read %q, %v", buf, err)
	}
	return c
}

// An operator's forward carries connections to the destination through the
// device, and writes ssh.connect and a start and an end event with the
// destination and counts, never the payload.
func TestForwardRoundTrip(t *testing.T) {
	t.Parallel()
	e := forwardEnv(t)
	seq := e.lastSeq(t)
	f, err := e.forward(t, e.oper, ForwardOptions{})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	const marker = "PAYLOAD-4b1d"
	a := roundTrip(t, f, marker)
	b := roundTrip(t, f, marker+"-2")
	_ = a.Close()
	_ = b.Close()
	waitFor(t, "counts", func() bool { c := f.Counts(); return c.BytesReceived == int64(2*len(marker)+2) })
	if err := f.Close(EndClientClosed); err != nil {
		t.Fatal(err)
	}
	if _, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", f.LocalPort)); err == nil {
		t.Fatal("listener still open after Close")
	}
	evs := e.eventsAfter(t, seq)
	var got []string
	for _, ev := range evs {
		got = append(got, ev.action+"/"+ev.result+"/"+str(ev.details["phase"]))
		if strings.Contains(ev.raw, marker) {
			t.Errorf("event holds the payload: %s", ev.raw)
		}
	}
	if strings.Join(got, ",") != "ssh.connect/success/,ssh.forward/success/start,ssh.forward/success/end" {
		t.Fatalf("events %v", got)
	}
	end := evs[2].details
	if end["destination_host"] != "db.internal" || end["destination_port"] != float64(5432) ||
		end["local_port"] != float64(f.LocalPort) || end["connections"] != float64(2) || end["refused"] != float64(0) ||
		end["reason"] != "client_closed" || end["connection"] != evs[1].details["connection"] || end["forward"] != f.ID {
		t.Fatalf("end event %s", evs[2].raw)
	}
	if !strings.Contains(f.String(), f.ID) || strings.Contains(fmt.Sprintf("%v %+v %#v", f, f, f), "db.internal") {
		t.Fatalf("formats as %v", f)
	}
}

// At most MaxForwardConns connections run at once; one more is closed at
// once and counted.
func TestForwardConnectionCap(t *testing.T) {
	t.Parallel()
	e := forwardEnv(t)
	f, err := e.forward(t, e.oper, ForwardOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var open []net.Conn
	for i := range MaxForwardConns {
		open = append(open, roundTrip(t, f, fmt.Sprintf("c%d", i)))
	}
	over, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", f.LocalPort))
	if err != nil {
		t.Fatal(err)
	}
	_ = over.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := over.Read(make([]byte, 1)); err == nil {
		t.Fatal("the connection over the cap was served")
	}
	waitFor(t, "refused count", func() bool { return f.Counts().Refused == 1 })
	_ = open[0].Close()
	waitFor(t, "a free slot", func() bool { return len(f.slots) < MaxForwardConns })
	roundTrip(t, f, "again")
	for _, c := range open[1:] {
		_ = c.Close()
	}
}

// The recheck ends a forward when the app session ends, connect is
// revoked, the host key is reset or the vault is sealed.
func TestForwardRecheck(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, e *env, sessionEnded *atomic.Bool)
		want   EndReason
	}{
		{"session", func(_ *testing.T, _ *env, ended *atomic.Bool) { ended.Store(true) }, EndSessionEnded},
		{"access", func(t *testing.T, e *env, _ *atomic.Bool) {
			if err := e.rbac.SetMembership(t.Context(), "actor", e.oper, e.ws, rbac.RoleViewer); err != nil {
				t.Fatal(err)
			}
		}, EndAccessRevoked},
		{"pin", func(t *testing.T, e *env, _ *atomic.Bool) {
			if err := e.s.ResetHostKey(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID); err != nil {
				t.Fatal(err)
			}
		}, EndPinRevoked},
		{"sealed", func(_ *testing.T, e *env, _ *atomic.Bool) { e.vault.Seal() }, EndSealed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := forwardEnv(t)
			var sessionEnded atomic.Bool // set by the test, read by the recheck goroutine
			check := make(chan error, 1)
			check <- nil
			f, err := e.forward(t, e.oper, ForwardOptions{CheckInterval: 10 * time.Millisecond,
				SessionCheck: func(context.Context) error {
					select {
					case err := <-check:
						return err
					default:
						if sessionEnded.Load() {
							return errors.New("ended")
						}
						return nil
					}
				}})
			if err != nil {
				t.Fatal(err)
			}
			c := roundTrip(t, f, "before")
			tc.change(t, e, &sessionEnded)
			select {
			case <-f.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("forward did not end")
			}
			if r := f.EndReason(); r != tc.want {
				t.Fatalf("reason %q, want %q", r, tc.want)
			}
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Read(make([]byte, 1)); err == nil {
				t.Fatal("the open connection outlived the forward")
			}
		})
	}
}

// A bad destination is refused before any dial, a viewer cannot open, and
// either way the listener is closed; a refused open is audited with its
// destination.
func TestForwardRefusals(t *testing.T) {
	t.Parallel()
	e := forwardEnv(t)
	dials := e.net.dialCount() // the pin's scan
	for _, d := range []Destination{
		{"", 22}, {"db", 0}, {"db", 65536}, {"DB.internal", 22}, {"-db", 22}, {"db..internal", 22},
		{"db internal", 22}, {"fe80::1%eth0", 22}, {strings.Repeat("a", 254), 22}, {"db/../x", 22},
	} {
		ln := loopback(t)
		if _, err := e.s.OpenForward(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID,
			ForwardOptions{Listener: ln, Destination: d}); !errors.Is(err, ErrBadDestination) {
			t.Errorf("%+v: %v", d, err)
		}
		if _, err := ln.Accept(); err == nil {
			t.Errorf("%+v: listener left open", d)
		}
	}
	for _, d := range []Destination{{"localhost", 5432}, {"10.0.0.5", 1}, {"::1", 65535}, {"a-b.c9", 80}} {
		if err := ValidDestination(d); err != nil {
			t.Errorf("%+v refused: %v", d, err)
		}
	}
	if n := e.net.dialCount() - dials; n != 0 {
		t.Fatalf("dialed %d times for bad destinations", n)
	}
	ln := loopback(t)
	if _, err := e.s.OpenForward(t.Context(), e.viewer, e.ws, e.host.ID, e.ep.ID,
		ForwardOptions{Listener: ln, Destination: Destination{Host: "db.internal", Port: 5432}}); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	if _, err := ln.Accept(); err == nil {
		t.Error("viewer: listener left open")
	}
	ev := e.wantEvent(t, ActionForward, "failure")
	if ev.details["destination_host"] != "db.internal" || ev.details["phase"] != "start" {
		t.Errorf("event %v", ev.details)
	}
}

// A destination the device cannot reach closes that connection only.
func TestForwardUnreachableDestination(t *testing.T) {
	t.Parallel()
	e := forwardEnv(t)
	f, err := e.forward(t, e.oper, ForwardOptions{Destination: Destination{Host: "nowhere.internal", Port: 1}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", f.LocalPort))
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("read from an unreachable destination")
	}
	select {
	case <-f.Done():
		t.Fatal("the forward ended with one failed connection")
	default:
	}
}
