package api

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/sshx"
)

// call sends an in-process request as the desktop's page does.
func (dt desktopTerminal) call(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader = http.NoBody
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequestWithContext(t.Context(), method, "http://"+DesktopHost+path, rd)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if method != http.MethodGet {
		r.Header.Set("Origin", "http://"+DesktopHost)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(CSRFHeader, csrfToken(dt.token))
	}
	rec := httptest.NewRecorder()
	dt.s.Handler().ServeHTTP(rec, r)
	return rec
}

func (dt desktopTerminal) forwardPath() string {
	return "/api/workspaces/" + dt.a.ID + "/hosts/" + dt.host.ID + "/endpoints/" + dt.ep.ID + "/forwards"
}

func (dt desktopTerminal) openForward(t *testing.T, body string) forwardJSON {
	t.Helper()
	rec := dt.call(t, http.MethodPost, dt.forwardPath(), body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("open forward: %d %s", rec.Code, rec.Body)
	}
	return decodeInto[forwardJSON](t, rec.Body.Bytes())
}

// dialLocal connects to a forward's port on 127.0.0.1.
func dialLocal(t *testing.T, port int, timeout time.Duration) (net.Conn, error) {
	t.Helper()
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(t.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", port))
}

func echoThrough(t *testing.T, port int, msg string) {
	t.Helper()
	c, err := dialLocal(t, port, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo %q %v", buf, err)
	}
}

// TestDesktopForwards: the operator opens a forward, uses it, lists and
// stops it; the stop writes its end event and frees the port.
func TestDesktopForwards(t *testing.T) {
	t.Parallel()
	dt := newDesktopTerminal(t, false)
	f := dt.openForward(t, `{"localPort":0,"remoteHost":"db.internal","remotePort":5432}`)
	if f.LocalPort == 0 || f.RemoteHost != "db.internal" || f.RemotePort != 5432 || f.EndpointID != dt.ep.ID {
		t.Fatalf("forward %+v", f)
	}
	echoThrough(t, f.LocalPort, "through-the-forward")

	list := dt.call(t, http.MethodGet, "/api/workspaces/"+dt.a.ID+"/forwards", "")
	got := decodeInto[struct{ Forwards []forwardJSON }](t, list.Body.Bytes())
	if list.Code != http.StatusOK || len(got.Forwards) != 1 || got.Forwards[0].ID != f.ID || got.Forwards[0].Connections != 1 {
		t.Fatalf("list: %d %s", list.Code, list.Body)
	}
	if rec := dt.call(t, http.MethodDelete, "/api/workspaces/"+dt.a.ID+"/forwards/not-an-id", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("stop unknown: %d", rec.Code)
	}
	if rec := dt.call(t, http.MethodDelete, "/api/workspaces/"+dt.b.ID+"/forwards/"+f.ID, ""); rec.Code == http.StatusNoContent {
		t.Fatal("stopped from another workspace")
	}
	if rec := dt.call(t, http.MethodDelete, "/api/workspaces/"+dt.a.ID+"/forwards/"+f.ID, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("stop: %d %s", rec.Code, rec.Body)
	}
	waitUntil(t, "end event", func() bool { return len(dt.events(t, sshx.ActionForward)) == 2 })
	if c, err := dialLocal(t, f.LocalPort, time.Second); err == nil {
		_ = c.Close()
		t.Fatal("the port is still open")
	}
	waitUntil(t, "empty list", func() bool {
		rec := dt.call(t, http.MethodGet, "/api/workspaces/"+dt.a.ID+"/forwards", "")
		return strings.Contains(rec.Body.String(), `"forwards":[]`)
	})
}

// TestDesktopForwardRefusals: bad ports and destinations, unknown fields,
// a port in use, and a viewer are refused before or without a forward.
func TestDesktopForwardRefusals(t *testing.T) {
	t.Parallel()
	dt := newDesktopTerminal(t, false)
	taken, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	takenPort := taken.Addr().(*net.TCPAddr).Port
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"privileged port": {`{"localPort":80,"remoteHost":"db","remotePort":5432}`, http.StatusBadRequest},
		"port too high":   {`{"localPort":70000,"remoteHost":"db","remotePort":5432}`, http.StatusBadRequest},
		"no destination":  {`{"localPort":0,"remoteHost":"","remotePort":5432}`, http.StatusBadRequest},
		"bad host":        {`{"localPort":0,"remoteHost":"db;rm","remotePort":5432}`, http.StatusBadRequest},
		"bad remote port": {`{"localPort":0,"remoteHost":"db","remotePort":0}`, http.StatusBadRequest},
		"unknown field":   {`{"localPort":0,"remoteHost":"db","remotePort":1,"bind":"0.0.0.0"}`, http.StatusBadRequest},
		"port in use":     {fmt.Sprintf(`{"localPort":%d,"remoteHost":"db","remotePort":1}`, takenPort), http.StatusConflict},
	} {
		if rec := dt.call(t, http.MethodPost, dt.forwardPath(), tc.body); rec.Code != tc.want {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if conns, _ := dt.shell.state(); conns != 0 {
		t.Fatalf("refused forwards reached the device %d times", conns)
	}
	viewer := newDesktopTerminalAs(t, dt.terminalHarness, dt.viewer)
	if rec := viewer.call(t, http.MethodPost, viewer.forwardPath(), `{"localPort":0,"remoteHost":"db","remotePort":1}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: %d %s", rec.Code, rec.Body)
	}
}

// TestForwardRegistryLimit: at most maxForwards run or open at once.
func TestForwardRegistryLimit(t *testing.T) {
	t.Parallel()
	g := newForwardRegistry(discardLogger())
	var slots []*forwardSlot
	for range maxForwards {
		s, err := g.reserve()
		if err != nil {
			t.Fatal(err)
		}
		slots = append(slots, s)
	}
	if _, err := g.reserve(); err == nil {
		t.Fatal("reserved over the limit")
	}
	slots[0].release()
	slots[0].release() // twice is once
	if _, err := g.reserve(); err != nil {
		t.Fatal(err)
	}
	if _, err := g.reserve(); err == nil {
		t.Fatal("a double release freed two places")
	}
	g.closeAll()
	slots[1].release()
	if _, err := g.reserve(); err == nil {
		t.Fatal("reserved during shutdown")
	}
}

// TestDesktopLockEndsForwards: Lock ends the session's forwards at once.
func TestDesktopLockEndsForwards(t *testing.T) {
	t.Parallel()
	dt := newDesktopTerminal(t, true)
	f := dt.openForward(t, `{"localPort":0,"remoteHost":"db.internal","remotePort":5432}`)
	if rec := dt.call(t, http.MethodPost, "/api/desktop/lock", "{}"); rec.Code != http.StatusNoContent {
		t.Fatalf("lock: %d %s", rec.Code, rec.Body)
	}
	waitUntil(t, "forward closed", func() bool {
		c, err := dialLocal(t, f.LocalPort, time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err != nil
	})
	evs := dt.events(t, sshx.ActionForward)
	if len(evs) != 2 || !strings.Contains(evs[1].details, `"reason":"session_ended"`) {
		t.Fatalf("events %+v", evs)
	}
}
