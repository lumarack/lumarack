package rdpclient

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/lumarack/lumarack/internal/core/remotex"
)

type fakeRemote struct{ refused atomic.Bool }

func (f *fakeRemote) Recheck(context.Context, remotex.Target, remotex.Tunnel) error {
	if f.refused.Load() {
		return errors.New("refused")
	}
	return nil
}

// Dial stands for the path through SSH: an echo.
func (f *fakeRemote) Dial(context.Context, remotex.Target) (net.Conn, remotex.Tunnel, error) {
	a, b := net.Pipe()
	go func() { _, _ = io.Copy(b, b) }()
	return a, nil, nil
}

type started struct {
	s    remotex.RDPSettings
	text string
	file string
	done chan struct{}
}

func newClient(t *testing.T, remote Remote) (*Client, *started) {
	t.Helper()
	c := New(Config{Dir: t.TempDir(), Remote: remote, Logger: slog.New(slog.DiscardHandler),
		Listen: func(ctx context.Context) (net.Listener, error) {
			var lc net.ListenConfig
			return lc.Listen(ctx, "tcp4", "127.0.0.1:0")
		}})
	got := &started{done: make(chan struct{})}
	c.name, c.path = "Test client", "client"
	c.handsOver = false
	// The .rdp file on every system; Remmina's profile has its own test.
	c.content = func(s remotex.RDPSettings) ([]byte, string, error) {
		data, err := remotex.RDPFile(s)
		return data, ".rdp", err
	}
	c.start = func(_, file string, s remotex.RDPSettings) (<-chan struct{}, error) {
		data, err := os.ReadFile(file) // #nosec G304 -- the file under test
		if err != nil {
			return nil, err
		}
		u := make([]uint16, len(data)/2)
		for i := range u {
			u[i] = uint16(data[2*i]) | uint16(data[2*i+1])<<8
		}
		got.s, got.text, got.file = s, string(utf16.Decode(u)), file
		return got.done, nil
	}
	t.Cleanup(c.CloseAll)
	return c, got
}

func TestLaunchDirect(t *testing.T) {
	t.Parallel()
	c, got := newClient(t, &fakeRemote{})
	target := remotex.Target{Path: remotex.PathDirect}
	target.Endpoint.Address, target.Endpoint.Port, target.Endpoint.Username = "desk.example", 3390, "admin"
	if err := c.Launch(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"full address:s:desk.example:3390\r\n", "username:s:admin\r\n",
		"redirectclipboard:i:0\r\n", "authentication level:i:2\r\n"} {
		if !strings.Contains(got.text, want) {
			t.Errorf("file lacks %q:\n%s", want, got.text)
		}
	}
	if strings.Contains(strings.ToLower(got.text), "password 51") || filepath.Dir(got.file) != c.dir {
		t.Errorf("file %s:\n%s", got.file, got.text)
	}
	close(got.done)
	waitFor(t, func() bool { _, err := os.Stat(got.file); return errors.Is(err, os.ErrNotExist) })
}

// Through SSH the client connects to a loopback tunnel, which checks each
// connection and ends with CloseAll.
func TestLaunchTunnel(t *testing.T) {
	t.Parallel()
	remote := &fakeRemote{}
	c, got := newClient(t, remote)
	target := remotex.Target{Path: remotex.PathSSH}
	target.Endpoint.Address, target.Endpoint.Port = "127.0.0.1", 3389
	if err := c.Launch(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort(got.s.Address, strconv.Itoa(got.s.Port))
	if got.s.Port == 3389 || !strings.Contains(got.text, "full address:s:"+addr+"\r\n") {
		t.Fatalf("not through the tunnel: %s\n%s", addr, got.text)
	}
	echo := func() error {
		var d net.Dialer
		conn, err := d.DialContext(t.Context(), "tcp", addr)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte("hi")); err != nil {
			return err
		}
		_, err = io.ReadFull(conn, make([]byte, 2))
		return err
	}
	if err := echo(); err != nil {
		t.Fatal(err)
	}
	remote.refused.Store(true)
	if echo() == nil {
		t.Error("a refused user got through")
	}
	remote.refused.Store(false)
	c.CloseAll()
	if echo() == nil {
		t.Error("the tunnel stayed open")
	}
	if _, err := os.Stat(got.file); !errors.Is(err, os.ErrNotExist) {
		t.Error("the file stayed")
	}
}

func TestNewRemovesOldFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	old := filepath.Join(dir, dirName, "old.rdp")
	if err := os.MkdirAll(filepath.Dir(old), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	New(Config{Dir: dir})
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Error("the old file stayed")
	}
}

func waitFor(t *testing.T, done func() bool) {
	t.Helper()
	for range 500 {
		if done() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out")
}

type leg struct {
	net.Conn
	revoked *atomic.Bool
}

func (leg) Recheck(context.Context) error { return nil }

type legRemote struct {
	fakeRemote
	revoked atomic.Bool
}

func (f *legRemote) Dial(ctx context.Context, t remotex.Target) (net.Conn, remotex.Tunnel, error) {
	c, _, err := f.fakeRemote.Dial(ctx, t)
	return c, leg{revoked: &f.revoked}, err
}

func (f *legRemote) Recheck(_ context.Context, _ remotex.Target, tunnel remotex.Tunnel) error {
	if l, ok := tunnel.(leg); ok && l.revoked.Load() {
		return errors.New("revoked")
	}
	return nil
}

// A revoked SSH key ends the tunnel of an open session.
func TestTunnelRechecksItsLegs(t *testing.T) {
	t.Parallel()
	remote := &legRemote{}
	c, got := newClient(t, remote)
	target := remotex.Target{Path: remotex.PathSSH}
	target.Endpoint.Address, target.Endpoint.Port = "127.0.0.1", 3389
	if err := c.Launch(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "tcp", net.JoinHostPort(got.s.Address, strconv.Itoa(got.s.Port)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("hi"))
	if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	var tun *tunnel
	c.mu.Lock()
	for open := range c.tunnels {
		tun = open
	}
	c.mu.Unlock()
	if tun.over() {
		t.Fatal("over while allowed")
	}
	remote.revoked.Store(true)
	if !tun.over() {
		t.Error("a revoked leg did not end it")
	}
}

// Remmina shares nothing that was not chosen.
func TestRemminaProfile(t *testing.T) {
	t.Parallel()
	s := remotex.RDPSettings{Address: "desk.example", Port: 3389, Username: "admin"}
	got := string(remminaProfile(s))
	for _, want := range []string{"server=desk.example:3389\n", "disableclipboard=1\n", "shareprinter=0\n",
		"cert_ignore=0\n", "username=admin\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("profile lacks %q:\n%s", want, got)
		}
	}
	s.Share.Clipboard, s.Share.Printers = true, true
	if got = string(remminaProfile(s)); !strings.Contains(got, "disableclipboard=0\n") ||
		!strings.Contains(got, "shareprinter=1\n") || strings.Contains(got, "password") {
		t.Errorf("shared:\n%s", got)
	}
}

// A client that handed over to a running one keeps its tunnel after the file
// is gone.
func TestHandOverKeepsTunnel(t *testing.T) {
	t.Parallel()
	c, got := newClient(t, &fakeRemote{})
	c.handsOver, c.fileLife = true, 50*time.Millisecond
	close(got.done)
	target := remotex.Target{Path: remotex.PathSSH}
	target.Endpoint.Address, target.Endpoint.Port = "127.0.0.1", 3389
	if err := c.Launch(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { _, err := os.Stat(got.file); return errors.Is(err, os.ErrNotExist) })
	time.Sleep(100 * time.Millisecond)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.tunnels) != 1 {
		t.Error("the tunnel was closed with the file")
	}
}
