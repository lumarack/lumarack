package desktop

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// TestListenLoopback: the listener binds 127.0.0.1 only, a refused peer is
// closed before it is served and logged as a count, and an accepted one is
// served.
func TestListenLoopback(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	ln, err := ListenLoopback(t.Context(), 0, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if a := ln.Addr().(*net.TCPAddr); !a.IP.Equal(net.IPv4(127, 0, 0, 1)) || ln.Port() == 0 {
		t.Fatalf("address %v", a)
	}
	refuse := true
	ln.Peer = func(net.Conn) error {
		if refuse {
			refuse = false
			return ErrForeignPeer
		}
		return nil
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	first := dial(t, ln.Port())
	_ = first.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := first.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !isReset(err) {
		t.Fatalf("refused connection read: %v", err)
	}
	second := dial(t, ln.Port())
	defer func() { _ = second.Close() }()
	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("second connection not accepted")
	}
	if !bytes.Contains(logs.Bytes(), []byte("count=1")) {
		t.Fatalf("log %q", logs.String())
	}
	if !hasIPv6Loopback(t) {
		return
	}
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	third := dialHost(t, "::1", ln.Port())
	defer func() { _ = third.Close() }()
	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("[::1] connection not accepted")
	}
}

// TestListenLoopbackClose: Close ends Accept on both addresses and frees
// the port.
func TestListenLoopbackClose(t *testing.T) {
	t.Parallel()
	ln, err := ListenLoopback(t.Context(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := ln.Accept(); done <- err }()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("accept after close: %v", err)
	}
	if err := ln.Close(); err == nil {
		t.Fatal("second close succeeded")
	}
	again, err := ListenLoopback(t.Context(), ln.Port(), nil)
	if err != nil {
		t.Fatalf("port not freed: %v", err)
	}
	_ = again.Close()
}

// TestListenLoopbackPortInUse: a taken port is ErrPortInUse, and on
// Windows no other socket can bind the listener's port (exclusive).
func TestListenLoopbackPortInUse(t *testing.T) {
	t.Parallel()
	ln, err := ListenLoopback(t.Context(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if _, err := ListenLoopback(t.Context(), ln.Port(), nil); !errors.Is(err, ErrPortInUse) {
		t.Fatalf("second listen: %v", err)
	}
	if other, err := listenReuse(t, "127.0.0.1", ln.Port()); err == nil {
		_ = other.Close()
		t.Fatal("a SO_REUSEADDR socket could bind the listener's address")
	}
	if hasIPv6Loopback(t) {
		// Browsers try ::1 first for localhost names (T65).
		if other, err := listenReuse(t, "::1", ln.Port()); err == nil {
			_ = other.Close()
			t.Fatal("another socket could bind [::1] on the listener's port")
		}
		// [::1] taken: a fixed port is in use, a free port moves on.
		v6, err := listenReuse(t, "::1", 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = v6.Close() }()
		port := v6.Addr().(*net.TCPAddr).Port
		if l, err := ListenLoopback(t.Context(), port, nil); !errors.Is(err, ErrPortInUse) {
			if err == nil {
				_ = l.Close()
			}
			t.Fatalf("[::1] taken: %v", err)
		}
	}
	if _, err := ListenLoopback(t.Context(), 70000, nil); err == nil {
		t.Fatal("port 70000 accepted")
	}
}

// TestSameUser: on Windows a connection from this process passes the
// check; elsewhere every connection is refused.
func TestSameUser(t *testing.T) {
	t.Parallel()
	ln, err := ListenLoopback(t.Context(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	hosts := []string{"127.0.0.1"}
	if hasIPv6Loopback(t) {
		hosts = append(hosts, "::1")
	}
	for _, host := range hosts {
		got := make(chan error, 1)
		go func() {
			c, err := ln.Listener.Accept() // the raw listener: check by hand
			if err != nil {
				got <- err
				return
			}
			defer func() { _ = c.Close() }()
			got <- SameUser(c)
		}()
		c := dialHost(t, host, ln.Port())
		err = <-got
		_ = c.Close()
		// Windows and Linux look the peer up; elsewhere SameUser fails
		// closed until the macOS lookup exists.
		if lookup := runtime.GOOS == "windows" || runtime.GOOS == "linux"; lookup && err != nil {
			t.Fatalf("own connection over %s refused: %v", host, err)
		} else if !lookup && !errors.Is(err, ErrForeignPeer) {
			t.Fatalf("on %s over %s: %v", runtime.GOOS, host, err)
		}
	}
}

// hasIPv6Loopback reports whether ::1 can be bound here.
func hasIPv6Loopback(t *testing.T) bool {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func dial(t *testing.T, port int) net.Conn {
	t.Helper()
	return dialHost(t, "127.0.0.1", port)
}

func dialHost(t *testing.T, host string, port int) net.Conn {
	t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(t.Context(), "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func isReset(err error) bool {
	var op *net.OpError
	return errors.As(err, &op)
}
