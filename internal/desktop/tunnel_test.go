package desktop

import (
	"io"
	"log/slog"
	"net"
	"testing"
	"time"
)

// The tunnel's listener is on 127.0.0.2 and takes this user's own
// connections (R0.11, T124).
func TestListenTunnel(t *testing.T) {
	t.Parallel()
	ln, err := ListenTunnel(t.Context(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if ip := ln.Addr().(*net.TCPAddr).IP.String(); ip != "127.0.0.2" {
		t.Fatal(ip)
	}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("ok"))
		_ = c.Close()
	}()
	var d net.Dialer
	c, err := d.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	got, err := io.ReadAll(c)
	if string(got) != "ok" {
		t.Fatalf("%q %v", got, err)
	}
}
