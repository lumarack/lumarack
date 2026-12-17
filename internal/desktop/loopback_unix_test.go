//go:build !windows

package desktop

import (
	"net"
	"strconv"
	"testing"
)

// listenReuse binds host:port again.
func listenReuse(t *testing.T, host string, port int) (net.Listener, error) {
	t.Helper()
	var lc net.ListenConfig
	return lc.Listen(t.Context(), "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}

// TestWildcardCannotShareLoopbackPort: another socket with SO_REUSEADDR
// must not bind the wildcard address on the listener's port (T92).
func TestWildcardCannotShareLoopbackPort(t *testing.T) {
	t.Parallel()
	ln, err := ListenLoopback(t.Context(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	other, err := listenReuse(t, "0.0.0.0", ln.Port())
	if err == nil {
		_ = other.Close()
		t.Fatal("a wildcard socket shared the port")
	}
}
