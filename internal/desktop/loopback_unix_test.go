//go:build !windows

package desktop

import (
	"net"
	"runtime"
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
	if runtime.GOOS == "darwin" {
		// BSD socket rules let a wildcard bind with SO_REUSEADDR sit beside
		// a bind to a specific address, so this cannot be refused on macOS
		// (found when the macOS CI job first ran, 2026-12-17). Connections
		// to 127.0.0.1:<port> still reach the more specific listener. To be
		// examined on a Mac in T10.4c (T92).
		t.Skip("BSD allows a wildcard bind beside a specific one; see docs/tasks/T10.4-desktop-macos-linux.md")
	}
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
