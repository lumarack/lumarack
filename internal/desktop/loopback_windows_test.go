//go:build windows

package desktop

import (
	"net"
	"strconv"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// listenReuse binds host:port with SO_REUSEADDR, the way another process
// would try to take over the port.
func listenReuse(t *testing.T, host string, port int) (net.Listener, error) {
	t.Helper()
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			_ = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
		})
	}}
	return lc.Listen(t.Context(), "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}
