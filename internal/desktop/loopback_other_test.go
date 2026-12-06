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
