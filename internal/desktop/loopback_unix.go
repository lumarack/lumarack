//go:build !windows

package desktop

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
)

// listenExclusive binds with SO_REUSEADDR cleared (Go sets it on every Unix
// listener, and BSD rules would then let another socket take the wildcard
// address on our port) and SO_REUSEPORT never set, so no other user can
// take the port while it is open; SO_EXCLUSIVEADDRUSE has no equivalent to
// add (T10.4 Decision 4, T92). Control runs after Go's defaults and before
// bind.
func listenExclusive(ctx context.Context, network, address string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 0) // #nosec G115 -- a descriptor
		}); err != nil {
			return err
		}
		if serr != nil {
			return fmt.Errorf("clearing SO_REUSEADDR: %w", serr)
		}
		return nil
	}}
	return lc.Listen(ctx, network, address)
}

func portInUse(err error) bool { return errors.Is(err, syscall.EADDRINUSE) }

// noIPv6Loopback: the computer has no ::1 to bind, so no one can.
func noIPv6Loopback(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT)
}
