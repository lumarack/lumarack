//go:build !windows

package desktop

import (
	"context"
	"errors"
	"net"
	"syscall"
)

func listenExclusive(ctx context.Context, network, address string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, network, address)
}

func portInUse(err error) bool { return errors.Is(err, syscall.EADDRINUSE) }

// noIPv6Loopback: the computer has no ::1 to bind, so no one can.
func noIPv6Loopback(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT)
}

// SameUser refuses every connection: the desktop is Windows only in
// v1.1, and tests inject their own Listener.Peer.
func SameUser(net.Conn) error { return ErrForeignPeer }
