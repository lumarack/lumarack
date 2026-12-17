//go:build !windows && !linux

package desktop

import "net"

// SameUser refuses every connection: no peer lookup exists for this system
// yet (the macOS one needs libproc through cgo, T10.4c), so the check fails
// closed. Tests inject their own Listener.Peer.
func SameUser(net.Conn) error { return ErrForeignPeer }
