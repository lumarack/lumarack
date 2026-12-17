//go:build linux

package desktop

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// maxProcNetBytes bounds the table read: a few hundred thousand sockets.
const maxProcNetBytes = 32 << 20

// SameUser is the peer check of ListenLoopback (T61, T10.4 Decision 4): the
// uid column of the peer's own row in /proc/net/tcp (IPv4) or
// /proc/net/tcp6 must equal this process's uid. Both ends of a loopback
// connection are in the table, so the match is directional: the row's
// local address is the peer's and its remote address is the listener's. A
// missing row, more than one row with different uids or an unreadable file
// is a refusal.
func SameUser(c net.Conn) error {
	listener, lok := addrPort(c.LocalAddr())
	peer, pok := addrPort(c.RemoteAddr())
	if !lok || !pok || !listener.Addr().IsLoopback() || !peer.Addr().IsLoopback() || listener.Addr().Is4() != peer.Addr().Is4() {
		return ErrForeignPeer
	}
	file := "/proc/net/tcp6"
	if peer.Addr().Is4() {
		file = "/proc/net/tcp"
	}
	f, err := os.Open(file) // #nosec G304 -- a fixed path
	if err != nil {
		return fmt.Errorf("%w (reading %s: %w)", ErrForeignPeer, file, err)
	}
	defer func() { _ = f.Close() }()
	uid, err := peerUID(io.LimitReader(f, maxProcNetBytes), peer, listener)
	if err != nil {
		return err
	}
	if uid != uint32(os.Getuid()) { // #nosec G115 -- a uid
		return ErrForeignPeer
	}
	return nil
}

func addrPort(a net.Addr) (netip.AddrPort, bool) {
	t, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := t.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

// peerUID reads a /proc/net/tcp[6] table and returns the uid of the row
// whose local address is local and remote address is remote. Rows that do
// not match are ignored, so a table holding only the listener's own row
// finds nothing (ErrForeignPeer); matching rows with different uids are
// refused.
func peerUID(r io.Reader, local, remote netip.AddrPort) (uint32, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	var uid uint32
	found := false
	for first := true; sc.Scan(); first = false {
		if first {
			continue // header
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		l, err1 := parseProcAddr(f[1])
		rem, err2 := parseProcAddr(f[2])
		if err1 != nil || err2 != nil || l != local || rem != remote {
			continue
		}
		// Only a live connection: a closed one becomes a TIME_WAIT or
		// FIN_WAIT2 row that prints uid 0 and inode 0.
		if f[3] != "01" || f[9] == "0" {
			return 0, ErrForeignPeer
		}
		u, err := strconv.ParseUint(f[7], 10, 32)
		if err != nil {
			return 0, ErrForeignPeer
		}
		if found && uint32(u) != uid {
			return 0, ErrForeignPeer
		}
		uid, found = uint32(u), true
	}
	if err := sc.Err(); err != nil {
		return 0, fmt.Errorf("%w (reading the table: %w)", ErrForeignPeer, err)
	}
	if !found {
		return 0, ErrForeignPeer
	}
	return uid, nil
}

// parseProcAddr reads "0100007F:1F90" (IPv4) or the 32-hex-digit IPv6 form:
// the address as 32-bit words in host byte order (little endian on every
// platform Lumarack builds for), then ":", then the port in hex.
func parseProcAddr(s string) (netip.AddrPort, error) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, errors.New("malformed address")
	}
	b, err := hex.DecodeString(host)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return netip.AddrPort{}, errors.New("malformed address")
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}, errors.New("malformed port")
	}
	for i := 0; i+4 <= len(b); i += 4 {
		binary.BigEndian.PutUint32(b[i:], binary.LittleEndian.Uint32(b[i:]))
	}
	a, _ := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(a.Unmap(), uint16(p)), nil
}
