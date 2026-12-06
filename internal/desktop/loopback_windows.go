//go:build windows

package desktop

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// soExclusiveAddrUse is SO_EXCLUSIVEADDRUSE, ~SO_REUSEADDR: no other
// socket, of any user, can bind the port while this one is open (T65).
const soExclusiveAddrUse = ^windows.SO_REUSEADDR

const (
	// tcpTableOwnerPIDConnections is TCP_TABLE_OWNER_PID_CONNECTIONS.
	tcpTableOwnerPIDConnections = 4
	afInet                      = 2
	afInet6                     = 23
	errInsufficientBuffer       = 122
	// maxTCPTableBytes bounds the table read: about 170,000 rows.
	maxTCPTableBytes = 4 << 20
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

func listenExclusive(ctx context.Context, network, address string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, soExclusiveAddrUse, 1)
		}); err != nil {
			return err
		}
		if serr != nil {
			return fmt.Errorf("setting SO_EXCLUSIVEADDRUSE: %w", serr)
		}
		return nil
	}}
	return lc.Listen(ctx, network, address)
}

func portInUse(err error) bool {
	return errors.Is(err, windows.WSAEADDRINUSE) || errors.Is(err, windows.WSAEACCES)
}

// noIPv6Loopback: the computer has no ::1 to bind, so no one can.
func noIPv6Loopback(err error) bool {
	return errors.Is(err, windows.WSAEADDRNOTAVAIL) || errors.Is(err, windows.WSAEAFNOSUPPORT)
}

// SameUser is the peer check of ListenLoopback (T8.D2 Decision 5): the
// process that owns the client side of a loopback connection, over IPv4 or
// IPv6, must run as the same Windows user as this process. Another user's
// process cannot be opened for its token, so it is refused; so is a
// connection whose client row is gone.
func SameUser(c net.Conn) error {
	local, lok := addrPort(c.LocalAddr())
	remote, rok := addrPort(c.RemoteAddr())
	if !lok || !rok || !local.Addr().IsLoopback() || !remote.Addr().IsLoopback() || local.Addr().Is4() != remote.Addr().Is4() {
		return ErrForeignPeer
	}
	pid, err := ownerPID(remote, local)
	if err != nil {
		return err
	}
	return sameUserPID(pid)
}

func addrPort(a net.Addr) (netip.AddrPort, bool) {
	t, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := t.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

// tcpLayout describes MIB_TCPTABLE_OWNER_PID (IPv4) or
// MIB_TCP6TABLE_OWNER_PID (IPv6): a row count, then rows of rowSize bytes.
// Offsets are into a row; addresses and ports are in network order, ports
// in the low 16 bits of their DWORD.
type tcpLayout struct {
	family                                            uintptr
	rowSize, addrLen                                  int
	localAddr, localPort, remoteAddr, remotePort, pid int
}

var (
	// MIB_TCPROW_OWNER_PID: state, local addr, port, remote addr, port, pid.
	layout4 = tcpLayout{family: afInet, rowSize: 24, addrLen: 4, localAddr: 4, localPort: 8, remoteAddr: 12, remotePort: 16, pid: 20}
	// MIB_TCP6ROW_OWNER_PID: local addr[16], scope, port, remote addr[16],
	// scope, port, state, pid.
	layout6 = tcpLayout{family: afInet6, rowSize: 56, addrLen: 16, localAddr: 0, localPort: 20, remoteAddr: 24, remotePort: 44, pid: 52}
)

// ownerPID finds the process whose connection runs from local to remote.
func ownerPID(local, remote netip.AddrPort) (uint32, error) {
	l := layout4
	if !local.Addr().Is4() {
		l = layout6
	}
	if err := procGetExtendedTCPTable.Find(); err != nil {
		return 0, fmt.Errorf("finding GetExtendedTcpTable: %w", err)
	}
	size := uint32(64 << 10)
	for range 4 {
		buf := make([]byte, size)
		//nolint:gosec // G103: the documented GetExtendedTcpTable call; buf outlives it
		r, _, _ := procGetExtendedTCPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0,
			l.family, tcpTableOwnerPIDConnections, 0)
		if r == errInsufficientBuffer {
			if size > maxTCPTableBytes {
				return 0, errors.New("the TCP table is too large")
			}
			size += 4 << 10 // room for connections opened meanwhile
			continue
		}
		if r != 0 {
			return 0, fmt.Errorf("GetExtendedTcpTable: %w", syscall.Errno(r))
		}
		return findRow(l, buf[:min(int(size), len(buf))], local, remote)
	}
	return 0, errors.New("the TCP table kept growing")
}

// findRow reads a table in layout l and returns the PID of the row from
// local to remote.
func findRow(l tcpLayout, buf []byte, local, remote netip.AddrPort) (uint32, error) {
	if len(buf) < 4 {
		return 0, ErrForeignPeer
	}
	n := int(binary.LittleEndian.Uint32(buf))
	if n < 0 || n > (len(buf)-4)/l.rowSize {
		return 0, errors.New("the TCP table is malformed")
	}
	for i := range n {
		row := buf[4+i*l.rowSize : 4+(i+1)*l.rowSize]
		if l.addr(row, l.localAddr, l.localPort) == local && l.addr(row, l.remoteAddr, l.remotePort) == remote {
			pid := binary.LittleEndian.Uint32(row[l.pid : l.pid+4])
			if pid == 0 || pid == 4 {
				return 0, ErrForeignPeer // idle or system
			}
			return pid, nil
		}
	}
	return 0, ErrForeignPeer
}

func (l tcpLayout) addr(row []byte, at, portAt int) netip.AddrPort {
	a, _ := netip.AddrFromSlice(row[at : at+l.addrLen])
	return netip.AddrPortFrom(a, uint16(row[portAt])<<8|uint16(row[portAt+1]))
}

// sameUserPID compares the user of process pid with this process's user.
func sameUserPID(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ErrForeignPeer // another user's process cannot be opened
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return ErrForeignPeer
	}
	defer func() { _ = tok.Close() }()
	them, err := tok.GetTokenUser()
	if err != nil {
		return ErrForeignPeer
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("reading this process's user: %w", err)
	}
	if !windows.EqualSid(them.User.Sid, me.User.Sid) {
		return ErrForeignPeer
	}
	return nil
}
