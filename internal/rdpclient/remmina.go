package rdpclient

import (
	"net"
	"strconv"
	"strings"

	"github.com/lumarack/lumarack/internal/core/remotex"
)

// remminaProfile is the connection file Remmina is started with. Its
// defaults share the clipboard, so every sharing setting is written out
// (T123); there is no password, and the server's certificate is not waved
// through. Remmina has no switch for all drives, so none is shared. The
// values were checked by remotex.RDPFile, which refuses line breaks.
func remminaProfile(s remotex.RDPSettings) []byte {
	off := func(shared bool) string {
		if shared {
			return "0"
		}
		return "1"
	}
	on := func(shared bool) string {
		if shared {
			return "1"
		}
		return "0"
	}
	return []byte(strings.Join([]string{
		"[remmina]",
		"name=Lumarack",
		"protocol=RDP",
		"server=" + address(s),
		"username=" + s.Username,
		"domain=" + s.Domain,
		"disableclipboard=" + off(s.Share.Clipboard),
		"shareprinter=" + on(s.Share.Printers),
		"sharefolder=",
		"sharesmartcard=0",
		"shareserial=0",
		"shareparallel=0",
		"sound=off",
		"microphone=",
		"cert_ignore=0",
		"ignore-tls-errors=0",
		"",
	}, "\n"))
}

// address is host:port.
func address(s remotex.RDPSettings) string { return net.JoinHostPort(s.Address, strconv.Itoa(s.Port)) }
