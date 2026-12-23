package remotex

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/lumarack/lumarack/internal/core/inventory"
)

// ErrRDPValue refuses a value that may not enter an .rdp file.
var ErrRDPValue = errors.New("not a value for an .rdp file")

var rdpHostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// RDPSettings is what an .rdp file is built from.
type RDPSettings struct {
	Address  string
	Port     int
	Username string
	Domain   string
	Share    inventory.Share
}

// RDPFile is an .rdp file for s, as UTF-16 with a byte order mark, which is
// what Windows' own client writes. Every value is checked here again, so
// that none can add a line, and so a setting (T122). The keys are fixed:
// nothing of this computer is shared unless chosen, the server's identity
// is checked, and there is never a password (T123).
func RDPFile(s RDPSettings) ([]byte, error) {
	host := s.Address
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return nil, ErrRDPValue
		}
		host = ip.String()
	} else if !rdpHostName.MatchString(host) {
		return nil, ErrRDPValue
	}
	if s.Port < 1 || s.Port > 65535 || !inventory.ValidRemoteUsername(s.Username) || !inventory.ValidRemoteDomain(s.Domain) {
		return nil, ErrRDPValue
	}
	onOff := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	drives := ""
	if s.Share.Drives {
		drives = "*"
	}
	lines := []string{
		"full address:s:" + net.JoinHostPort(host, strconv.Itoa(s.Port)),
		"redirectclipboard:i:" + onOff(s.Share.Clipboard),
		"redirectprinters:i:" + onOff(s.Share.Printers),
		"redirectdrives:i:" + onOff(s.Share.Drives),
		"drivestoredirect:s:" + drives,
		"redirectsmartcards:i:0",
		"redirectcomports:i:0",
		"redirectposdevices:i:0",
		"redirectlocation:i:0",
		"redirectwebauthn:i:0",
		"devicestoredirect:s:",
		"usbdevicestoredirect:s:",
		"camerastoredirect:s:",
		"audiocapturemode:i:0",
		// Warn, and let the user decide, when the server cannot be verified.
		"authentication level:i:2",
		"enablecredsspsupport:i:1",
		"negotiate security layer:i:1",
		"prompt for credentials:i:1",
		"screen mode id:i:2",
		"use multimon:i:0",
		"autoreconnection enabled:i:0",
	}
	if s.Username != "" {
		lines = append(lines, "username:s:"+s.Username)
	}
	if s.Domain != "" {
		lines = append(lines, "domain:s:"+s.Domain)
	}
	units := utf16.Encode([]rune("\uFEFF" + strings.Join(lines, "\r\n") + "\r\n"))
	out := make([]byte, 0, 2*len(units))
	for _, u := range units {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out, nil
}
