package remotex

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/lumarack/lumarack/internal/core/inventory"
)

func rdpText(t testing.TB, b []byte) []string {
	t.Helper()
	if len(b)%2 != 0 || len(b) < 2 || b[0] != 0xFF || b[1] != 0xFE {
		t.Fatalf("not UTF-16 with a byte order mark")
	}
	u := make([]uint16, len(b)/2-1)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2+2*i:])
	}
	return strings.Split(strings.TrimSuffix(string(utf16.Decode(u)), "\r\n"), "\r\n")
}

func TestRDPFileDefaults(t *testing.T) {
	t.Parallel()
	b, err := RDPFile(RDPSettings{Address: "fd00::7", Port: 3389, Username: "Jörg Admin", Domain: "corp.example"})
	if err != nil {
		t.Fatal(err)
	}
	got := rdpText(t, b)
	have := map[string]bool{}
	for _, l := range got {
		have[l] = true
		if strings.Contains(strings.ToLower(l), "password") {
			t.Errorf("a password line: %q", l)
		}
	}
	for _, want := range []string{"full address:s:[fd00::7]:3389", "redirectclipboard:i:0", "redirectprinters:i:0",
		"redirectdrives:i:0", "drivestoredirect:s:", "redirectsmartcards:i:0", "devicestoredirect:s:",
		"authentication level:i:2", "username:s:Jörg Admin", "domain:s:corp.example"} {
		if !have[want] {
			t.Errorf("missing %q", want)
		}
	}
	b, err = RDPFile(RDPSettings{Address: "h1", Port: 1, Share: inventory.Share{Drives: true, Clipboard: true}})
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rdpText(t, b), "\n")
	for _, want := range []string{"redirectdrives:i:1", "drivestoredirect:s:*", "redirectclipboard:i:1", "redirectprinters:i:0"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestRDPFileRefuses(t *testing.T) {
	t.Parallel()
	for _, s := range []RDPSettings{
		{Address: "", Port: 1}, {Address: "a b", Port: 1}, {Address: "h\r\nredirectdrives:i:1", Port: 1},
		{Address: "h", Port: 0}, {Address: "h", Port: 70000}, {Address: "fe80::1%eth0", Port: 1},
		{Address: "h", Port: 1, Username: "u\nredirectdrives:i:1"}, {Address: "h", Port: 1, Username: `d\u`},
		{Address: "h", Port: 1, Username: "u\u2028x"}, {Address: "h", Port: 1, Domain: "d\r\nx"},
	} {
		if b, err := RDPFile(s); err == nil {
			t.Errorf("%+v accepted: %q", s, rdpText(t, b))
		}
	}
}

// FuzzRDPFile: whatever the values, the file holds the fixed lines, at most
// one user name and one domain, and shares nothing that was not chosen.
func FuzzRDPFile(f *testing.F) {
	f.Add("host.example", 3389, "admin", "corp")
	f.Add("10.0.0.1", 1, "a\rb", "x\ny")
	f.Fuzz(func(t *testing.T, addr string, port int, user, domain string) {
		b, err := RDPFile(RDPSettings{Address: addr, Port: port, Username: user, Domain: domain})
		if err != nil {
			return
		}
		lines := rdpText(t, b)
		if len(lines) > 23 {
			t.Fatalf("%d lines", len(lines))
		}
		for _, l := range lines {
			if strings.ContainsAny(l, "\r\n\x00") {
				t.Fatalf("broken line %q", l)
			}
			if strings.HasPrefix(l, "redirect") && !strings.HasSuffix(l, ":i:0") {
				t.Fatalf("shares something: %q", l)
			}
		}
	})
}
