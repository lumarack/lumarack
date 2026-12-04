package discovery

import (
	"bytes"
	"context"
	"errors"
	"go/parser"
	"go/token"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	core "github.com/lumarack/lumarack/internal/core/discovery"
)

const idracRoot = `{"@odata.id":"/redfish/v1","RedfishVersion":"1.17.0","Vendor":"Dell","Product":"Integrated Dell Remote Access Controller","Oem":{"Dell":{"ManagerMACAddress":"aa:bb"}},"UUID":"x"}`

// ipmi20 is a Get Channel Authentication Capabilities reply announcing
// IPMI 1.5 and 2.0.
var ipmi20 = []byte{0x06, 0x00, 0xff, 0x07, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
	0x81, 0x1c, 0x63, 0x20, 0x00, 0x38, 0x00, 0x01, 0x97, 0x04, 0x03, 0, 0, 0, 0, 0xff}

// testProber has short timeouts so hostile cases end quickly.
func testProber(n *fakeNet) *Prober {
	return New(Config{Dialer: n, Connect: 500 * time.Millisecond, Handshake: time.Second, Read: time.Second,
		Banner: 500 * time.Millisecond, IPMI: 300 * time.Millisecond})
}

func probe(t *testing.T, p *Prober, addr string) (core.Evidence, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	return p.Probe(ctx, netip.MustParseAddr(addr), &countGate{})
}

func TestRequestBytes(t *testing.T) {
	t.Parallel()
	got := string(requestBytes(pathRedfish, netip.MustParseAddr("10.0.0.5")))
	want := "GET /redfish/v1/ HTTP/1.1\r\nHost: 10.0.0.5\r\nAccept: application/json\r\n" +
		"User-Agent: Lumarack-discovery\r\nConnection: close\r\n\r\n"
	if got != want {
		t.Errorf("redfish request = %q", got)
	}
	got = string(requestBytes("/anything?else", netip.MustParseAddr("fd00::5")))
	want = "GET / HTTP/1.1\r\nHost: [fd00::5]\r\nAccept: */*\r\nUser-Agent: Lumarack-discovery\r\nConnection: close\r\n\r\n"
	if got != want {
		t.Errorf("root request = %q", got)
	}
}

// TestNoCredentialSent (T31): whatever a device answers, it receives only
// the fixed probes: nothing on SSH, GET / on 80, GET /redfish/v1/ and
// then at most GET / on 443, and the 23 IPMI bytes. A 401 with
// WWW-Authenticate or a Set-Cookie never leads to a retry with anything.
func TestNoCredentialSent(t *testing.T) {
	t.Parallel()
	modes := []mode{normal, huge, lyingLength, drip, chunkedEver, bigHeader, unauthorized, redirect, deepJSON,
		manyTokens, wrongTypes}
	n := newFakeNet(t)
	var addrs []string
	for i, m := range modes {
		addr := "10.0.0." + strconv.Itoa(10+i)
		n.add(addr, device{ssh: "SSH-2.0-OpenSSH_9.6", http: true, https: true, root: idracRoot, title: "iDRAC",
			mode: m, ipmi: ipmi20})
		addrs = append(addrs, addr)
	}
	n.add("10.0.1.1", device{https: true, legacyOnly: true, root: idracRoot})
	n.add("10.0.1.2", device{https: true, notTLS: true})
	n.add("10.0.1.3", device{sshEndless: true})
	addrs = append(addrs, "10.0.1.1", "10.0.1.2", "10.0.1.3")
	p := testProber(n)
	for _, addr := range addrs {
		if _, err := probe(t, p, addr); err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		ip := netip.MustParseAddr(addr)
		allowed := map[int][][]byte{
			portSSH:   {nil},
			portHTTP:  {requestBytes(pathRoot, ip)},
			portHTTPS: {nil, requestBytes(pathRedfish, ip), requestBytes(pathRoot, ip)},
			portIPMI:  {ipmiRequest[:]},
		}
		for port, ok := range allowed {
			got := n.all(addr, port)
			if port == portHTTPS && len(got) > 3 || port != portHTTPS && len(got) > 1 {
				t.Errorf("%s:%d got %d connections", addr, port, len(got))
			}
			for _, b := range got {
				// A plain-text port on 443 reads the TLS ClientHello.
				hello := port == portHTTPS && len(b) > 0 && b[0] == 0x16
				if !hello && !containsBytes(ok, b) {
					t.Errorf("%s:%d received %q", addr, port, b)
				}
				for _, bad := range []string{"authorization", "cookie", "ssh-2.0-", "rakp"} {
					if bytes.Contains(bytes.ToLower(b), []byte(bad)) {
						t.Errorf("%s:%d received %q", addr, port, bad)
					}
				}
			}
		}
		// 443 sees the Redfish request first, then GET /, each once.
		var sent []string
		for _, b := range n.all(addr, portHTTPS) {
			if len(b) > 0 && b[0] != 0x16 {
				sent = append(sent, strings.Fields(string(b))[1])
			}
		}
		if len(sent) > 2 || len(sent) > 0 && sent[0] != pathRedfish || len(sent) == 2 && sent[1] != pathRoot ||
			addr == "10.0.0.16" && len(sent) != 1 { // the 401 device: nothing after it
			t.Errorf("%s: 443 requests %v", addr, sent)
		}
	}
}

func containsBytes(list [][]byte, b []byte) bool {
	for _, x := range list {
		if bytes.Equal(x, b) {
			return true
		}
	}
	return false
}

func TestProbeEvidence(t *testing.T) {
	t.Parallel()
	n := newFakeNet(t)
	n.add("10.0.0.1", device{ssh: "SSH-2.0-dropbear", https: true, root: idracRoot, ipmi: ipmi20})
	n.add("10.0.0.2", device{https: true, legacyOnly: true, title: "HPE iLO 4", server: "HPE-iLO-Server"})
	n.add("10.0.0.3", device{ssh: "SSH-2.0-OpenSSH_9.6 Ubuntu"})
	n.add("10.0.0.4", device{http: true, title: "  Supermicro\n  BMC  "})
	n.add("10.0.0.5", device{ipmi: []byte{0x06, 0x00, 0xff, 0x07, 0x00}})
	n.add("10.0.0.6", device{ipmi: ipmi20, ipmiOther: true})
	p := testProber(n)

	ev, err := probe(t, p, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if ev.Redfish == nil || ev.Redfish.Vendor != "Dell" || ev.Redfish.RedfishVersion != "1.17.0" ||
		len(ev.Redfish.OEM) != 1 || ev.Redfish.OEM[0] != "Dell" {
		t.Errorf("redfish = %+v", ev.Redfish)
	}
	if ev.IPMI != "2.0" || ev.SSHBanner != "SSH-2.0-dropbear" || ev.TLS == nil || ev.TLS.Legacy ||
		!strings.HasPrefix(ev.TLS.Fingerprint, "SHA256:") {
		t.Errorf("evidence = %+v, tls %+v", ev, ev.TLS)
	}
	row, ok := core.Fingerprint(netip.MustParseAddr("10.0.0.1"), ev)
	if !ok || row.Type != core.TypeBMC || row.Vendor != core.VendorDell || row.Suggest.Driver != "idrac" {
		t.Errorf("row = %+v", row)
	}

	ev, _ = probe(t, p, "10.0.0.2")
	if ev.TLS == nil || !ev.TLS.Legacy || ev.HTTPS == nil || ev.HTTPS.Title != "HPE iLO 4" || ev.Redfish != nil {
		t.Errorf("legacy iLO = %+v", ev)
	}
	ev, _ = probe(t, p, "10.0.0.3")
	if ev.SSHBanner != "SSH-2.0-OpenSSH_9.6 Ubuntu" || len(ev.Open) != 1 {
		t.Errorf("ssh = %+v", ev)
	}
	ev, _ = probe(t, p, "10.0.0.4")
	if ev.HTTP == nil || ev.HTTP.Title != "Supermicro BMC" {
		t.Errorf("http = %+v", ev.HTTP)
	}
	if ev, _ = probe(t, p, "10.0.0.5"); ev.IPMI != "yes" {
		t.Errorf("short rmcp = %q", ev.IPMI)
	}
	// A reply from another port is dropped by the connected socket.
	if ev, _ = probe(t, p, "10.0.0.6"); ev.IPMI != "" {
		t.Errorf("reply from another port = %q", ev.IPMI)
	}
	if ev, _ = probe(t, p, "10.0.0.99"); len(ev.Open) != 0 || ev.IPMI != "" {
		t.Errorf("nothing there = %+v", ev)
	}
}

// TestHostile (T30, T51): each hostile answer ends within the read bound
// with bounded, cleaned evidence.
func TestHostile(t *testing.T) {
	t.Parallel()
	n := newFakeNet(t)
	hostileRoot := `{"RedfishVersion":"1.0","Vendor":"\u202eDell<img src=x onerror=alert(1)>` +
		strings.Repeat("x", 500) + `","Product":"a\u0000b","Oem":{` + oemKeys(1000) + `}}`
	n.add("10.0.0.1", device{https: true, root: hostileRoot, title: "\x1b[31m<script>" + strings.Repeat("t", 5000)})
	for i, m := range []mode{huge, lyingLength, drip, chunkedEver, bigHeader, deepJSON, manyTokens, wrongTypes,
		redirect} {
		n.add("10.0.1."+strconv.Itoa(i+1), device{https: true, http: true, mode: m})
	}
	n.add("10.0.2.1", device{sshEndless: true})
	n.add("10.0.2.2", device{ipmi: bytes.Repeat([]byte{0x06}, 60000)})
	p := testProber(n)

	ev, err := probe(t, p, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if ev.Redfish == nil || !strings.HasPrefix(ev.Redfish.Vendor, "???Dell<img") || len(ev.Redfish.Vendor) != 64 ||
		ev.Redfish.Product != "a?b" || len(ev.Redfish.OEM) != maxOEM {
		t.Errorf("hostile root = %+v", ev.Redfish)
	}
	for i := range 9 {
		addr := "10.0.1." + strconv.Itoa(i+1)
		start := time.Now()
		ev, err := probe(t, p, addr)
		// Connect, handshake and read bounds: about 2 s per HTTPS probe.
		if d := time.Since(start); err != nil || d > 5*time.Second {
			t.Errorf("%s: %v after %v", addr, err, d)
		}
		if ev.Redfish != nil {
			t.Errorf("%s: parsed a root from %+v", addr, ev.Redfish)
		}
		for _, a := range []*core.HTTPAnswer{ev.HTTP, ev.HTTPS} {
			if a != nil && (len(a.Title) > core.MaxText || len(a.Server) > core.MaxText) {
				t.Errorf("%s: unbounded %+v", addr, a)
			}
		}
	}
	if ev, _ := probe(t, p, "10.0.2.1"); ev.SSHBanner != "" || len(ev.Open) != 1 {
		t.Errorf("endless banner = %+v", ev)
	}
	if ev, _ := probe(t, p, "10.0.2.2"); ev.IPMI != "" {
		t.Errorf("huge ipmi = %q", ev.IPMI)
	}
}

func oemKeys(n int) string {
	var b strings.Builder
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"k` + strconv.Itoa(i) + `":0`)
	}
	return b.String()
}

// TestDenied: refused addresses are never dialed.
func TestDenied(t *testing.T) {
	t.Parallel()
	n := newFakeNet(t)
	p := testProber(n)
	for _, a := range []string{"127.0.0.1", "169.254.169.254", "100.100.100.200", "::1", "fe80::1", "224.0.0.1",
		"0.0.0.1", "255.255.255.255", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "fd00:ec2::254"} {
		if _, err := probe(t, p, a); !errors.Is(err, errDenied) {
			t.Errorf("%s: %v", a, err)
		}
	}
	if d := n.dials.Load(); d != 0 {
		t.Errorf("%d dials", d)
	}
}

// TestProbeCancel: cancelling ends every probe at once, with no dial
// left in flight.
func TestProbeCancel(t *testing.T) {
	t.Parallel()
	n := newFakeNet(t)
	n.add("10.0.0.1", device{silent: true})
	n.add("10.0.0.2", device{https: true, http: true, mode: drip})
	p := New(Config{Dialer: n}) // default, long timeouts
	for _, addr := range []string{"10.0.0.1", "10.0.0.2"} {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(300*time.Millisecond, cancel)
		start := time.Now()
		_, err := p.Probe(ctx, netip.MustParseAddr(addr), &countGate{})
		if d := time.Since(start); !errors.Is(err, context.Canceled) || d > 1300*time.Millisecond {
			t.Errorf("%s: %v after %v", addr, err, d)
		}
		if f := n.inFlight.Load(); f != 0 {
			t.Errorf("%s: %d dials in flight", addr, f)
		}
	}
}

// TestGateCounts: every dial and datagram waits on the gate first.
func TestGateCounts(t *testing.T) {
	t.Parallel()
	n := newFakeNet(t)
	n.add("10.0.0.1", device{ssh: "SSH-2.0-x", http: true, https: true, root: idracRoot, ipmi: ipmi20})
	g := &countGate{}
	if _, err := testProber(n).Probe(t.Context(), netip.MustParseAddr("10.0.0.1"), g); err != nil {
		t.Fatal(err)
	}
	if g.n.Load() != n.dials.Load() || g.n.Load() != 4 {
		t.Errorf("gate %d, dials %d", g.n.Load(), n.dials.Load())
	}
}

func TestIPMIVersion(t *testing.T) {
	t.Parallel()
	v15 := bytes.Clone(ipmi20)
	v15[22] = 0x17
	bad := bytes.Clone(ipmi20)
	bad[20] = 0xc1
	for _, c := range []struct {
		in   []byte
		want string
	}{{ipmi20, "2.0"}, {v15, "1.5"}, {bad, "yes"}, {ipmi20[:10], "yes"}, {[]byte{1, 2, 3, 4, 5}, ""}, {nil, ""}} {
		if got := ipmiVersion(c.in); got != c.want {
			t.Errorf("ipmiVersion(% x) = %q, want %q", c.in, got, c.want)
		}
	}
	if len(ipmiRequest) != 23 {
		t.Fatal("request length")
	}
	sum := 0
	for _, b := range ipmiRequest[17:] {
		sum += int(b)
	}
	if sum%256 != 0 || (int(ipmiRequest[14])+int(ipmiRequest[15])+int(ipmiRequest[16]))%256 != 0 {
		t.Error("checksums")
	}
}

// TestNoSecretsImports: the probe package never imports the vault or
// credentials, so it holds nothing it could send (T31).
func TestNoSecretsImports(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range af.Imports {
			for _, bad := range []string{"core/vault", "core/credential", "core/auth", "bmc/session"} {
				if strings.Contains(imp.Path.Value, bad) {
					t.Errorf("%s imports %s", f, imp.Path.Value)
				}
			}
		}
	}
}
