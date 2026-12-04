package discovery

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Hostile answer modes of a fake device's HTTP and HTTPS ports.
type mode int

const (
	normal       mode = iota
	huge              // 10 MiB body
	lyingLength       // Content-Length 1,000,000, 10 bytes sent, then silence
	drip              // one byte every 50 ms
	chunkedEver       // chunks without end
	bigHeader         // a 100 KiB header line
	unauthorized      // 401 with WWW-Authenticate: Basic and Set-Cookie
	redirect          // 302 to another host
	deepJSON          // depth 10,000
	manyTokens        // 20,000 tokens under the body cap
	wrongTypes        // RedfishVersion as a number
)

// device is a fake device. Ports without a flag refuse connections.
type device struct {
	ssh        string // banner line; "" means no SSH
	sshEndless bool   // a banner with no end of line, forever
	http       bool   // port 80
	https      bool   // port 443
	legacyOnly bool   // 443 speaks TLS 1.2 with RSA key exchange only
	root       string // body of /redfish/v1/; "" answers 404
	title      string // <title> of /
	server     string // Server header
	mode       mode
	ipmi       []byte // reply to the IPMI request; nil means none
	ipmiOther  bool   // reply from another port
	silent     bool   // every dial hangs until its context ends
	notTLS     bool   // 443 accepts and answers plain text
}

// fakeNet maps scanned addresses to fake devices on loopback, and records
// every byte each device receives, per address and port: TCP data per
// connection (decrypted, for TLS) and UDP datagrams.
type fakeNet struct {
	t        *testing.T
	mu       sync.Mutex
	devs     map[netip.Addr]*device
	ports    map[string]string // "addr:port" → loopback listener
	received map[string][][]byte
	dialedTo map[netip.Addr]bool
	dials    atomic.Int64
	inFlight atomic.Int64
	ecCert   tls.Certificate
	rsaCert  *tls.Certificate
}

func newFakeNet(t *testing.T) *fakeNet {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeNet{t: t, devs: map[netip.Addr]*device{}, ports: map[string]string{},
		received: map[string][][]byte{}, dialedTo: map[netip.Addr]bool{}, ecCert: selfSigned(t, key)}
}

func selfSigned(t *testing.T, key crypto.Signer) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bmc.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// add starts d's listeners for addr.
func (n *fakeNet) add(addr string, d device) {
	n.t.Helper()
	a := netip.MustParseAddr(addr)
	n.mu.Lock()
	n.devs[a] = &d
	n.mu.Unlock()
	if d.ssh != "" || d.sshEndless {
		n.listen(a, portSSH, func(c net.Conn, rec func([]byte)) { serveSSH(&recConn{c, rec}, d) })
	}
	if d.http {
		n.listen(a, portHTTP, func(c net.Conn, rec func([]byte)) { serveHTTP(&recConn{c, rec}, d) })
	}
	if d.https {
		cfg := &tls.Config{Certificates: []tls.Certificate{n.ecCert}}
		if d.legacyOnly {
			cfg = &tls.Config{Certificates: []tls.Certificate{n.rsa()}, MinVersion: tls.VersionTLS12,
				MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}} //nolint:gosec // G402: a legacy-only fake BMC
		}
		n.listen(a, portHTTPS, func(c net.Conn, rec func([]byte)) {
			if d.notTLS {
				serveHTTP(&recConn{c, rec}, d)
				return
			}
			tc := tls.Server(c, cfg)
			hctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if tc.HandshakeContext(hctx) != nil {
				return
			}
			serveHTTP(&recConn{tc, rec}, d) // records the decrypted bytes
		})
	}
	if d.ipmi != nil {
		n.listenUDP(a, d)
	}
}

func (n *fakeNet) rsa() tls.Certificate {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.rsaCert == nil {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			n.t.Fatal(err)
		}
		c := selfSigned(n.t, key)
		n.rsaCert = &c
	}
	return *n.rsaCert
}

func key(a netip.Addr, port int) string { return netip.AddrPortFrom(a, uint16(port)).String() } //nolint:gosec // G115: fixed ports

func (n *fakeNet) record(k string) func([]byte) {
	n.mu.Lock()
	i := len(n.received[k])
	n.received[k] = append(n.received[k], nil)
	n.mu.Unlock()
	return func(b []byte) {
		n.mu.Lock()
		n.received[k][i] = append(n.received[k][i], b...)
		n.mu.Unlock()
	}
}

// listen serves one TCP port of a device. serve gets the connection and
// a recorder for one connection, and records what it reads through it.
func (n *fakeNet) listen(a netip.Addr, port int, serve func(net.Conn, func([]byte))) {
	l, err := (&net.ListenConfig{}).Listen(n.t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(func() { _ = l.Close() })
	k := key(a, port)
	n.mu.Lock()
	n.ports[k] = l.Addr().String()
	n.mu.Unlock()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				serve(c, n.record(k))
			}()
		}
	}()
}

// recConn records every byte read from it.
type recConn struct {
	net.Conn
	rec func([]byte)
}

func (c *recConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.rec(b[:n])
	return n, err
}

func (n *fakeNet) listenUDP(a netip.Addr, d device) {
	pc, err := (&net.ListenConfig{}).ListenPacket(n.t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(func() { _ = pc.Close() })
	other, err := (&net.ListenConfig{}).ListenPacket(n.t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(func() { _ = other.Close() })
	k := key(a, portIPMI)
	n.mu.Lock()
	n.ports["udp "+k] = pc.LocalAddr().String()
	n.mu.Unlock()
	go func() {
		buf := make([]byte, 65536)
		for {
			m, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			n.record(k)(buf[:m])
			if d.ipmiOther {
				_, _ = other.WriteTo(d.ipmi, from)
			} else {
				_, _ = pc.WriteTo(d.ipmi, from)
			}
		}
	}()
}

// DialContext dials the fake device behind address, or fails as a closed
// port. Silent devices hang until ctx ends.
func (n *fakeNet) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	n.dials.Add(1)
	n.inFlight.Add(1)
	defer n.inFlight.Add(-1)
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, fmt.Errorf("fake: bad address %q", address)
	}
	n.mu.Lock()
	n.dialedTo[ap.Addr()] = true
	d := n.devs[ap.Addr()]
	k := ap.String()
	if network == "udp" {
		k = "udp " + k
	}
	target, ok := n.ports[k]
	n.mu.Unlock()
	if d != nil && d.silent {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if !ok {
		if network == "udp" {
			// A UDP "connect" succeeds; nothing answers.
			return (&net.Dialer{}).DialContext(ctx, "udp", "127.0.0.1:9")
		}
		return nil, syscall.ECONNREFUSED
	}
	return (&net.Dialer{}).DialContext(ctx, network, target)
}

// dialed reports whether any dial went to addr.
func (n *fakeNet) dialed(addr string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.dialedTo[netip.MustParseAddr(addr)]
}

// all returns everything received on addr's port, one entry per
// connection or datagram.
func (n *fakeNet) all(addr string, port int) [][]byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out [][]byte
	for _, b := range n.received[key(netip.MustParseAddr(addr), port)] {
		out = append(out, bytes.Clone(b))
	}
	return out
}

func serveSSH(c net.Conn, d device) {
	if d.sshEndless {
		for {
			if _, err := c.Write(bytes.Repeat([]byte("A"), 512)); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	_, _ = io.WriteString(c, d.ssh+"\r\n")
	_, _ = io.Copy(io.Discard, c)
}

// serveHTTP reads one request (recorded by the connection), answers it by
// d's mode and keeps reading until the client closes.
func serveHTTP(c net.Conn, d device) {
	var req []byte
	buf := make([]byte, 1024)
	for !bytes.Contains(req, []byte("\r\n\r\n")) && len(req) < 8192 {
		m, err := c.Read(buf)
		req = append(req, buf[:m]...)
		if err != nil {
			return
		}
	}
	path := strings.Fields(string(req))[1]
	write := func(s string) bool {
		_, err := io.WriteString(c, s)
		return err == nil
	}
	server := "Server: " + d.server + "\r\n"
	switch d.mode {
	case huge:
		write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n")
		chunk := strings.Repeat("x", 64<<10)
		for range 160 {
			if !write(chunk) {
				return
			}
		}
	case lyingLength:
		write("HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n0123456789")
	case drip:
		write("HTTP/1.1 200 OK\r\n")
		for write("X") {
			time.Sleep(50 * time.Millisecond)
		}
		return
	case chunkedEver:
		write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
		for write("1\r\na\r\n") {
		}
		return
	case bigHeader:
		write("HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("b", 100<<10) + "\r\n\r\n")
	case unauthorized:
		write("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"bmc\"\r\nSet-Cookie: sid=abc\r\n" +
			"Content-Length: 0\r\n\r\n")
	case redirect:
		write("HTTP/1.1 302 Found\r\nLocation: https://evil.example/login\r\nContent-Length: 0\r\n\r\n")
	default:
		body, ctype, status := "<html><head><title>"+d.title+"</title></head></html>", "text/html", "200 OK"
		if path == pathRedfish {
			switch {
			case d.mode == deepJSON:
				body = strings.Repeat(`{"a":`, 10000) + "1" + strings.Repeat("}", 10000)
			case d.mode == manyTokens:
				body = `{"RedfishVersion":"1.0","x":[` + strings.Repeat("0,", 20000) + `0]}`
			case d.mode == wrongTypes:
				body = `{"RedfishVersion":16,"Vendor":["Dell"]}`
			case d.root != "":
				body = d.root
			default:
				body, status = "not found", "404 Not Found"
			}
			ctype = "application/json; charset=utf-8"
		}
		write("HTTP/1.1 " + status + "\r\n" + server + "Content-Type: " + ctype + "\r\nContent-Length: " +
			strconv.Itoa(len(body)) + "\r\n\r\n" + body)
	}
	_, _ = io.Copy(io.Discard, c)
}

// countGate admits every attempt and counts them.
type countGate struct{ n atomic.Int64 }

func (g *countGate) Wait(ctx context.Context) error {
	g.n.Add(1)
	return ctx.Err()
}
