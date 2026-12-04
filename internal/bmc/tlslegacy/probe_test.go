package tlslegacy

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// probeServer serves TLS (or plain text when cfg is nil) on loopback,
// answers each connection with answer and records what it read.
type probeServer struct {
	addr string
	mu   sync.Mutex
	got  [][]byte
}

func newProbeServer(t *testing.T, cfg *tls.Config, answer string) *probeServer {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s := &probeServer{addr: l.Addr().String()}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				rw := net.Conn(c)
				if cfg != nil {
					tc := tls.Server(c, cfg)
					if tc.HandshakeContext(context.Background()) != nil {
						return
					}
					rw = tc
				}
				buf := make([]byte, 4096)
				n, _ := rw.Read(buf)
				s.mu.Lock()
				s.got = append(s.got, bytes.Clone(buf[:n]))
				s.mu.Unlock()
				_, _ = io.WriteString(rw, answer)
			}()
		}
	}()
	return s
}

// dialTo sends every dial to one loopback address, or refuses it.
type dialTo string

func (d dialTo) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	if d == "" {
		return nil, syscall.ECONNREFUSED
	}
	return (&net.Dialer{}).DialContext(ctx, network, string(d))
}

func TestProbeTLS(t *testing.T) {
	t.Parallel()
	ec := selfSigned(t, ecKey(t, elliptic.P256()), 1)
	rsaKey, _, _ := rsaKeys(t)
	rsaCert := selfSigned(t, rsaKey, 2)
	req := []byte("GET / HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n")
	dev := netip.MustParseAddrPort("10.0.0.5:443")

	modern := newProbeServer(t, serverConfig(ec, "tls13"), "HTTP/1.1 200 OK\r\n\r\nhello")
	res, err := ProbeTLS(t.Context(), ProbeConfig{Dialer: dialTo(modern.addr), Addr: dev, Request: req})
	if err != nil || res.Profile != Modern || string(res.Response) != "HTTP/1.1 200 OK\r\n\r\nhello" ||
		res.Fingerprint != Fingerprint(ec.Leaf) || res.KeyType == "" || res.Version != "TLS 1.3" {
		t.Fatalf("modern: %v %+v", err, res)
	}
	if len(modern.got) != 1 || !bytes.Equal(modern.got[0], req) {
		t.Errorf("modern received %q", modern.got)
	}

	legacy := newProbeServer(t, serverConfig(rsaCert, "rsakex12"), strings.Repeat("z", 1000))
	res, err = ProbeTLS(t.Context(), ProbeConfig{Dialer: dialTo(legacy.addr), Addr: dev, Request: req, MaxRead: 100})
	if err != nil || res.Profile != Legacy || len(res.Response) != 100 {
		t.Fatalf("legacy: %v %+v", err, res)
	}
	// A profile hint tries that profile alone.
	if _, err := ProbeTLS(t.Context(), ProbeConfig{Dialer: dialTo(legacy.addr), Addr: dev, Request: req,
		Profile: Modern}); !errors.Is(err, ErrHandshake) {
		t.Errorf("modern-only against legacy: %v", err)
	}

	plain := newProbeServer(t, nil, "SSH-2.0-x\r\n")
	if _, err := ProbeTLS(t.Context(), ProbeConfig{Dialer: dialTo(plain.addr), Addr: dev, Request: req}); !errors.Is(err, ErrHandshake) {
		t.Errorf("plain text: %v", err)
	}
	// Neither handshake wrote the request to the plain-text port.
	for _, b := range plain.got {
		if bytes.Contains(b, []byte("GET")) {
			t.Errorf("plain port received %q", b)
		}
	}
	if _, err := ProbeTLS(t.Context(), ProbeConfig{Dialer: dialTo(""), Addr: dev, Request: req}); !errors.Is(err, ErrUnreachable) {
		t.Errorf("closed: %v", err)
	}
	for _, c := range []ProbeConfig{
		{Addr: netip.MustParseAddrPort("127.0.0.1:443"), Request: req},
		{Addr: netip.MustParseAddrPort("169.254.169.254:443"), Request: req},
		{Addr: netip.MustParseAddrPort("[::ffff:127.0.0.1]:443"), Request: req},
		{Request: req},
	} {
		c.Dialer = dialTo(modern.addr)
		if _, err := ProbeTLS(t.Context(), c); !errors.Is(err, ErrDeniedAddress) {
			t.Errorf("%v: %v", c.Addr, err)
		}
	}
	for _, r := range [][]byte{nil, make([]byte, MaxProbeRequest+1)} {
		if _, err := ProbeTLS(t.Context(), ProbeConfig{Dialer: dialTo(modern.addr), Addr: dev, Request: r}); !errors.Is(err, ErrProbeRequest) {
			t.Errorf("request of %d bytes: %v", len(r), err)
		}
	}
}
