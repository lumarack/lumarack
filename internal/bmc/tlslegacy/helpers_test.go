package tlslegacy

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

// RSA keys are slow to generate under -race, so tests share them.
var (
	rsaOnce        sync.Once
	rsaA, rsaB     *rsa.PrivateKey
	rsaShort       *rsa.PrivateKey
	errRSAGenerate error
)

func rsaKeys(t *testing.T) (a, b, short *rsa.PrivateKey) {
	t.Helper()
	rsaOnce.Do(func() {
		if rsaA, errRSAGenerate = rsa.GenerateKey(rand.Reader, 2048); errRSAGenerate != nil {
			return
		}
		if rsaB, errRSAGenerate = rsa.GenerateKey(rand.Reader, 2048); errRSAGenerate != nil {
			return
		}
		rsaShort, errRSAGenerate = rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: the short key a BMC must be refused for
	})
	if errRSAGenerate != nil {
		t.Fatal(errRSAGenerate)
	}
	return rsaA, rsaB, rsaShort
}

func ecKey(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func edKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// selfSigned returns a self-signed certificate for key, as BMCs ship.
// serial lets a test re-issue a certificate for the same key.
func selfSigned(t *testing.T, key crypto.Signer, serial int64) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "bmc.test", Organization: []string{"Test BMC"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"bmc.test"},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// Server configurations standing in for BMC generations.
func serverConfig(cert tls.Certificate, kind string) *tls.Config {
	c := &tls.Config{Certificates: []tls.Certificate{cert}}
	switch kind {
	case "tls13":
		c.MinVersion = tls.VersionTLS13
	case "tls12":
		c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	case "tls10":
		c.MinVersion, c.MaxVersion = tls.VersionTLS10, tls.VersionTLS10
	case "rsakex12":
		// TLS 1.2 with RSA key exchange and CBC only, as old firmware.
		c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		c.CipherSuites = []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA}
	default:
		panic("unknown server kind " + kind)
	}
	return c
}

// serverResult is what a pipeServer saw: its handshake's result and how
// many application data bytes arrived afterwards.
type serverResult struct {
	err  error
	read int
}

// pipeServer runs one TLS server handshake on one end of an in-memory pipe,
// then reads until the client closes, and returns the other end. The
// server's result arrives on the channel.
func pipeServer(t *testing.T, cfg *tls.Config) (net.Conn, <-chan serverResult) {
	t.Helper()
	c, s := net.Pipe()
	done := make(chan serverResult, 1)
	go func() {
		srv := tls.Server(s, cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := srv.HandshakeContext(ctx)
		n := 0
		if err == nil {
			_ = s.SetReadDeadline(time.Now().Add(10 * time.Second))
			buf := make([]byte, 512)
			for {
				m, rerr := srv.Read(buf)
				n += m
				if rerr != nil {
					break
				}
			}
		}
		_ = s.Close()
		done <- serverResult{err: err, read: n}
	}()
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	return c, done
}

// netPipe returns both ends of an in-memory connection, closed after the test.
func netPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	c, s := net.Pipe()
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	return c, s
}

// pipeListener is a net.Listener whose connections are in-memory pipes.
type pipeListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{ch: make(chan net.Conn), done: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) dial() (net.Conn, error) {
	c, s := net.Pipe()
	select {
	case l.ch <- s:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }
