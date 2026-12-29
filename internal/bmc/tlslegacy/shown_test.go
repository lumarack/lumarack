package tlslegacy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestShownCertificate(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		max  uint16
		ok   bool
	}{{"TLS 1.3", tls.VersionTLS13, true}, {"TLS 1.2", tls.VersionTLS12, true}, {"TLS 1.1", tls.VersionTLS11, false}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			a, b := net.Pipe()
			defer func() { _, _ = a.Close(), b.Close() }()
			s := tls.Server(b, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: c.max, // #nosec G402 -- an old server
				Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
			go func() {
				_ = s.HandshakeContext(t.Context())
				_ = b.Close()
			}()
			conn, got, err := ShownCertificate(t.Context(), a)
			if (err == nil) != c.ok || (conn != nil) != c.ok || c.ok && !bytes.Equal(got, der) {
				t.Errorf("%v, %d bytes", err, len(got))
			}
		})
	}
}
