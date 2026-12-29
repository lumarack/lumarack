package tlslegacy

import (
	"context"
	"crypto/tls"
	"net"
)

// ShownCertificate makes a TLS connection over raw, with today's versions and
// ciphers, to a server that signs its own certificate, and returns that
// certificate unchecked. Nothing vouches for the server yet: the caller
// compares the whole certificate with a confirmed one before it sends
// anything (T227).
func ShownCertificate(ctx context.Context, raw net.Conn) (net.Conn, []byte, error) {
	c := tls.Client(raw, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // #nosec G402 -- compared by the caller
	})
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, nil, err
	}
	certs := c.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, nil, ErrCertificate
	}
	return c, certs[0].Raw, nil
}
