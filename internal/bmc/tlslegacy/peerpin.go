package tlslegacy

// The desktop's connection to a team server (R0.12, T144): modern TLS only.
// It lives here because pinning a certificate a user confirmed means telling
// crypto/tls not to verify it itself, which only this package may do.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"time"
)

// ServerTLS is the configuration for a server reached by name: TLS 1.2 or
// newer, verified against the system's roots, or, with a pin, accepted only
// if its public key has that fingerprint. A pinned server's name and dates
// are not checked: the key the user confirmed is the identity.
func ServerTLS(pin string) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if pin == "" {
		return c
	}
	c.InsecureSkipVerify = true // #nosec G402 -- replaced by the pin below
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 || len(cs.PeerCertificates[0].Raw) > MaxCertBytes {
			return ErrCertificate
		}
		if !samePin(Fingerprint(cs.PeerCertificates[0]), pin) {
			return ErrPinMismatch
		}
		return nil
	}
	return c
}

// ServerCertificate is what an untrusted server presents, for the user to
// compare before trusting it. It sends nothing after the handshake.
func ServerCertificate(ctx context.Context, address string) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, DialTimeout+HandshakeTimeout)
	defer cancel()
	d := &net.Dialer{Timeout: DialTimeout}
	raw, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, ErrUnreachable
	}
	defer func() { _ = raw.Close() }()
	_ = raw.SetDeadline(time.Now().Add(HandshakeTimeout))
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, ErrUnreachable
	}
	var leaf *x509.Certificate
	conf := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host,
		InsecureSkipVerify: true, // #nosec G402 -- only reads the certificate
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || len(cs.PeerCertificates[0].Raw) > MaxCertBytes {
				return ErrCertificate
			}
			leaf = cs.PeerCertificates[0]
			return nil
		}}
	if err := tls.Client(raw, conf).HandshakeContext(ctx); err != nil || leaf == nil {
		return nil, ErrHandshake
	}
	return leaf, nil
}
