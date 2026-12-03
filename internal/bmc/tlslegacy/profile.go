package tlslegacy

import (
	"crypto/tls"
	"net/netip"
	"time"
)

// Profile names a client TLS configuration.
type Profile string

// Profiles. A connection to a pinned endpoint uses the profile it was
// pinned with and never falls back to another.
const (
	// Modern is TLS 1.2 to 1.3 with Go's default suites and curves, the
	// same as the application's own server.
	Modern Profile = "modern"
	// Legacy is TLS 1.0 to 1.3 with Modern's suites plus RSA key exchange
	// with AES-GCM and AES-CBC-SHA, for BMC firmware that offers nothing
	// better. Go prefers the modern suites whenever the device offers them.
	Legacy Profile = "legacy"
)

// Valid reports whether p is a known profile.
func (p Profile) Valid() bool {
	return p == Modern || p == Legacy
}

// Bounds on connections.
const (
	// DialTimeout bounds one TCP dial.
	DialTimeout = 10 * time.Second
	// HandshakeTimeout bounds one TLS handshake.
	HandshakeTimeout = 15 * time.Second
	// MaxCertBytes is the largest leaf certificate accepted and stored.
	MaxCertBytes = 16 << 10
)

// legacySuites is the TLS 1.0–1.2 suite list of the Legacy profile: the
// suites Go enables by default, plus RSA key exchange with AES-GCM and
// AES-CBC-SHA. RC4, 3DES and the CBC-SHA256 suites (no constant-time
// implementation in Go) are never enabled. TLS 1.3 suites are not
// configurable and always on.
var legacySuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_RSA_WITH_AES_256_CBC_SHA,
}

// clientConfig is p's client configuration. Certificates are not checked
// against a CA: verify checks the leaf's key against the pin inside the
// handshake, before any application data is written.
func clientConfig(p Profile, serverName string, verify func(tls.ConnectionState) error) *tls.Config {
	c := &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		// Self-signed BMC certificates have no chain to verify; the pin
		// is checked in VerifyConnection instead.
		InsecureSkipVerify: true, //nolint:gosec // G402: trust comes from the SPKI pin checked in VerifyConnection
		VerifyConnection:   verify,
		Renegotiation:      tls.RenegotiateNever,
	}
	// SNI carries DNS names only, never IP literals (RFC 6066).
	if _, err := netip.ParseAddr(serverName); err != nil {
		c.ServerName = serverName
	}
	if p == Legacy {
		c.MinVersion = tls.VersionTLS10 //nolint:gosec // G402: legacy BMC firmware; quarantined in this package (rule 5)
		c.CipherSuites = legacySuites
	}
	return c
}
