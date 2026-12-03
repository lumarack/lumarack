package tlslegacy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"
)

// Errors callers branch on. Their texts are constant and never include
// peer data.
var (
	ErrProfile     = errors.New("unknown TLS profile")
	ErrUnpinned    = errors.New("the certificate is not pinned; a workspace admin must confirm it")
	ErrPinMismatch = errors.New("the certificate's key does not match the pinned one")
	ErrKeyType     = errors.New("the certificate's key type or size is not accepted")
	ErrCertificate = errors.New("the certificate is missing or too large")
	ErrHandshake   = errors.New("the TLS handshake failed")
	ErrTimeout     = errors.New("the TLS handshake timed out")
)

// Params configures one handshake.
type Params struct {
	Profile Profile
	// ServerName is sent as SNI when it is a DNS name; IP literals are
	// not sent.
	ServerName string
	// Pin is the expected Fingerprint. Empty means no pin: the handshake
	// reads the certificate and fails with ErrUnpinned.
	Pin string
	// Timeout bounds the handshake; zero means HandshakeTimeout.
	Timeout time.Duration
}

// State is what a handshake saw. Cert is set once a leaf certificate was
// read, even when the handshake failed. Proven is set only when the peer
// also completed the handshake, proving it holds the certificate's key; a
// caller stores a certificate for an admin to confirm only when Proven.
type State struct {
	Profile     Profile
	Version     uint16
	CipherSuite uint16
	Cert        *x509.Certificate
	Proven      bool
}

// VersionName is the negotiated version's name, or "" before negotiation.
func (s State) VersionName() string {
	if s.Version == 0 {
		return ""
	}
	return tls.VersionName(s.Version)
}

// SuiteName is the negotiated cipher suite's name, or "".
func (s State) SuiteName() string {
	if s.CipherSuite == 0 {
		return ""
	}
	return tls.CipherSuiteName(s.CipherSuite)
}

// CanFallBack reports whether a failed Modern handshake may be retried
// once with Legacy: it failed in the handshake itself, before any
// certificate arrived. A refused or mismatched certificate, a timeout or a
// cancellation never falls back.
func CanFallBack(s State, err error) bool {
	return s.Profile == Modern && s.Cert == nil && errors.Is(err, ErrHandshake)
}

// Conn is a TLS connection whose peer's key matched a pin. Only Handshake
// builds a usable one, so the HTTP client is never handed an unchecked
// connection.
type Conn struct {
	tc  *tls.Conn
	pin string
}

// Fingerprint is the pin the peer matched.
func (c *Conn) Fingerprint() string { return c.pin }

// Close closes the connection.
func (c *Conn) Close() error {
	if c == nil || c.tc == nil {
		return nil
	}
	return c.tc.Close()
}

// netConn is the checked connection, refusing a Conn not built by
// Handshake.
func (c *Conn) netConn() (net.Conn, error) {
	if c == nil || c.tc == nil || c.pin == "" {
		return nil, ErrUnpinned
	}
	return c.tc, nil
}

// Handshake runs a client handshake over conn with p's profile and checks
// the leaf certificate. A refused key type or an oversized certificate
// aborts the handshake. A missing or different pin lets the handshake
// finish, so the peer proves it holds the key (State.Proven), and then
// closes the connection without writing application data. On failure conn
// is closed.
func Handshake(ctx context.Context, conn net.Conn, p Params) (*Conn, State, error) {
	st := State{Profile: p.Profile}
	if !p.Profile.Valid() {
		_ = conn.Close()
		return nil, st, ErrProfile
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = HandshakeTimeout
	}
	var refused error
	verify := func(cs tls.ConnectionState) error {
		st.Version, st.CipherSuite = cs.Version, cs.CipherSuite
		if len(cs.PeerCertificates) == 0 || len(cs.PeerCertificates[0].Raw) > MaxCertBytes {
			refused = ErrCertificate
			return refused
		}
		leaf := cs.PeerCertificates[0]
		st.Cert = leaf
		switch {
		case checkKey(leaf) != nil:
			refused = ErrKeyType
			return refused
		case p.Pin == "":
			refused = ErrUnpinned
		case !samePin(Fingerprint(leaf), p.Pin):
			refused = ErrPinMismatch
		}
		// A pin refusal waits for the end of the handshake: see above.
		return nil
	}
	tc := tls.Client(conn, clientConfig(p.Profile, p.ServerName, verify))
	err := conn.SetDeadline(time.Now().Add(timeout))
	if err == nil {
		err = tc.HandshakeContext(ctx)
	}
	if err == nil {
		st.Proven = st.Cert != nil
		cs := tc.ConnectionState()
		st.Version, st.CipherSuite = cs.Version, cs.CipherSuite
	}
	if err == nil && refused == nil && st.Cert == nil {
		// Unreachable without session resumption, which is off; kept so
		// that no connection is ever returned unchecked.
		refused = ErrCertificate
	}
	if err == nil && refused == nil {
		err = conn.SetDeadline(time.Time{})
	}
	if err == nil && refused == nil {
		return &Conn{tc: tc, pin: p.Pin}, st, nil
	}
	// Close the transport directly: nothing, not even close_notify, is
	// written to a refused peer.
	_ = conn.Close()
	var ne net.Error
	switch {
	case refused != nil && (err == nil || !errors.Is(refused, ErrUnpinned) && !errors.Is(refused, ErrPinMismatch)):
		return nil, st, refused
	case ctx.Err() != nil:
		return nil, st, fmt.Errorf("tls handshake: %w", ctx.Err())
	case errors.As(err, &ne) && ne.Timeout():
		return nil, st, ErrTimeout
	}
	return nil, st, ErrHandshake
}
