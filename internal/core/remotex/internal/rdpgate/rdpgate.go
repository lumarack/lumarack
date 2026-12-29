// Package rdpgate is what Lumarack itself speaks of RDP (T227, T230): the
// greeting that asks a server for TLS, and the RDCleanPath messages by which
// the viewer in the page leaves that greeting and TLS to the relay. All else
// passes through as bytes, inside TLS.
package rdpgate

import (
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Security protocols of MS-RDPBCGR 2.2.1.1.1 that run inside TLS.
const (
	protoSSL      = 1
	protoHybrid   = 2
	protoHybridEx = 8
	protoTLS      = protoSSL | protoHybrid | protoHybridEx
)

const (
	// maxRequest bounds the viewer's first message, and maxAnswer the
	// server's greeting.
	maxRequest = 4 << 10
	maxAnswer  = 512
	version    = 3390
	greeting   = 19
)

var (
	// ErrNotRDP says that the server did not answer as a Remote Desktop server.
	ErrNotRDP = errors.New("not a Remote Desktop server")
	// ErrNoTLS says that the server refuses a connection inside TLS.
	ErrNoTLS = errors.New("the server offers no TLS")
	// ErrRequest says that the viewer's first message is not one.
	ErrRequest = errors.New("not a viewer's request")
)

// Protocols are the security protocols a viewer asks for.
type Protocols uint32

// All is what the certificate check asks for.
const All Protocols = protoTLS

// pdu is an RDCleanPath message, version 3390.
type pdu struct {
	Version     int      `asn1:"explicit,tag:0"`
	Destination string   `asn1:"explicit,optional,tag:2,utf8"`
	ProxyAuth   string   `asn1:"explicit,optional,tag:3,utf8"`
	ServerAuth  string   `asn1:"explicit,optional,tag:4,utf8"`
	Blob        string   `asn1:"explicit,optional,tag:5,utf8"`
	X224        []byte   `asn1:"explicit,optional,tag:6"`
	Chain       [][]byte `asn1:"explicit,optional,tag:7"`
	ServerAddr  string   `asn1:"explicit,optional,tag:9,utf8"`
}

// ParseRequest reads the viewer's first message. Of it only the protocols it
// asks for are used: where the connection goes is the endpoint's, not the
// message's.
func ParseRequest(b []byte) (Protocols, error) {
	var p pdu
	if len(b) > maxRequest {
		return 0, ErrRequest
	}
	rest, err := asn1.Unmarshal(b, &p)
	if err != nil || len(rest) > 0 || p.Version != version || len(p.Chain) > 0 {
		return 0, ErrRequest
	}
	x := p.X224
	// TPKT, a connection request, an optional cookie, then a negotiation
	// request, which is its last eight bytes.
	if len(x) < greeting || x[0] != 3 || int(binary.BigEndian.Uint16(x[2:])) != len(x) || int(x[4]) != len(x)-5 || x[5] != 0xe0 {
		return 0, ErrRequest
	}
	n := x[len(x)-8:]
	if n[0] != 1 || binary.LittleEndian.Uint16(n[2:]) != 8 {
		return 0, ErrRequest
	}
	want := Protocols(binary.LittleEndian.Uint32(n[4:])) & protoTLS
	if want == 0 {
		return 0, ErrRequest
	}
	return want, nil
}

// Answer is the message that tells the viewer the server's greeting and its
// certificate, to which the viewer binds the login.
func Answer(greeting, certificate []byte) ([]byte, error) {
	b, err := asn1.Marshal(pdu{Version: version, X224: greeting, Chain: [][]byte{certificate}, ServerAddr: "server"})
	if err != nil {
		return nil, fmt.Errorf("writing the viewer's answer: %w", err)
	}
	return b, nil
}

// NLA reports whether a greeting that Greet returned asks for the login
// inside CredSSP, which only the server can read.
func NLA(b []byte) bool { return len(b) == greeting && binary.LittleEndian.Uint32(b[15:]) != protoSSL }

// Greet asks the server for one of want, in a message of Lumarack's own, and
// returns its answer. TLS follows. The caller bounds the time.
func Greet(c io.ReadWriter, want Protocols) ([]byte, error) {
	ask := []byte{3, 0, 0, greeting, greeting - 5, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0}
	ask = binary.LittleEndian.AppendUint32(ask, uint32(want&protoTLS))
	if _, err := c.Write(ask); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotRDP, err)
	}
	b := make([]byte, 4, greeting)
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotRDP, err)
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if b[0] != 3 || n < 11 || n > maxAnswer {
		return nil, ErrNotRDP
	}
	b = append(b, make([]byte, n-4)...)
	if _, err := io.ReadFull(c, b[4:]); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotRDP, err)
	}
	if b[5] != 0xd0 {
		return nil, ErrNotRDP
	}
	// Without a negotiation response the server only knows RDP's own, weak
	// encryption; a response of type 3 is its refusal.
	if n != greeting || b[11] != 2 {
		return nil, ErrNoTLS
	}
	got := binary.LittleEndian.Uint32(b[15:])
	if got != protoSSL && got != protoHybrid && got != protoHybridEx || got&uint32(want) == 0 {
		return nil, ErrNoTLS
	}
	return b, nil
}
