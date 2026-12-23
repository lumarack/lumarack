// Package vncauth answers a VNC server's password challenge (R0.12, T138,
// T139). It is the only code in Lumarack that uses DES, which the RFB
// protocol prescribes (approved 2026-12-23), for this and nothing else: it
// lies under remotex/internal so that nothing else can import it, and a test
// keeps crypto/des out of every other package.
//
// The protocol uses the first 8 bytes of the password only.
package vncauth

import (
	"crypto/des" // #nosec G502 -- RFB VNC authentication prescribes DES; used for it only
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"strconv"
)

// MaxPassword is how much of a password VNC authentication uses.
const MaxPassword = 8

// Errors. None carries text of the server.
var (
	// ErrRejected: the server did not accept the password, or refused the
	// connection.
	ErrRejected = errors.New("the VNC server did not accept the password")
	// ErrUnsupported: the server offers neither VNC authentication nor none.
	ErrUnsupported = errors.New("the VNC server offers no authentication Lumarack can answer")
	// ErrProtocol: the server's answer is not the RFB handshake.
	ErrProtocol = errors.New("the VNC server did not follow the protocol")
)

const (
	securityNone = 1
	securityVNC  = 2

	challengeSize = 16
)

// Version is the protocol version Lumarack answers to a server's version
// line "RFB 003.00x\n", as the minor number: 3, 7 or 8.
func version(line []byte) (int, error) {
	if len(line) != 12 || string(line[:8]) != "RFB 003." || line[11] != '\n' {
		return 0, ErrProtocol
	}
	minor := 0
	for _, c := range line[8:11] {
		if c < '0' || c > '9' {
			return 0, ErrProtocol
		}
		minor = minor*10 + int(c-'0')
	}
	switch {
	case minor >= 8:
		return 8, nil
	case minor == 7:
		return 7, nil
	}
	return 3, nil
}

// Authenticate runs the security handshake with a server whose version line
// was line, answering its challenge with password. It reads no more than the
// handshake's own bytes, so that what follows stays for the relay. asked
// says whether the server got an answer to a challenge: without one, its
// result says nothing about the password. The caller bounds the time, by
// closing rw.
func Authenticate(rw io.ReadWriter, line, password []byte) (asked bool, err error) {
	minor, err := version(line)
	if err != nil {
		return false, err
	}
	if _, err := io.WriteString(rw, "RFB 003.00"+strconv.Itoa(minor)+"\n"); err != nil {
		return false, ErrProtocol
	}
	method, err := choose(rw, minor)
	if err != nil {
		return false, err
	}
	if method == securityVNC {
		var challenge [challengeSize]byte
		if _, err := io.ReadFull(rw, challenge[:]); err != nil {
			return false, ErrProtocol
		}
		answer, err := respond(challenge[:], password)
		if err != nil {
			return false, err
		}
		if _, err := rw.Write(answer); err != nil {
			return false, ErrProtocol
		}
		asked = true
	}
	// Before 3.8 a server says nothing after choosing no authentication.
	if method == securityNone && minor < 8 {
		return false, nil
	}
	var result [4]byte
	if _, err := io.ReadFull(rw, result[:]); err != nil {
		return asked, ErrProtocol
	}
	if binary.BigEndian.Uint32(result[:]) != 0 {
		return asked, ErrRejected
	}
	return asked, nil
}

// choose reads what the server offers and picks VNC authentication, else
// none.
func choose(rw io.ReadWriter, minor int) (byte, error) {
	if minor == 3 {
		var t [4]byte
		if _, err := io.ReadFull(rw, t[:]); err != nil {
			return 0, ErrProtocol
		}
		switch binary.BigEndian.Uint32(t[:]) {
		case 0:
			return 0, ErrRejected
		case securityNone:
			return securityNone, nil
		case securityVNC:
			return securityVNC, nil
		}
		return 0, ErrUnsupported
	}
	var n [1]byte
	if _, err := io.ReadFull(rw, n[:]); err != nil {
		return 0, ErrProtocol
	}
	if n[0] == 0 {
		return 0, ErrRejected
	}
	types := make([]byte, n[0]) // at most 255
	if _, err := io.ReadFull(rw, types); err != nil {
		return 0, ErrProtocol
	}
	var pick byte
	for _, t := range types {
		if t == securityVNC {
			pick = securityVNC
			break
		}
		if t == securityNone {
			pick = securityNone
		}
	}
	if pick == 0 {
		return 0, ErrUnsupported
	}
	if _, err := rw.Write([]byte{pick}); err != nil {
		return 0, ErrProtocol
	}
	return pick, nil
}

// respond encrypts the challenge with DES, keyed by the password's first 8
// bytes, zero padded, each byte with its bits reversed.
func respond(challenge, password []byte) ([]byte, error) {
	var key [MaxPassword]byte
	copy(key[:], password)
	for i := range key {
		key[i] = bits.Reverse8(key[i])
	}
	block, err := des.NewCipher(key[:]) // #nosec G405 -- prescribed by RFB
	clear(key[:])
	if err != nil {
		return nil, errors.New("preparing the VNC answer")
	}
	out := make([]byte, len(challenge))
	for i := 0; i+des.BlockSize <= len(challenge); i += des.BlockSize {
		block.Encrypt(out[i:], challenge[i:])
	}
	return out, nil
}
