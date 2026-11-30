// Package id generates record IDs: UUIDv7 strings (RFC 9562), which sort by
// creation time.
package id

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"time"
)

// New returns a new UUIDv7 for the current time.
func New() string {
	return newAt(time.Now())
}

func newAt(t time.Time) string {
	var u [16]byte
	// crypto/rand.Read never returns an error; it crashes the program if the
	// system's randomness source fails.
	_, _ = rand.Read(u[6:])

	// The low 48 bits of the Unix time in milliseconds, big-endian.
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(t.UnixMilli())) // #nosec G115 -- times before 1970 are not used
	copy(u[0:6], ms[2:8])
	u[6] = u[6]&0x0f | 0x70 // version 7
	u[8] = u[8]&0x3f | 0x80 // variant 10

	var s [36]byte
	hex.Encode(s[0:8], u[0:4])
	s[8] = '-'
	hex.Encode(s[9:13], u[4:6])
	s[13] = '-'
	hex.Encode(s[14:18], u[6:8])
	s[18] = '-'
	hex.Encode(s[19:23], u[8:10])
	s[23] = '-'
	hex.Encode(s[24:36], u[10:16])
	return string(s[:])
}
