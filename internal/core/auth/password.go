package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	// MinPasswordLen and MaxPasswordLen bound user passwords in bytes.
	MinPasswordLen = 12
	// MaxPasswordLen is the upper bound; see MinPasswordLen.
	MaxPasswordLen = 1024

	saltSize = 16
	hashSize = 32
)

// hashCost is the tunable part of the Argon2id parameters.
type hashCost struct {
	Time      uint32
	MemoryKiB uint32
	Threads   uint8
}

var (
	defaultCost = hashCost{Time: 3, MemoryKiB: 64 * 1024, Threads: 2}
	// minCost and maxCost bound stored hashes: weaker ones never verify, and
	// a tampered row cannot make a login exhaust memory or hang.
	minCost = hashCost{Time: 3, MemoryKiB: 64 * 1024, Threads: 1}
	maxCost = hashCost{Time: 10, MemoryKiB: 1 << 20, Threads: 16}
)

var b64 = base64.RawStdEncoding

func checkPassword(p []byte) error {
	switch {
	case len(p) < MinPasswordLen:
		return ErrWeakPassword
	case len(p) > MaxPasswordLen:
		return ErrPasswordTooLong
	}
	return nil
}

// hashPassword returns an Argon2id hash in PHC string format.
func hashPassword(password []byte, cost hashCost) string {
	salt := make([]byte, saltSize)
	_, _ = rand.Read(salt)
	key := argon2.IDKey(password, salt, cost.Time, cost.MemoryKiB, cost.Threads, hashSize)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, cost.MemoryKiB, cost.Time, cost.Threads, b64.EncodeToString(salt), b64.EncodeToString(key))
}

// parsedHash is a decoded PHC string.
type parsedHash struct {
	cost hashCost
	salt []byte
	key  []byte
}

// parseHash decodes and bounds-checks a stored hash. Any malformed, empty or
// out-of-bounds hash is rejected.
func parseHash(encoded string, floor hashCost) (parsedHash, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return parsedHash{}, errInvalidHash
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return parsedHash{}, errInvalidHash
	}
	var c hashCost
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &c.MemoryKiB, &c.Time, &c.Threads); err != nil {
		return parsedHash{}, errInvalidHash
	}
	if c.Time < floor.Time || c.MemoryKiB < floor.MemoryKiB || c.Threads < floor.Threads ||
		c.Time > maxCost.Time || c.MemoryKiB > maxCost.MemoryKiB || c.Threads > maxCost.Threads {
		return parsedHash{}, errInvalidHash
	}
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) < saltSize || len(salt) > 64 {
		return parsedHash{}, errInvalidHash
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil || len(key) != hashSize {
		return parsedHash{}, errInvalidHash
	}
	return parsedHash{cost: c, salt: salt, key: key}, nil
}

// verify reports whether password matches h, in constant time.
func (h parsedHash) verify(password []byte) bool {
	got := argon2.IDKey(password, h.salt, h.cost.Time, h.cost.MemoryKiB, h.cost.Threads, hashSize)
	return subtle.ConstantTimeCompare(got, h.key) == 1
}
