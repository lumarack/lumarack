package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	keySize   = 32 // AES-256
	nonceSize = 12 // GCM standard nonce
	saltSize  = 16
)

// newGCM returns AES-256-GCM for key.
func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != keySize {
		return nil, fmt.Errorf("key must be %d bytes", keySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("creating cipher: %w", err)
	}
	return cipher.NewGCM(block)
}

// encrypt seals plaintext under key with a fresh random nonce.
func encrypt(key, plaintext, aad []byte) (nonce, ciphertext []byte, err error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, nonceSize)
	_, _ = rand.Read(nonce) // never fails; see crypto/rand
	return nonce, gcm.Seal(nil, nonce, plaintext, aad), nil
}

// decrypt opens ciphertext. Any tampering, wrong key or wrong associated data
// returns errDecrypt without detail.
func decrypt(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != nonceSize {
		return nil, errDecrypt
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errDecrypt
	}
	return plaintext, nil
}

// wrapAAD binds a wrapped DEK to its format and unseal mode, so a slot's
// ciphertext cannot be moved to the other mode.
func wrapAAD(mode Mode) []byte {
	return []byte("lumarack/vault/dek/v1/" + string(mode))
}

// wrapDEK returns nonce ‖ ciphertext of dek under kek.
func wrapDEK(kek, dek []byte, mode Mode) ([]byte, error) {
	nonce, ct, err := encrypt(kek, dek, wrapAAD(mode))
	if err != nil {
		return nil, err
	}
	return append(nonce, ct...), nil
}

// unwrapDEK reverses wrapDEK.
func unwrapDEK(kek, wrapped []byte, mode Mode) ([]byte, error) {
	if len(wrapped) < nonceSize {
		return nil, errDecrypt
	}
	dek, err := decrypt(kek, wrapped[:nonceSize], wrapped[nonceSize:], wrapAAD(mode))
	if err != nil {
		return nil, err
	}
	if len(dek) != keySize {
		return nil, errDecrypt
	}
	return dek, nil
}

// kdfParams are stored in vault_keys.kdf_params for the passphrase slot.
type kdfParams struct {
	Algorithm string `json:"alg"`
	Version   int    `json:"v"`
	Salt      []byte `json:"salt"`
	Time      uint32 `json:"t"`
	MemoryKiB uint32 `json:"m"`
	Threads   uint8  `json:"p"`
}

// kdfCost is the tunable part of the parameters.
type kdfCost struct {
	Time      uint32
	MemoryKiB uint32
	Threads   uint8
}

var (
	// defaultCost is used for new passphrase slots.
	defaultCost = kdfCost{Time: 3, MemoryKiB: 64 * 1024, Threads: 4}
	// minCost is the floor for stored parameters. Unseal refuses anything
	// weaker, so a tampered kdf_params row cannot downgrade the KDF.
	minCost = kdfCost{Time: 3, MemoryKiB: 64 * 1024, Threads: 1}
	// maxCost is the ceiling, so a tampered row cannot make every unseal
	// exhaust memory or hang.
	maxCost = kdfCost{Time: 10, MemoryKiB: 1 << 20, Threads: 16}
)

const maxSaltSize = 64

const argon2idName = "argon2id"

func newKDFParams(cost kdfCost) kdfParams {
	salt := make([]byte, saltSize)
	_, _ = rand.Read(salt)
	return kdfParams{
		Algorithm: argon2idName,
		Version:   argon2.Version,
		Salt:      salt,
		Time:      cost.Time,
		MemoryKiB: cost.MemoryKiB,
		Threads:   cost.Threads,
	}
}

func parseKDFParams(raw []byte, floor kdfCost) (kdfParams, error) {
	var p kdfParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return kdfParams{}, ErrInvalidKDF
	}
	if p.Time > maxCost.Time || p.MemoryKiB > maxCost.MemoryKiB || p.Threads > maxCost.Threads || len(p.Salt) > maxSaltSize {
		return kdfParams{}, ErrInvalidKDF
	}
	if p.Algorithm != argon2idName || p.Version != argon2.Version || len(p.Salt) < saltSize ||
		p.Time < floor.Time || p.MemoryKiB < floor.MemoryKiB || p.Threads < floor.Threads {
		return kdfParams{}, ErrWeakKDF
	}
	return p, nil
}

func (p kdfParams) deriveKEK(passphrase []byte) []byte {
	return argon2.IDKey(passphrase, p.Salt, p.Time, p.MemoryKiB, p.Threads, keySize)
}

// ParseKey decodes a key-mode unseal key: standard base64 of exactly 32
// bytes, surrounding whitespace ignored (key files often end in a newline).
func ParseKey(encoded string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil || len(key) != keySize {
		return nil, ErrInvalidKey
	}
	return key, nil
}

// ParseKeyBytes is ParseKey for key material read from a file: it decodes
// without making string copies of the encoded key, so the caller can clear
// encoded afterwards.
func ParseKeyBytes(encoded []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(encoded)
	if base64.StdEncoding.DecodedLen(len(trimmed)) > keySize+2 {
		return nil, ErrInvalidKey
	}
	buf := make([]byte, base64.StdEncoding.DecodedLen(len(trimmed)))
	n, err := base64.StdEncoding.Decode(buf, trimmed)
	if err != nil || n != keySize {
		zero(buf)
		return nil, ErrInvalidKey
	}
	return buf[:n], nil
}

// NewKey returns a random key-mode unseal key, base64-encoded.
func NewKey() string {
	key := make([]byte, keySize)
	_, _ = rand.Read(key)
	return base64.StdEncoding.EncodeToString(key)
}

// zero overwrites b. It is best effort: the Go runtime may have copied the
// bytes elsewhere, but it limits how long key material stays in memory.
func zero(b []byte) {
	clear(b)
}
