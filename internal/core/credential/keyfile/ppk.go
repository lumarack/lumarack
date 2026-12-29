package keyfile

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: what .ppk version 2 is made with; approved for reading (T220)
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"math/big"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/ssh"
)

// The .ppk format is described in appendix C of the PuTTY manual.
const (
	ppkMagic = "PuTTY-User-Key-File-"

	// PuTTYgen takes 8 MiB and as many passes as fit in a tenth of a second.
	maxArgonMemoryKiB = 128 << 10
	maxArgonPasses    = 10_000
	maxArgonLanes     = 16
	// maxArgonWork bounds memory times passes, which is the time.
	maxArgonWork = 4 << 20
	// maxLines bounds the base64 lines, of 64 characters each.
	maxLines = MaxFileBytes / 64
)

// ppkLines reads a file's "Name: value" lines in order.
type ppkLines struct{ rest string }

// line takes the next line, whatever ends it.
func (l *ppkLines) line() (string, bool) {
	if l.rest == "" {
		return "", false
	}
	i := strings.IndexAny(l.rest, "\r\n")
	if i < 0 {
		s := l.rest
		l.rest = ""
		return s, true
	}
	s := l.rest[:i]
	if strings.HasPrefix(l.rest[i:], "\r\n") {
		i++
	}
	l.rest = l.rest[i+1:]
	return s, true
}

// field takes the next line, which must have this name.
func (l *ppkLines) field(name string) (string, bool) {
	s, ok := l.line()
	if !ok {
		return "", false
	}
	return strings.CutPrefix(s, name+": ")
}

// number takes a decimal field of at most limit. big says that it was larger.
func (l *ppkLines) number(name string, limit uint32) (n uint32, big, ok bool) {
	s, ok := l.field(name)
	if !ok || s == "" || len(s) > 10 || strings.Trim(s, "0123456789") != "" {
		return 0, false, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false, false
	}
	if v > uint64(limit) {
		return 0, true, true
	}
	return uint32(v), false, true //nolint:gosec // G115: at most limit
}

// blob takes a field with a number of lines, and those lines' base64.
func (l *ppkLines) blob(name string) ([]byte, bool) {
	n, big, ok := l.number(name, maxLines)
	if !ok || big {
		return nil, false
	}
	var b strings.Builder
	for range n {
		s, ok := l.line()
		if !ok {
			return nil, false
		}
		b.WriteString(s)
	}
	out, err := base64.StdEncoding.Strict().DecodeString(b.String())
	return out, err == nil
}

// ppk is a .ppk file as read, with its private half still encrypted.
type ppk struct {
	version            int
	algorithm, comment string
	encryption         string
	public, private    []byte
	mac                []byte
	argon              func(passphrase []byte) []byte
}

func readPPK(data []byte) (*File, error) {
	l := &ppkLines{rest: string(data[len(ppkMagic):])}
	p := &ppk{}
	head, ok := l.line()
	if !ok {
		return nil, ErrDamaged
	}
	version, algorithm, ok := strings.Cut(head, ": ")
	if !ok {
		return nil, ErrDamaged
	}
	switch version {
	case "2":
		p.version = 2
	case "3":
		p.version = 3
	default:
		return nil, ErrFormat
	}
	if algorithm != ssh.KeyAlgoED25519 && algorithm != ssh.KeyAlgoRSA {
		return nil, ErrKeyType
	}
	p.algorithm = algorithm
	if p.encryption, ok = l.field("Encryption"); !ok {
		return nil, ErrDamaged
	}
	if p.encryption != "none" && p.encryption != "aes256-cbc" {
		return nil, ErrCipher
	}
	locked := p.encryption != "none"
	if p.comment, ok = l.field("Comment"); !ok {
		return nil, ErrDamaged
	}
	if p.public, ok = l.blob("Public-Lines"); !ok {
		return nil, ErrDamaged
	}
	if locked && p.version == 3 {
		if err := p.readArgon(l); err != nil {
			return nil, err
		}
	}
	if p.private, ok = l.blob("Private-Lines"); !ok || len(p.private) == 0 || locked && len(p.private)%aes.BlockSize != 0 {
		return nil, ErrDamaged
	}
	mac, ok := l.field("Private-MAC")
	if !ok || strings.Trim(l.rest, "\r\n") != "" {
		return nil, ErrDamaged
	}
	var err error
	if p.mac, err = hex.DecodeString(mac); err != nil || len(p.mac) != p.newMAC(nil).Size() {
		return nil, ErrDamaged
	}
	pub, err := checkPublic(p.public)
	if err != nil {
		return nil, err
	}
	if pub.Type() != p.algorithm {
		return nil, ErrDamaged
	}
	return &File{Format: "ppk" + version, Locked: locked, Comment: p.comment, public: pub, open: p.open, copies: [][]byte{p.private}}, nil
}

// readArgon reads how version 3 derives its keys, and bounds it.
func (p *ppk) readArgon(l *ppkLines) error {
	kind, ok := l.field("Key-Derivation")
	if !ok {
		return ErrDamaged
	}
	var derive func(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte
	switch kind {
	case "Argon2id":
		derive = argon2.IDKey
	case "Argon2i":
		derive = argon2.Key
	case "Argon2d":
		return ErrArgon2d
	default:
		return ErrCipher
	}
	memory, big1, ok1 := l.number("Argon2-Memory", maxArgonMemoryKiB)
	passes, big2, ok2 := l.number("Argon2-Passes", maxArgonPasses)
	lanes, big3, ok3 := l.number("Argon2-Parallelism", maxArgonLanes)
	text, ok4 := l.field("Argon2-Salt")
	salt, err := hex.DecodeString(text)
	switch {
	case !ok1 || !ok2 || !ok3 || !ok4 || err != nil || len(salt) == 0 || len(salt) > maxSaltBytes:
		return ErrDamaged
	case big1 || big2 || big3 || uint64(memory)*uint64(passes) > maxArgonWork:
		return ErrTooCostly
	case passes == 0 || lanes == 0 || memory < 8*lanes:
		return ErrDamaged
	}
	p.argon = func(passphrase []byte) []byte {
		return derive(passphrase, salt, passes, memory, uint8(lanes), 80) //nolint:gosec // G115: at most maxArgonLanes
	}
	return nil
}

func (p *ppk) newMAC(key []byte) hash.Hash {
	if p.version == 2 {
		return hmac.New(sha1.New, key)
	}
	return hmac.New(sha256.New, key)
}

// keys derives the cipher's key and IV and the key of the check value.
func (p *ppk) keys(passphrase []byte) (key, iv, mac []byte) {
	if p.version == 3 {
		if p.argon == nil {
			return nil, nil, nil // not locked: the check value has an empty key
		}
		k := p.argon(passphrase)
		return k[:32], k[32:48], k[48:]
	}
	h := sha1.New() //nolint:gosec // G401: as above
	h.Write([]byte("putty-private-key-file-mac-key"))
	h.Write(passphrase)
	mac = h.Sum(nil)
	for i := range byte(2) {
		h.Reset()
		h.Write([]byte{0, 0, 0, i})
		h.Write(passphrase)
		key = h.Sum(key)
	}
	return key[:32], make([]byte, aes.BlockSize), mac
}

// open decrypts the private half, compares the check value, which covers all
// of the file, and only then reads what it decrypted.
func (p *ppk) open(passphrase []byte) (any, error) {
	key, iv, macKey := p.keys(passphrase)
	defer func() { clear(key); clear(macKey) }()
	plain := bytes.Clone(p.private)
	defer clear(plain)
	locked := p.encryption != "none"
	if locked {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, ErrDamaged
		}
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, plain)
	}
	h := p.newMAC(macKey)
	for _, part := range [][]byte{[]byte(p.algorithm), []byte(p.encryption), []byte(p.comment), p.public, plain} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(part))) //nolint:gosec // G115: at most MaxFileBytes
		h.Write(n[:])
		h.Write(part)
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), p.mac) != 1 {
		if locked {
			return nil, ErrPassphrase
		}
		return nil, ErrDamaged
	}
	if p.algorithm == ssh.KeyAlgoED25519 {
		return openEd25519(plain)
	}
	return openRSA(p.public, plain)
}

// openEd25519 reads the seed, which PuTTY writes as a number, lowest byte
// first and without leading zeros.
func openEd25519(plain []byte) (any, error) {
	seed, _, ok := cutString(plain)
	if !ok || len(seed) > ed25519.SeedSize {
		return nil, ErrDamaged
	}
	full := make([]byte, ed25519.SeedSize)
	defer clear(full)
	copy(full, seed)
	return ed25519.NewKeyFromSeed(full), nil
}

// openRSA puts the key together from the public half and the private one: the
// private exponent and both primes. What follows can be computed.
func openRSA(public, plain []byte) (any, error) {
	pub, err := ssh.ParsePublicKey(public)
	if err != nil {
		return nil, ErrDamaged
	}
	c, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return nil, ErrDamaged
	}
	n, ok := c.CryptoPublicKey().(*rsa.PublicKey)
	if !ok {
		return nil, ErrDamaged
	}
	var parts [3]*big.Int
	rest := plain
	for i := range parts {
		var b []byte
		// A number is at most as long as the modulus, with one zero in front.
		if b, rest, ok = cutString(rest); !ok || len(b) == 0 || b[0]&0x80 != 0 || len(b) > n.Size()+1 {
			return nil, ErrDamaged
		}
		if parts[i] = new(big.Int).SetBytes(b); parts[i].Sign() <= 0 {
			return nil, ErrDamaged
		}
	}
	d, p, q := parts[0], parts[1], parts[2]
	// Checked before the library sees them: it takes both for primes.
	if new(big.Int).Mul(p, q).Cmp(n.N) != 0 || d.Cmp(n.N) >= 0 {
		return nil, ErrDamaged
	}
	k := &rsa.PrivateKey{PublicKey: *n, D: d, Primes: []*big.Int{p, q}}
	if k.Validate() != nil {
		return nil, ErrDamaged
	}
	k.Precompute()
	return k, nil
}
