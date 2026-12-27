// Package keyfiletest writes .ppk files for tests. Nothing else may: Lumarack
// only reads that format (TestOnlyTestsWriteKeyFiles).
package keyfiletest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: the format
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"math/big"
	"slices"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/ssh"
)

// PPK says how a file is written.
type PPK struct {
	Version    int
	Comment    string
	Passphrase string // "" for none
	KDF        string // "" is Argon2id
	Memory     uint32 // KiB; 0 is 1024
	Passes     uint32 // 0 is 2
	Newline    string // "" is CRLF
}

func str(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) //nolint:gosec // G115: small
}

func mpint(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return str(b)
}

// Write returns key, an ed25519.PrivateKey or a *rsa.PrivateKey, as a .ppk.
func Write(key any, o PPK) []byte {
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		panic(err)
	}
	var private []byte
	switch k := key.(type) {
	case ed25519.PrivateKey:
		seed := k.Seed()
		for len(seed) > 0 && seed[len(seed)-1] == 0 {
			seed = seed[:len(seed)-1]
		}
		private = str(seed)
	case *rsa.PrivateKey:
		p, q := k.Primes[0], k.Primes[1]
		private = slices.Concat(mpint(k.D), mpint(p), mpint(q), mpint(new(big.Int).ModInverse(q, p)))
	}
	nl := o.Newline
	if nl == "" {
		nl = "\r\n"
	}
	algorithm, public := signer.PublicKey().Type(), signer.PublicKey().Marshal()
	encryption := "none"
	var derivation string
	var cipherKey, iv, macKey []byte
	newHash := sha256.New
	if o.Version == 2 {
		newHash = sha1.New
		m := sha1.Sum([]byte("putty-private-key-file-mac-key" + o.Passphrase)) //nolint:gosec // G401: the format
		macKey = m[:]
	}
	if o.Passphrase != "" {
		encryption = "aes256-cbc"
		if o.Version == 2 {
			a := sha1.Sum([]byte("\x00\x00\x00\x00" + o.Passphrase)) //nolint:gosec // G401: the format
			b := sha1.Sum([]byte("\x00\x00\x00\x01" + o.Passphrase)) //nolint:gosec // G401: the format
			cipherKey, iv = slices.Concat(a[:], b[:])[:32], make([]byte, 16)
		} else {
			kdf, memory, passes := o.KDF, o.Memory, o.Passes
			if kdf == "" {
				kdf = "Argon2id"
			}
			if memory == 0 {
				memory = 1024
			}
			if passes == 0 {
				passes = 2
			}
			salt := []byte("0123456789abcdef")
			derive := argon2.IDKey
			if kdf == "Argon2i" {
				derive = argon2.Key
			}
			k := derive([]byte(o.Passphrase), salt, passes, memory, 1, 80)
			cipherKey, iv, macKey = k[:32], k[32:48], k[48:]
			derivation = fmt.Sprintf("Key-Derivation: %s\nArgon2-Memory: %d\nArgon2-Passes: %d\nArgon2-Parallelism: 1\nArgon2-Salt: %s\n",
				kdf, memory, passes, hex.EncodeToString(salt))
		}
		if pad := (16 - len(private)%16) % 16; pad > 0 {
			sum := sha1.Sum(private) //nolint:gosec // G401: the format's padding
			private = append(private, sum[:pad]...)
		}
	}
	h := hmac.New(func() hash.Hash { return newHash() }, macKey)
	for _, part := range [][]byte{[]byte(algorithm), []byte(encryption), []byte(o.Comment), public, private} {
		h.Write(str(part))
	}
	if cipherKey != nil {
		block, err := aes.NewCipher(cipherKey)
		if err != nil {
			panic(err)
		}
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(private, private)
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "PuTTY-User-Key-File-%d: %s\nEncryption: %s\nComment: %s\n", o.Version, algorithm, encryption, o.Comment)
	lines := func(name string, b []byte) {
		var l []string
		for c := range slices.Chunk([]byte(base64.StdEncoding.EncodeToString(b)), 64) {
			l = append(l, string(c))
		}
		fmt.Fprintf(&out, "%s: %d\n%s\n", name, len(l), strings.Join(l, "\n"))
	}
	lines("Public-Lines", public)
	out.WriteString(derivation)
	lines("Private-Lines", private)
	fmt.Fprintf(&out, "Private-MAC: %x\n", h.Sum(nil))
	return []byte(strings.ReplaceAll(out.String(), "\n", nl))
}
