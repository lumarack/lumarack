package keyfile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"

	"golang.org/x/crypto/ssh"
)

const (
	opensshBlock = "OPENSSH PRIVATE KEY"
	opensshMagic = "openssh-key-v1\x00"
	// maxBcryptRounds bounds the time of OpenSSH's key derivation, which
	// ssh-keygen runs with 24 rounds unless told otherwise.
	maxBcryptRounds = 500
	maxSaltBytes    = 64
)

// readPEM reads OpenSSH's format, and unlocked keys in the older PEM forms.
func readPEM(data []byte) (*File, error) {
	// Exactly one block, and nothing around it that would be dropped.
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN ")) {
		return nil, ErrFormat
	}
	block, rest := pem.Decode(data)
	if block == nil || len(bytes.TrimSpace(rest)) > 0 {
		return nil, ErrFormat
	}
	if block.Type == opensshBlock {
		defer clear(block.Bytes)
		return readOpenSSH(block)
	}
	if block.Type == "ENCRYPTED PRIVATE KEY" || block.Headers["DEK-Info"] != "" {
		return nil, ErrOldPEM
	}
	one := pem.EncodeToMemory(block)
	key, err := ssh.ParseRawPrivateKey(one)
	if err != nil {
		clear(one)
		return nil, ErrFormat
	}
	defer clearRaw(key)
	defer clear(block.Bytes)
	return &File{Format: FormatPEM, public: publicOf(key), copies: [][]byte{one}, open: func([]byte) (any, error) {
		return rawKey(ssh.ParseRawPrivateKey(one))
	}}, nil
}

// readOpenSSH reads the head of a key in OpenSSH's format, so that its public
// key is known and its cost bounded before the library derives a key.
func readOpenSSH(block *pem.Block) (*File, error) {
	rest, ok := bytes.CutPrefix(block.Bytes, []byte(opensshMagic))
	if !ok {
		return nil, ErrDamaged
	}
	var cipher, kdf, options, public, private []byte
	var count uint32
	if cipher, rest, ok = cutString(rest); !ok {
		return nil, ErrDamaged
	}
	if kdf, rest, ok = cutString(rest); !ok {
		return nil, ErrDamaged
	}
	if options, rest, ok = cutString(rest); !ok || len(rest) < 4 {
		return nil, ErrDamaged
	}
	count, rest = binary.BigEndian.Uint32(rest), rest[4:]
	if count != 1 {
		return nil, ErrFormat
	}
	if public, rest, ok = cutString(rest); !ok {
		return nil, ErrDamaged
	}
	if private, rest, ok = cutString(rest); !ok || len(rest) > 0 || len(private) == 0 {
		return nil, ErrDamaged
	}
	f := &File{Format: FormatOpenSSH}
	var err error
	if f.public, err = checkPublic(bytes.Clone(public)); err != nil {
		return nil, err
	}
	switch {
	case string(cipher) == "none" && string(kdf) == "none":
	case string(kdf) == "bcrypt" && (string(cipher) == "aes256-ctr" || string(cipher) == "aes256-cbc"):
		salt, more, ok := cutString(options)
		if !ok || len(more) != 4 || len(salt) == 0 || len(salt) > maxSaltBytes {
			return nil, ErrDamaged
		}
		if rounds := binary.BigEndian.Uint32(more); rounds == 0 {
			return nil, ErrDamaged
		} else if rounds > maxBcryptRounds {
			return nil, ErrTooCostly
		}
		f.Locked = true
	default:
		return nil, ErrCipher
	}
	one := pem.EncodeToMemory(block)
	f.copies = [][]byte{one}
	f.open = func(passphrase []byte) (any, error) {
		if !f.Locked {
			return rawKey(ssh.ParseRawPrivateKey(one))
		}
		key, err := ssh.ParseRawPrivateKeyWithPassphrase(one, passphrase)
		if errors.Is(err, x509.IncorrectPasswordError) {
			return nil, ErrPassphrase
		}
		return rawKey(key, err)
	}
	return f, nil
}

// cutString takes one length-prefixed string from b.
func cutString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := int64(binary.BigEndian.Uint32(b))
	if n > int64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// rawKey gives the library's results one form. Its errors are dropped, since
// they may quote the file.
func rawKey(key any, err error) (any, error) {
	if err != nil {
		return nil, ErrDamaged
	}
	switch k := key.(type) {
	case *ed25519.PrivateKey:
		if k == nil {
			return nil, ErrDamaged
		}
		return *k, nil
	case ed25519.PrivateKey, *rsa.PrivateKey:
		return k, nil
	}
	return nil, ErrKeyType
}

// clearRaw overwrites what can be of a key that was parsed only to look at it.
func clearRaw(key any) {
	switch k := key.(type) {
	case *ed25519.PrivateKey:
		if k != nil {
			clear(*k)
		}
	case ed25519.PrivateKey:
		clear(k)
	}
}

// publicOf is the public half of a parsed key, or nil; Open refuses such a key.
func publicOf(key any) ssh.PublicKey {
	raw, err := rawKey(key, nil)
	if err != nil {
		return nil
	}
	s, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil
	}
	return s.PublicKey()
}
