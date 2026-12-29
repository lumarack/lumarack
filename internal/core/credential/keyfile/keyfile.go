// Package keyfile reads private key files that a user brings along (R0.19,
// T220): PuTTY's .ppk in versions 2 and 3, and OpenSSH's own format, each with
// or without a passphrase. It only reads. Lumarack writes neither a .ppk nor a
// key locked with a passphrase.
//
// The cryptography is what those formats ask for and what the maintainer
// approved for reading them: AES-256-CBC, SHA-1, HMAC-SHA-1, HMAC-SHA-256 and
// Argon2 for .ppk, and what golang.org/x/crypto/ssh reads for OpenSSH. A file
// comes from outside, so everything in it that costs memory or time has a
// bound, and its check value is compared before any decrypted byte is used.
package keyfile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/pem"
	"errors"

	"golang.org/x/crypto/ssh"
)

// Bounds on a file and on its passphrase.
const (
	MaxFileBytes       = 16 << 10
	MaxPassphraseBytes = 1024

	minRSABits = 2048
	maxRSABits = 8192
)

// Errors of this package are constants. None quotes the file.
var (
	// ErrFormat is no private key file this package reads.
	ErrFormat = errors.New("not a private key file in PuTTY (.ppk) or OpenSSH format")
	// ErrDamaged is a file of a known format whose contents do not fit
	// together.
	ErrDamaged = errors.New("the key file is damaged")
	// ErrKeyType is a key of a type or size that is not accepted.
	ErrKeyType = errors.New("the key is neither Ed25519 nor RSA of 2048 to 8192 bits")
	// ErrPassphrase is a wrong passphrase, or a file that was changed: the
	// formats do not tell them apart.
	ErrPassphrase = errors.New("the passphrase is wrong, or the key file was changed")
	// ErrNeedsPassphrase is a locked file opened without a passphrase.
	ErrNeedsPassphrase = errors.New("the key file is protected with a passphrase")
	// ErrArgon2d is a .ppk whose passphrase goes through a variant of Argon2
	// that this program does not have.
	ErrArgon2d = errors.New("the key file uses Argon2d; save it again in PuTTYgen with Argon2id")
	// ErrTooCostly is a file that asks for more memory or time than any
	// program chooses by itself.
	ErrTooCostly = errors.New("the key file asks for too much memory or time to open it")
	// ErrOldPEM is a locked key in the format before OpenSSH's own.
	ErrOldPEM = errors.New("the key file has the old PEM protection; save it again with ssh-keygen -p")
	// ErrCipher is a cipher or key derivation that is not read.
	ErrCipher = errors.New("the key file is protected in a way that is not supported")
)

// Formats of a file.
const (
	FormatPPK2    = "ppk2"
	FormatPPK3    = "ppk3"
	FormatOpenSSH = "openssh"
	FormatPEM     = "pem"
)

// File is a key file as far as it can be read without its passphrase.
type File struct {
	Format string
	// Locked says that Open needs a passphrase.
	Locked bool
	// Comment is the key's comment, as the file has it: bytes of a stranger.
	Comment string
	// public is what the file says its public key is. Open proves it.
	public ssh.PublicKey

	open func(passphrase []byte) (any, error)
	// copies are cleared by Close.
	copies [][]byte
}

// Key is an opened key.
type Key struct {
	// Private is an ed25519.PrivateKey or a *rsa.PrivateKey.
	Private any
	Public  ssh.PublicKey
}

// Clear overwrites an Ed25519 key. The numbers of an RSA key cannot be
// overwritten and stay until garbage collection.
func (k *Key) Clear() {
	if p, ok := k.Private.(ed25519.PrivateKey); ok {
		clear(p)
	}
}

// PEM is the key as Lumarack stores one that the vault protects: in OpenSSH's
// format, without a passphrase and comment.
func (k *Key) PEM() ([]byte, error) {
	block, err := ssh.MarshalPrivateKey(k.Private, "")
	if err != nil {
		return nil, ErrDamaged
	}
	defer clear(block.Bytes)
	return pem.EncodeToMemory(block), nil
}

// Read reads a key file. It decrypts nothing.
func Read(data []byte) (*File, error) {
	if len(data) == 0 || len(data) > MaxFileBytes {
		return nil, ErrFormat
	}
	if bytes.HasPrefix(data, []byte(ppkMagic)) {
		return readPPK(data)
	}
	return readPEM(data)
}

// Close overwrites the copies of the file that f holds. f opens nothing after.
func (f *File) Close() {
	for _, b := range f.copies {
		clear(b)
	}
	f.copies = nil
	f.open = func([]byte) (any, error) { return nil, ErrDamaged }
}

// opening lets two locked files be opened at once: each may cost the memory
// and time that this package allows.
var opening = make(chan struct{}, 2)

// Open returns the key. passphrase is used only when the file is locked.
func (f *File) Open(passphrase []byte) (*Key, error) {
	if f.Locked {
		if len(passphrase) == 0 {
			return nil, ErrNeedsPassphrase
		}
		if len(passphrase) > MaxPassphraseBytes {
			return nil, ErrPassphrase
		}
		opening <- struct{}{}
		defer func() { <-opening }()
	} else {
		passphrase = nil
	}
	private, err := f.open(passphrase)
	if err != nil {
		return nil, err
	}
	k := &Key{Private: private}
	var signer ssh.Signer
	switch p := private.(type) {
	case ed25519.PrivateKey:
		if len(p) != ed25519.PrivateKeySize {
			return nil, ErrDamaged
		}
	case *rsa.PrivateKey:
		if bits := p.N.BitLen(); bits < minRSABits || bits > maxRSABits {
			return nil, ErrKeyType
		}
		if p.Validate() != nil {
			return nil, ErrDamaged
		}
	default:
		return nil, ErrKeyType
	}
	if signer, err = ssh.NewSignerFromKey(private); err != nil {
		k.Clear()
		return nil, ErrDamaged
	}
	k.Public = signer.PublicKey()
	// The public half may be shown and installed on servers: it must be the
	// one of this key.
	if f.public != nil && !bytes.Equal(f.public.Marshal(), k.Public.Marshal()) {
		k.Clear()
		return nil, ErrDamaged
	}
	return k, nil
}

// checkPublic parses a public key blob and accepts the types and sizes a
// stored key may have.
func checkPublic(blob []byte) (ssh.PublicKey, error) {
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil, ErrDamaged
	}
	switch pub.Type() {
	case ssh.KeyAlgoED25519:
		return pub, nil
	case ssh.KeyAlgoRSA:
		c, ok := pub.(ssh.CryptoPublicKey)
		if !ok {
			return nil, ErrKeyType
		}
		k, ok := c.CryptoPublicKey().(*rsa.PublicKey)
		if !ok || k.N.BitLen() < minRSABits || k.N.BitLen() > maxRSABits {
			return nil, ErrKeyType
		}
		return pub, nil
	}
	return nil, ErrKeyType
}

// Info describes a key file by its public half.
type Info struct {
	Format, Type, Fingerprint string
	Bits                      int
}

// Info says what the file claims to hold. Only Open proves it.
func (f *File) Info() Info {
	i := Info{Format: f.Format}
	if f.public == nil {
		return i
	}
	i.Type, i.Fingerprint = f.public.Type(), ssh.FingerprintSHA256(f.public)
	if c, ok := f.public.(ssh.CryptoPublicKey); ok {
		switch k := c.CryptoPublicKey().(type) {
		case *rsa.PublicKey:
			i.Bits = k.N.BitLen()
		case ed25519.PublicKey:
			i.Bits = 8 * len(k)
		}
	}
	return i
}

// Public is the public half as the file has it.
func (f *File) Public() ssh.PublicKey { return f.public }
