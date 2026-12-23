package credential

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/pem"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/org"
)

// RSA key sizes accepted, in bits.
const (
	minRSABits = 2048
	maxRSABits = 8192
)

func cleanName(name string) (string, error) {
	name, err := org.CleanName(name)
	if err != nil {
		return "", ErrInvalidName
	}
	return name, nil
}

// validUsername checks a username for a profile of kind k. SSH usernames
// follow the ssh_user setting; BMC usernames are 1 to 64 bytes of text
// without control or format characters and without surrounding space.
func validUsername(k Kind, u string) bool {
	if k == KindSSH {
		return org.ValidSSHUser(u)
	}
	// VNC authentication has no user name; one may still be noted.
	if k == KindVNC && u == "" {
		return true
	}
	if u == "" || len(u) > maxBMCUsernameBytes || !utf8.ValidString(u) || strings.TrimSpace(u) != u {
		return false
	}
	for _, r := range u {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// TypedLogin checks a login that a user typed to try it (R0.13, T157), as
// creating a profile would, and returns it for one connection. The secret is
// a copy, a key in the form it would be stored in; the caller calls Clear.
func TypedLogin(k Kind, t SecretType, username string, secret []byte) (Credential, error) {
	if !validKind(k, t) {
		return Credential{}, ErrInvalidKind
	}
	if !validUsername(k, username) {
		return Credential{}, ErrInvalidUsername
	}
	checked, err := checkSecret(t, secret)
	if err != nil {
		return Credential{}, err
	}
	if t == SecretPassword {
		checked = bytes.Clone(checked)
	}
	return Credential{Username: username, SecretType: t, Secret: checked}, nil
}

// checkSecret validates a secret of type t. Its errors are constants that
// never quote the secret. It returns the form to store: a password as
// given, a private key re-encoded canonically (see canonicalPrivateKey).
// A returned key is a new slice the caller clears; a password is secret
// itself.
func checkSecret(t SecretType, secret []byte) ([]byte, error) {
	switch t {
	case SecretPassword:
		if !validPassword(secret) {
			return nil, ErrInvalidPassword
		}
		return secret, nil
	case SecretPrivateKey:
		key, ok := canonicalPrivateKey(secret)
		if !ok {
			return nil, ErrInvalidPrivateKey
		}
		return key, nil
	}
	return nil, ErrInvalidKind
}

// validPassword accepts 1 to MaxPasswordBytes of UTF-8 without control
// characters.
func validPassword(p []byte) bool {
	if len(p) == 0 || len(p) > MaxPasswordBytes || !utf8.Valid(p) {
		return false
	}
	for len(p) > 0 {
		r, n := utf8.DecodeRune(p)
		if unicode.IsControl(r) {
			return false
		}
		p = p[n:]
	}
	return true
}

// canonicalPrivateKey accepts exactly one unencrypted PEM private key,
// starting the input and followed by nothing but white space, that x/crypto/ssh parses, of the
// vetted types only (AGENTS.md): Ed25519, or RSA of minRSABits to
// maxRSABits. It returns the key re-encoded in OpenSSH form without a
// comment, so that nothing but the parsed key is stored. Parse errors are
// dropped, since they may quote the key.
func canonicalPrivateKey(data []byte) ([]byte, bool) {
	if len(data) == 0 || len(data) > MaxPrivateKeyBytes {
		return nil, false
	}
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN ")) {
		return nil, false
	}
	block, rest := pem.Decode(data)
	if block == nil || len(bytes.TrimSpace(rest)) > 0 {
		return nil, false
	}
	key, err := ssh.ParseRawPrivateKey(pem.EncodeToMemory(block))
	if err != nil {
		return nil, false
	}
	switch k := key.(type) {
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return nil, false
		}
	case *ed25519.PrivateKey:
		if k == nil || len(*k) != ed25519.PrivateKeySize {
			return nil, false
		}
		key = *k
	case *rsa.PrivateKey:
		if bits := k.N.BitLen(); bits < minRSABits || bits > maxRSABits || k.Validate() != nil {
			return nil, false
		}
	default:
		return nil, false
	}
	out, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return nil, false
	}
	return pem.EncodeToMemory(out), true
}
