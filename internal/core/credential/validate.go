package credential

import (
	"bytes"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/credential/keyfile"
	"github.com/lumarack/lumarack/internal/core/org"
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
// a copy, a key without its passphrase; the caller calls Clear.
func TypedLogin(k Kind, t SecretType, username string, secret, passphrase []byte) (Credential, error) {
	if !validKind(k, t) {
		return Credential{}, ErrInvalidKind
	}
	if !validUsername(k, username) {
		return Credential{}, ErrInvalidUsername
	}
	checked, err := checkSecret(t, secret, passphrase)
	if err != nil {
		return Credential{}, err
	}
	if t == SecretPassword {
		checked = bytes.Clone(checked)
	}
	return Credential{Username: username, SecretType: t, Secret: checked}, nil
}

// WithSecond adds the password that a server wants after the key.
func (c Credential) WithSecond(password []byte) (Credential, error) {
	if len(password) == 0 {
		return c, nil
	}
	if c.SecretType != SecretPrivateKey {
		return Credential{}, ErrInvalidKind
	}
	if !validPassword(password) {
		return Credential{}, ErrInvalidPassword
	}
	c.Second = bytes.Clone(password)
	return c, nil
}

// checkSecret validates a secret of type t. Its errors are constants that
// never quote the secret. It returns the form to store: a password as
// given, a private key re-encoded canonically (see canonicalPrivateKey).
// A returned key is a new slice the caller clears; a password is secret
// itself.
func checkSecret(t SecretType, secret, passphrase []byte) ([]byte, error) {
	switch t {
	case SecretPassword:
		if !validPassword(secret) {
			return nil, ErrInvalidPassword
		}
		return secret, nil
	case SecretPrivateKey:
		return canonicalPrivateKey(secret, passphrase)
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

// canonicalPrivateKey reads a key file (keyfile) with its passphrase, if it
// has one, and returns the key re-encoded in OpenSSH form without passphrase
// and comment, so that nothing but the parsed key is stored. It accepts the
// vetted types only (AGENTS.md): Ed25519, or RSA of 2048 to 8192 bits. The
// caller clears the result.
func canonicalPrivateKey(data, passphrase []byte) ([]byte, error) {
	f, err := keyfile.Read(data)
	if err != nil {
		return nil, keyFileError(err)
	}
	defer f.Close()
	k, err := f.Open(passphrase)
	if err != nil {
		return nil, keyFileError(err)
	}
	defer k.Clear()
	out, err := k.PEM()
	if err != nil {
		return nil, keyFileError(err)
	}
	return out, nil
}

// lockedPrivateKey returns a copy of a key file that stays locked with its
// passphrase (T221). With the passphrase it proves that both fit; without one
// the first opening does.
func lockedPrivateKey(data, passphrase []byte) ([]byte, error) {
	f, err := keyfile.Read(data)
	if err != nil {
		return nil, keyFileError(err)
	}
	defer f.Close()
	if !f.Locked {
		return nil, ErrKeyNotLocked
	}
	if len(passphrase) > 0 {
		k, err := f.Open(passphrase)
		if err != nil {
			return nil, keyFileError(err)
		}
		k.Clear()
	}
	return bytes.Clone(data), nil
}

// isLocked says that a stored key is still locked with its passphrase.
func isLocked(stored []byte) bool {
	f, err := keyfile.Read(stored)
	if err != nil {
		return false
	}
	defer f.Close()
	return f.Locked
}

// sameKey says that two stored keys have the same public half.
func sameKey(a, b []byte) bool {
	public := func(stored []byte) []byte {
		f, err := keyfile.Read(stored)
		if err != nil {
			return nil
		}
		defer f.Close()
		if f.Public() == nil {
			return nil
		}
		return f.Public().Marshal()
	}
	k := public(a)
	return k != nil && bytes.Equal(k, public(b))
}
