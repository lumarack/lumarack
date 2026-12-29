package keyfile

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"testing"
)

func marshalPKCS1(k *rsa.PrivateKey) []byte { return x509.MarshalPKCS1PrivateKey(k) }

// weakRSA is a key that must be refused.
func weakRSA(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: a weak key to refuse
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func edSeed(seed []byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(seed) }
