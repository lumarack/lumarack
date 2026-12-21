// Command keycloakcerts writes a throwaway CA and a TLS certificate for the
// Keycloak acceptance harness (T10.3c, test/keycloak): ca.pem, keycloak.pem
// and keycloak.key, valid for 127.0.0.1, ::1 and localhost, for 30 days.
//
//	go run ./tools/keycloakcerts test/keycloak/.certs
//
// The files are test values: the key is made readable by the container's
// user, never reused, and the directory is ignored by git.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: keycloakcerts <output directory>")
		os.Exit(2)
	}
	if err := run(os.Args[1], time.Now()); err != nil {
		fmt.Fprintln(os.Stderr, "keycloakcerts:", err)
		os.Exit(1)
	}
}

func run(dir string, now time.Time) error {
	// The container runs as another user and must traverse the directory too.
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 G703 -- the operator names the directory
		return fmt.Errorf("creating %s: %w", dir, err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generating CA key: %w", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "Lumarack Keycloak harness CA (test only)"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("creating CA: %w", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return fmt.Errorf("parsing CA: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generating key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "keycloak (test only)"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("creating certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("encoding key: %w", err)
	}
	return errors.Join(
		write(filepath.Join(dir, "ca.pem"), "CERTIFICATE", caDER, 0o644),
		write(filepath.Join(dir, "keycloak.pem"), "CERTIFICATE", der, 0o644),
		// The container runs as another user and must read the key; it is a
		// throwaway test key for a loopback-only container.
		write(filepath.Join(dir, "keycloak.key"), "EC PRIVATE KEY", keyDER, 0o644),
	)
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return n
}

func write(path, typ string, der []byte, mode os.FileMode) error {
	b := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	if err := os.WriteFile(path, b, mode); err != nil { // #nosec G306 G703 -- test-only material, see run; the operator names the path
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}
