package main

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRunWritesVerifiableChain(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := run(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	load := func(name string) *x509.Certificate {
		b, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- temp dir
		if err != nil {
			t.Fatal(err)
		}
		blk, _ := pem.Decode(b)
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	roots := x509.NewCertPool()
	roots.AddCert(load("ca.pem"))
	for _, name := range []string{"127.0.0.1", "localhost"} {
		opts := x509.VerifyOptions{Roots: roots, DNSName: name}
		if name == "127.0.0.1" {
			opts.DNSName = "127.0.0.1"
		}
		if _, err := load("keycloak.pem").Verify(opts); err != nil {
			t.Errorf("verify %s: %v", name, err)
		}
	}
}
