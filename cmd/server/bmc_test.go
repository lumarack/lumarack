package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"
)

// TestBMCConfig: bmc.domain and bmc.tls validation (T4.2).
func TestBMCConfig(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	exposed := []string{"--data-dir", dir, "--listen", "0.0.0.0:8443", "--allowed-hosts", "lumarack.example.com",
		"--tls-cert-file", "c.pem", "--tls-key-file", "k.pem"}
	loopback := []string{"--data-dir", dir}
	tests := []struct {
		name               string
		args               []string
		wantDomain, wantPt string
		wantErr            string
	}{
		{name: "off", args: exposed},
		{name: "domain", args: append(exposed, "--bmc-domain", "BMC.example.com"), wantDomain: "bmc.example.com"},
		{name: "domain with port", args: append(exposed, "--bmc-domain", "bmc.example.com:9443"),
			wantDomain: "bmc.example.com", wantPt: "9443"},
		{name: "own cert", args: append(exposed, "--bmc-domain", "bmc.example.com", "--bmc-tls-cert-file", "b.pem",
			"--bmc-tls-key-file", "bk.pem"), wantDomain: "bmc.example.com"},
		{name: "invalid", args: append(exposed, "--bmc-domain", "*.example.com"), wantErr: "invalid bmc.domain"},
		{name: "ip", args: append(exposed, "--bmc-domain", "10.0.0.1"), wantErr: "invalid bmc.domain"},
		{name: "equals app host", args: append(exposed[:4:4], "--allowed-hosts", "bmc.example.com",
			"--tls-cert-file", "c.pem", "--tls-key-file", "k.pem", "--bmc-domain", "bmc.example.com"),
			wantErr: "must not equal or contain"},
		{name: "contains app host", args: append(exposed[:4:4], "--allowed-hosts", "app.bmc.example.com:8443",
			"--tls-cert-file", "c.pem", "--tls-key-file", "k.pem", "--bmc-domain", "bmc.example.com"),
			wantErr: "must not equal or contain"},
		{name: "contains app host with a trailing dot", args: append(exposed[:4:4], "--allowed-hosts", "app.bmc.example.com.",
			"--tls-cert-file", "c.pem", "--tls-key-file", "k.pem", "--bmc-domain", "bmc.example.com"),
			wantErr: "must not equal or contain"},
		{name: "sibling of app host", args: append(exposed[:4:4], "--allowed-hosts", "example.com",
			"--tls-cert-file", "c.pem", "--tls-key-file", "k.pem", "--bmc-domain", "bmc.example.com"),
			wantDomain: "bmc.example.com"},
		{name: "loopback needs .localhost", args: append(loopback, "--bmc-domain", "bmc.example.com"),
			wantErr: ".localhost"},
		{name: "loopback .localhost", args: append(loopback, "--bmc-domain", "bmc.localhost"), wantDomain: "bmc.localhost"},
		{name: "cert without key", args: append(exposed, "--bmc-domain", "bmc.example.com", "--bmc-tls-cert-file", "b.pem"),
			wantErr: "set together"},
		{name: "cert without domain", args: append(exposed, "--bmc-tls-cert-file", "b.pem", "--bmc-tls-key-file", "bk.pem"),
			wantErr: "needs bmc.domain"},
		{name: "cert without own TLS", args: append(loopback, "--bmc-domain", "bmc.localhost",
			"--bmc-tls-cert-file", "b.pem", "--bmc-tls-key-file", "bk.pem"), wantErr: "needs tls.cert_file"},
	}
	for _, tc := range tests {
		cfg, err := parseConfig(tc.args, envMap(nil), io.Discard)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s: err %v, want %q", tc.name, err, tc.wantErr)
			}
			continue
		}
		if err != nil || cfg.bmcDomain != tc.wantDomain || cfg.bmcPort != tc.wantPt {
			t.Errorf("%s: %q %q %v", tc.name, cfg.bmcDomain, cfg.bmcPort, err)
		}
	}
	// The environment and the file set it too.
	cfg, err := parseConfig(loopback, envMap(map[string]string{"LUMARACK_BMC_DOMAIN": "bmc.localhost"}), io.Discard)
	if err != nil || cfg.bmcDomain != "bmc.localhost" {
		t.Fatalf("env: %q %v", cfg.bmcDomain, err)
	}
	fdir := t.TempDir()
	writeConfig(t, fdir, "bmc:\n  domain: bmc.localhost\n")
	if cfg, err = parseConfig([]string{"--data-dir", fdir}, envMap(nil), io.Discard); err != nil || cfg.bmcDomain != "bmc.localhost" {
		t.Fatalf("file: %q %v", cfg.bmcDomain, err)
	}
}

// certFor returns a self-signed certificate for names.
func certFor(t *testing.T, names ...string) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestCheckBMCCertificate: the server refuses to start unless the
// certificate served for BMC hosts covers them.
func TestCheckBMCCertificate(t *testing.T) {
	t.Parallel()
	cfg := config{bmcDomain: "bmc.example.com"}
	app := certFor(t, "lumarack.example.com")
	both := certFor(t, "lumarack.example.com", "*.bmc.example.com")
	wild := certFor(t, "*.bmc.example.com")
	other := certFor(t, "*.example.com")
	for _, tc := range []struct {
		name      string
		cfg       config
		cert, bmc *tls.Certificate
		wantErr   string
	}{
		{"proxy off", config{}, app, nil, ""},
		{"main covers", cfg, both, nil, ""},
		{"own cert covers", cfg, app, wild, ""},
		{"main does not cover", cfg, app, nil, "tls.cert_file does not cover"},
		{"own cert does not cover", cfg, both, other, "bmc.tls.cert_file does not cover"},
	} {
		err := checkBMCCertificate(tc.cfg, tc.cert, tc.bmc)
		if (tc.wantErr == "" && err != nil) || (tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr))) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
