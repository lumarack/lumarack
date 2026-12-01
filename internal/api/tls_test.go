package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
	"time"
)

// selfSigned returns a certificate for 127.0.0.1 and a pool trusting it.
func selfSigned(t *testing.T) (*tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// serveTLS starts a TLS server on a free loopback port and returns its address.
func serveTLS(t *testing.T) (string, *x509.CertPool) {
	t.Helper()
	cert, pool := selfSigned(t)
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- NewServer(Config{Addr: addr, TLSCertificate: cert, AllowedHosts: []string{addr},
			Logger: discardLogger(), UI: fstest.MapFS{}, Auth: &fakeAuth{}}).Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return addr, pool
}

// result is what the tests need from a response, whose body is closed.
type result struct {
	status int
	header http.Header
	tls    *tls.ConnectionState
}

func get(t *testing.T, client *http.Client, url string) (result, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return result{}, err
	}
	_ = resp.Body.Close()
	return result{status: resp.StatusCode, header: resp.Header, tls: resp.TLS}, nil
}

// The app's own HTTPS server accepts TLS 1.2 and 1.3 only, and sends HSTS.
func TestServeTLS(t *testing.T) {
	t.Parallel()
	addr, pool := serveTLS(t)
	client := func(minV, maxV uint16) *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: minV, MaxVersion: maxV}}} // #nosec G402 -- probing the server's minimum
	}

	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		resp, err := get(t, client(v, v), "https://"+addr+"/healthz")
		if err != nil {
			t.Fatalf("%s: %v", tls.VersionName(v), err)
		}
		if resp.status != http.StatusOK || resp.tls == nil || resp.tls.Version != v {
			t.Fatalf("%s: status %d, state %+v", tls.VersionName(v), resp.status, resp.tls)
		}
		if got := resp.header.Get("Strict-Transport-Security"); got != hstsValue {
			t.Fatalf("HSTS = %q, want %q", got, hstsValue)
		}
	}
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		if _, err := get(t, client(v, v), "https://"+addr+"/healthz"); err == nil {
			t.Fatalf("%s handshake succeeded", tls.VersionName(v))
		}
	}

	// Plain HTTP on the TLS port is not served.
	resp, err := get(t, &http.Client{Timeout: 5 * time.Second}, "http://"+addr+"/healthz")
	if err == nil && resp.status == http.StatusOK {
		t.Fatal("plain HTTP served on the TLS listener")
	}
}

// Without TLS there is no HSTS header: browsers ignore it over HTTP, and a
// loopback install must not pin itself to HTTPS.
func TestNoHSTSWithoutTLS(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	NewServer(testConfig(fstest.MapFS{})).Handler().ServeHTTP(rec,
		httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil))
	if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("HSTS = %q without TLS", got)
	}
}
