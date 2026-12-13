package vmedia

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// selfSigned returns a certificate for 127.0.0.1 and a pool trusting it.
func selfSigned(t *testing.T) (*tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// The listener serves HTTPS with TLS 1.2 or later: an image to its
// source, the constant 404 to anyone else.
func TestTLSListener(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	data := []byte("installer image over TLS")
	e.image(t, "a.iso", data)
	cert, pool := selfSigned(t)
	srv := NewServer(e.svc.Handler(), cert, nil)
	if srv.WriteTimeout != 0 || srv.ReadTimeout != 0 || srv.ReadHeaderTimeout == 0 || srv.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("server settings: %+v", srv)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve: %v", err)
		}
	})
	base := "https://" + ln.Addr().String()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	get := func(path string) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, base+path, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	// A real token, issued to a routable address: loopback is the wrong
	// source.
	path, _ := e.issue(t, "a.iso")
	if code, body := get(path); code != http.StatusNotFound || len(body) != 0 {
		t.Fatalf("wrong source over TLS: %d %q", code, body)
	}

	// A token bound to loopback, which Issue never creates, shows a full
	// read over TLS.
	raw := make([]byte, tokenBytes)
	_, _ = rand.Read(raw)
	im, _ := e.svc.image("a.iso")
	e.svc.add(&token{id: "t-loop", workspaceID: testWS, endpointID: testEP, endpointAddr: bmcAddr,
		sources: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, f: im.file(), expires: e.clock().Add(time.Hour),
		hash: sha256.Sum256(raw)})
	if _, err := e.db.ExecContext(t.Context(), `INSERT INTO vmedia_tokens (id, token_hash, workspace_id, endpoint_id,
		endpoint_address, sources, dir, image, size, mtime_ns, created_by, created_at, expires_at)
		VALUES ('t-loop', randomblob(32), 'ws-a', 'ep-1', '10.0.0.7', '127.0.0.1', ?, 'a.iso', 1, 1, 'u', 'x', 'x')`, e.dir); err != nil {
		t.Fatal(err)
	}
	loopPath := "/vm/" + base64.RawURLEncoding.EncodeToString(raw) + "/a.iso"
	if code, body := get(loopPath); code != http.StatusOK || string(body) != string(data) {
		t.Fatalf("over TLS: %d %q", code, body)
	}

	// TLS 1.1 is refused.
	old := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11} // #nosec G402 -- checks that the listener refuses it
	conn, err := (&tls.Dialer{Config: old}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err == nil {
		_ = conn.Close()
		t.Fatal("TLS 1.1 accepted")
	}
}

// A plain-HTTP server has no TLS configuration.
func TestHTTPServer(t *testing.T) {
	t.Parallel()
	srv := NewServer(http.NotFoundHandler(), nil, nil)
	if srv.TLSConfig != nil || srv.MaxHeaderBytes != maxHeaderBytes {
		t.Fatalf("server: %+v", srv)
	}
}
