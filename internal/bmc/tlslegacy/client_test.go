package tlslegacy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// bmcServer is an in-process HTTPS server standing in for a BMC.
type bmcServer struct {
	l        *pipeListener
	cert     tls.Certificate
	requests atomic.Int32
	dials    atomic.Int32
}

func newBMCServer(t *testing.T, cert tls.Certificate) *bmcServer {
	t.Helper()
	b := &bmcServer{l: newPipeListener(), cert: cert}
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.test/login", http.StatusFound)
	})
	mux.HandleFunc("/sized", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 2048))
	})
	mux.HandleFunc("/chunked", func(w http.ResponseWriter, _ *http.Request) {
		for range 4 {
			_, _ = w.Write(make([]byte, 512))
			w.(http.Flusher).Flush()
		}
	})
	mux.HandleFunc("/exact", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, 1024))
	})
	// Stalling handlers wait for the end of the test, not for the request
	// context: the client's close_notify cancels that context, and the
	// handler's return would then end the body cleanly, racing the
	// client's own deadline.
	release := make(chan struct{})
	mux.HandleFunc("/stall", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("partial"))
		w.(http.Flusher).Flush()
		<-release
	})
	mux.HandleFunc("/silent", func(http.ResponseWriter, *http.Request) {
		<-release
	})
	// /upgrade answers 101 with the Upgrade value the query names and then
	// echoes what it reads.
	mux.HandleFunc("/upgrade", func(w http.ResponseWriter, r *http.Request) {
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " +
			r.URL.Query().Get("as") + "\r\n\r\n")
		_ = rw.Flush()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(rw, buf); err == nil {
			_, _ = c.Write(buf)
		}
	})
	mux.HandleFunc("/bigheader", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Big", strings.Repeat("a", 70<<10))
	})
	cfg := serverConfig(cert, "tls12")
	cfg.NextProtos = []string{"h2", "http/1.1"}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b.requests.Add(1)
			mux.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() { _ = srv.Serve(tls.NewListener(b.l, cfg)) }()
	t.Cleanup(func() { close(release); _ = srv.Close(); _ = b.l.Close() })
	return b
}

// dial is the pinned DialFunc the pin service will supply.
func (b *bmcServer) dial(pin string) DialFunc {
	return func(ctx context.Context) (*Conn, error) {
		b.dials.Add(1)
		c, err := b.l.dial()
		if err != nil {
			return nil, err
		}
		tc, _, err := Handshake(ctx, c, Params{Profile: Modern, ServerName: "bmc.test", Pin: pin})
		return tc, err
	}
}

func (b *bmcServer) client(t *testing.T, pin string, limit int64) *http.Client {
	t.Helper()
	return b.clientWith(t, ClientConfig{Address: "bmc.test", Port: 443, Dial: b.dial(pin), MaxBodyBytes: limit})
}

func (b *bmcServer) clientWith(t *testing.T, cfg ClientConfig) *http.Client {
	t.Helper()
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func get(t *testing.T, c *http.Client, rawURL string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if resp != nil {
		t.Cleanup(func() { _ = resp.Body.Close() })
	}
	return resp, err
}

// getErr is get for requests expected to fail.
func getErr(t *testing.T, c *http.Client, rawURL string) error {
	t.Helper()
	resp, err := get(t, c, rawURL)
	if resp != nil {
		_ = resp.Body.Close()
	}
	return err
}

func TestClientPinned(t *testing.T) {
	t.Parallel()
	a, b, _ := rsaKeys(t)
	cert := selfSigned(t, a, 1)
	srv := newBMCServer(t, cert)
	c := srv.client(t, Fingerprint(cert.Leaf), 0)
	for _, u := range []string{"https://bmc.test/ok", "https://BMC.test:443/ok"} {
		resp, err := get(t, c, u)
		if err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil || string(body) != "ok" || resp.Proto != "HTTP/1.1" {
			t.Fatalf("%s: body %q, proto %s, err %v", u, body, resp.Proto, err)
		}
	}

	// A mismatched pin fails inside the handshake: the server never
	// receives a request.
	other := selfSigned(t, b, 2)
	bad := srv.client(t, Fingerprint(other.Leaf), 0)
	before := srv.requests.Load()
	if err := getErr(t, bad, "https://bmc.test/ok"); !errors.Is(err, ErrPinMismatch) {
		t.Fatalf("mismatched pin: %v", err)
	}
	if err := getErr(t, srv.client(t, "", 0), "https://bmc.test/ok"); !errors.Is(err, ErrUnpinned) {
		t.Fatalf("no pin: %v", err)
	}
	if srv.requests.Load() != before {
		t.Fatal("a request reached a server whose certificate was refused")
	}
}

func TestClientRefusesForeignURLs(t *testing.T) {
	t.Parallel()
	a, _, _ := rsaKeys(t)
	cert := selfSigned(t, a, 1)
	srv := newBMCServer(t, cert)
	c := srv.client(t, Fingerprint(cert.Leaf), 0)
	for _, u := range []string{"http://bmc.test/ok", "https://other.test/ok", "https://bmc.test:8443/ok",
		"https://user:pw@bmc.test/ok", "https://bmc.test.evil/ok", "https://10.0.0.1/ok"} {
		if err := getErr(t, c, u); !errors.Is(err, ErrForeignURL) {
			t.Errorf("%s: %v", u, err)
		}
	}
	if srv.dials.Load() != 0 {
		t.Fatalf("%d dials for foreign URLs", srv.dials.Load())
	}

	// Redirects are returned, never followed.
	resp, err := get(t, c, "https://bmc.test/redirect")
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("redirect: %v %v", resp, err)
	}
	defer func() { _ = resp.Body.Close() }()
}

func TestClientIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	t.Setenv("HTTP_PROXY", "http://proxy.invalid:3128")
	a, _, _ := rsaKeys(t)
	cert := selfSigned(t, a, 1)
	srv := newBMCServer(t, cert)
	c := srv.client(t, Fingerprint(cert.Leaf), 0)
	if err := getErr(t, c, "https://bmc.test/ok"); err != nil {
		t.Fatalf("with proxy variables set: %v", err)
	}
	if c.Transport.(*guard).next.Proxy != nil {
		t.Fatal("the transport has a proxy function")
	}
}

func TestClientRequestTimeout(t *testing.T) {
	t.Parallel()
	a, _, _ := rsaKeys(t)
	cert := selfSigned(t, a, 1)
	srv := newBMCServer(t, cert)
	c := srv.clientWith(t, ClientConfig{Address: "bmc.test", Port: 443, Dial: srv.dial(Fingerprint(cert.Leaf)),
		RequestTimeout: 300 * time.Millisecond})
	// Open the connection first, under a deadline of its own: the dial and
	// the RSA handshake are slow on a loaded machine, and they would
	// otherwise count against the 300 ms the stalled request is given.
	warm, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	wreq, err := http.NewRequestWithContext(warm, http.MethodGet, "https://bmc.test/ok", nil)
	if err != nil {
		t.Fatal(err)
	}
	wresp, err := c.Do(wreq)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, wresp.Body)
	_ = wresp.Body.Close()
	// A request without a deadline gets one, which also bounds the body.
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://bmc.test/stall", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.ReadAll(resp.Body); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stalled body: %v", err)
	}
	req, err = http.NewRequestWithContext(context.Background(), http.MethodGet, "https://bmc.test/silent", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := c.Do(req); !errors.Is(err, context.DeadlineExceeded) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("silent server: %v", err)
	}
}

func TestClientCloseIdleConnections(t *testing.T) {
	t.Parallel()
	a, _, _ := rsaKeys(t)
	cert := selfSigned(t, a, 1)
	srv := newBMCServer(t, cert)
	c := srv.client(t, Fingerprint(cert.Leaf), 0)
	read := func() {
		resp, err := get(t, c, "https://bmc.test/ok")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	read()
	read()
	if n := srv.dials.Load(); n != 1 {
		t.Fatalf("%d dials, want the idle connection reused", n)
	}
	c.CloseIdleConnections()
	read()
	if n := srv.dials.Load(); n != 2 {
		t.Fatalf("%d dials, want a new one after CloseIdleConnections", n)
	}
}

// Errors never carry text the server sent.
func TestClientErrorsHidePeerText(t *testing.T) {
	t.Parallel()
	a, _, _ := rsaKeys(t)
	cert := selfSigned(t, a, 1)
	l := newPipeListener()
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		ln := tls.NewListener(l, serverConfig(cert, "tls12"))
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = conn.Read(make([]byte, 4096))
				_, _ = io.WriteString(conn, "HTTP/1.1 2x0 MARKER-FROM-BMC\r\nX-MARKER-FROM-BMC\r\n\r\n")
			}()
		}
	}()
	b := &bmcServer{l: l, cert: cert}
	c := b.client(t, Fingerprint(cert.Leaf), 0)
	err := getErr(t, c, "https://bmc.test/ok")
	if !errors.Is(err, ErrHTTP) || strings.Contains(err.Error(), "MARKER") {
		t.Fatalf("err %v", err)
	}
}

func TestClientBounds(t *testing.T) {
	t.Parallel()
	a, _, _ := rsaKeys(t)
	cert := selfSigned(t, a, 1)
	srv := newBMCServer(t, cert)
	c := srv.client(t, Fingerprint(cert.Leaf), 1024)

	if err := getErr(t, c, "https://bmc.test/sized"); !errors.Is(err, ErrBodyTooLarge) {
		t.Errorf("declared length over the limit: %v", err)
	}
	resp, err := get(t, c, "https://bmc.test/chunked")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.ReadAll(resp.Body); !errors.Is(err, ErrBodyTooLarge) {
		t.Errorf("streamed body over the limit: %v", err)
	}
	resp, err = get(t, c, "https://bmc.test/exact")
	if err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(resp.Body); err != nil || len(body) != 1024 {
		t.Errorf("body at the limit: %d bytes, %v", len(body), err)
	}
	if err := getErr(t, c, "https://bmc.test/bigheader"); err == nil {
		t.Error("oversized headers accepted")
	}
}

func TestNewClientConfig(t *testing.T) {
	t.Parallel()
	dial := func(context.Context) (*Conn, error) { return nil, errors.New("unused") }
	for _, cfg := range []ClientConfig{{Port: 443, Dial: dial}, {Address: "a", Port: 0, Dial: dial},
		{Address: "a", Port: 70000, Dial: dial}, {Address: "a", Port: 443}} {
		if _, err := NewClient(cfg); !errors.Is(err, ErrClientConfig) {
			t.Errorf("%+v: %v", cfg, err)
		}
	}
}

func TestHostPort(t *testing.T) {
	t.Parallel()
	if hostPort("FD00:0::1", "443") != hostPort("fd00::1", "443") || hostPort("BMC.Test", "443") != "bmc.test:443" {
		t.Fatal("hostPort does not normalize")
	}
	for raw, want := range map[string]string{
		"https://[fd00::1]/redfish/v1":     hostPort("fd00::1", "443"),
		"https://[::ffff:10.0.0.5]/":       hostPort("10.0.0.5", "443"),
		"https://bmc.test/":                hostPort("bmc.test", "443"),
		"https://bmc.test:8443/":           hostPort("bmc.test", "8443"),
		"https://BMC.TEST:443/redfish/v1/": hostPort("bmc.test", "443"),
	} {
		u, err := url.Parse(raw)
		if err != nil || urlHostPort(u) != want {
			t.Errorf("%s: %q, want %q", raw, urlHostPort(u), want)
		}
	}
}

func TestLimitedBody(t *testing.T) {
	t.Parallel()
	for data, wantErr := range map[string]bool{"12345": false, "123456": true, "": false} {
		b := &limitedBody{rc: io.NopCloser(strings.NewReader(data)), left: 5}
		got, err := io.ReadAll(b)
		if errors.Is(err, ErrBodyTooLarge) != wantErr || len(got) > 5 {
			t.Errorf("%q: read %q, err %v", data, got, err)
		}
	}
}

// TestClientUpgrade: a 101 passes only for a WebSocket upgrade the request
// asked for, as a connection to write to (T4.2c).
func TestClientUpgrade(t *testing.T) {
	t.Parallel()
	a, _, _ := rsaKeys(t)
	cert := selfSigned(t, a, 1)
	srv := newBMCServer(t, cert)
	c := srv.client(t, Fingerprint(cert.Leaf), 1024)
	// do returns the upgraded connection, or the client's error.
	do := func(upgrade, as string) (io.ReadWriteCloser, error) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://bmc.test/upgrade?as="+as, nil)
		if err != nil {
			t.Fatal(err)
		}
		if upgrade != "" {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", upgrade)
		}
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		rwc, ok := resp.Body.(io.ReadWriteCloser)
		if resp.StatusCode != http.StatusSwitchingProtocols || !ok {
			_ = resp.Body.Close()
			t.Fatalf("status %d, body %T", resp.StatusCode, resp.Body)
		}
		t.Cleanup(func() { _ = rwc.Close() })
		return rwc, nil
	}
	for _, tc := range []struct{ upgrade, as string }{{"", "websocket"}, {"websocket", "h2c"}, {"h2c", "h2c"}} {
		if _, err := do(tc.upgrade, tc.as); !errors.Is(err, ErrHTTP) {
			t.Errorf("upgrade %q answered as %q: %v", tc.upgrade, tc.as, err)
		}
	}
	rwc, err := do("websocket", "websocket")
	if err != nil {
		t.Fatalf("websocket upgrade: %v", err)
	}
	if _, err := rwc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(rwc, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q %v", buf, err)
	}
}
