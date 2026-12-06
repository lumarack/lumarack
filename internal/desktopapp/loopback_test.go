package desktopapp

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// TestBrowserArgs: without a port every name resolves to nothing and all
// traffic goes to the dead proxy; with one, only wails.localhost is mapped
// to the loopback port and bypasses the proxy, before the catch-all.
func TestBrowserArgs(t *testing.T) {
	t.Parallel()
	closed := strings.Join(BrowserArgs(0), " ")
	if strings.Contains(closed, "wails.localhost") || !strings.Contains(closed, `"MAP * ~NOTFOUND"`) ||
		!strings.Contains(closed, "--proxy-bypass-list=<-loopback>") {
		t.Fatalf("no port: %s", closed)
	}
	open := strings.Join(BrowserArgs(4321), " ")
	for _, want := range []string{
		"--proxy-server=http://proxy.invalid:9",
		"--proxy-bypass-list=<-loopback>;wails.localhost",
		`--host-resolver-rules="MAP wails.localhost 127.0.0.1:4321, MAP * ~NOTFOUND"`,
	} {
		if !strings.Contains(open, want) {
			t.Errorf("args %s lack %s", open, want)
		}
	}
	if strings.Contains(open, "lumarack.localhost") || strings.Contains(open, "127.0.0.1;") {
		t.Errorf("only wails.localhost may be reachable: %s", open)
	}
}

// TestLoopbackServed: Open serves the loopback listener until Close: the
// app side answers only upgrades, a BMC proxy host goes to the proxy, any
// other host is misdirected, and Close stops it.
func TestLoopbackServed(t *testing.T) {
	t.Parallel()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	var logs bytes.Buffer
	app, err := Open(t.Context(), Options{DataDir: t.TempDir(), Keychain: &memKeychain{items: map[string][]byte{}},
		RedfishInterval: -1, Listener: ln, OpenURL: func(string) error { return nil },
		UI:     fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}},
		Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", "127.0.0.1:"+port)
		}}}
	get := func(host string) int {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+"/", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := get("wails.localhost"); code != http.StatusNotFound {
		t.Errorf("app side, plain GET: %d", code)
	}
	if code := get("evil.example"); code != http.StatusMisdirectedRequest {
		t.Errorf("other host: %d", code)
	}
	bmcHost := "01900000-0000-7000-8000-000000000000." + BMCDomain + ":" + port
	if code := get(bmcHost); code == http.StatusMisdirectedRequest || code == http.StatusNotFound {
		t.Errorf("BMC host not served by the proxy: %d", code)
	}
	app.Close()
	if c, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", "127.0.0.1:"+port); err == nil {
		_ = c.Close()
		t.Fatal("the listener is still open after Close")
	}
}
