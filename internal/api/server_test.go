package api

import (
	"context"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
	"time"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// testHost is the Host of httptest requests.
const testHost = "example.com"

func testConfig(ui fs.FS) Config {
	return Config{Addr: "127.0.0.1:0", AllowedHosts: []string{testHost}, Logger: discardLogger(), UI: ui, Auth: &fakeAuth{}}
}

func TestHealthz(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		method   string
		path     string
		wantCode int
		wantBody string
	}{
		{name: "get", method: http.MethodGet, path: "/healthz", wantCode: http.StatusOK, wantBody: `{"status":"ok","vault":"sealed"}` + "\n"},
		{name: "post without origin", method: http.MethodPost, path: "/healthz", wantCode: http.StatusForbidden},
		{name: "unknown asset", method: http.MethodGet, path: "/nope.js", wantCode: http.StatusNotFound},
	}

	h := NewServer(testConfig(fstest.MapFS{})).Handler()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantCode)
			}
			if tc.wantBody != "" && rec.Body.String() != tc.wantBody {
				t.Fatalf("body = %q, want %q", rec.Body.String(), tc.wantBody)
			}
		})
	}
}

func TestServeStopsOnContextCancel(t *testing.T) {
	t.Parallel()

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- NewServer(Config{Addr: ln.Addr().String(), AllowedHosts: []string{ln.Addr().String()}, Logger: discardLogger(), UI: fstest.MapFS{}, Auth: &fakeAuth{}}).Serve(ctx, ln)
	}()

	url := "http://" + ln.Addr().String() + "/healthz"
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v, want nil", err)
		}
	case <-time.After(ShutdownTimeout + time.Second):
		t.Fatal("server did not stop after context cancel")
	}
}

func TestRunListenError(t *testing.T) {
	t.Parallel()

	if err := NewServer(Config{Addr: "not-an-address", Logger: discardLogger(), UI: fstest.MapFS{}, Auth: &fakeAuth{}}).Run(t.Context()); err == nil {
		t.Fatal("Run with an invalid address returned nil, want error")
	}
}
