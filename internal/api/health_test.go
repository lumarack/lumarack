package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// errVault fails every status read, as a broken database would.
type errVault struct{ noVault }

func (errVault) Status(context.Context) (vault.Status, error) {
	return vault.Status{}, errors.New("database is locked")
}

// TestHealthAndReady (T7.1 Decisions 1-2, T54): liveness stays 200 while
// sealed, readiness needs an unsealed vault, an uninitialized vault looks
// sealed, and the body holds exactly the two fields.
func TestHealthAndReady(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name               string
		vault              Vault
		path               string
		wantCode           int
		wantStatus, wantVt string
	}{
		{"uninitialized health", noVault{}, "/healthz", 200, "ok", "sealed"},
		{"uninitialized ready", noVault{}, "/readyz", 503, "sealed", "sealed"},
		{"sealed health", &fakeVault{state: vault.StateSealed}, "/healthz", 200, "ok", "sealed"},
		{"sealed ready", &fakeVault{state: vault.StateSealed}, "/readyz", 503, "sealed", "sealed"},
		{"unsealed health", &fakeVault{state: vault.StateUnsealed}, "/healthz", 200, "ok", "unsealed"},
		{"unsealed ready", &fakeVault{state: vault.StateUnsealed}, "/readyz", 200, "ready", "unsealed"},
		{"broken health", errVault{}, "/healthz", 503, "error", "unknown"},
		{"broken ready", errVault{}, "/readyz", 503, "error", "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := testConfig(fstest.MapFS{})
			cfg.Vault = tc.vault
			h := NewServer(cfg).Handler()
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), method, tc.path, nil))
				if rec.Code != tc.wantCode {
					t.Fatalf("%s: status = %d, want %d", method, rec.Code, tc.wantCode)
				}
				if got := rec.Header().Get("Cache-Control"); got != "no-store" {
					t.Errorf("Cache-Control = %q", got)
				}
				if rec.Header().Get("Content-Security-Policy") != strictCSP {
					t.Errorf("CSP = %q", rec.Header().Get("Content-Security-Policy"))
				}
				if method == http.MethodHead {
					continue
				}
				var body map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatalf("body %q: %v", rec.Body, err)
				}
				if len(body) != 2 || body["status"] != tc.wantStatus || body["vault"] != tc.wantVt {
					t.Errorf("body = %v, want exactly status %q and vault %q", body, tc.wantStatus, tc.wantVt)
				}
			}
		})
	}
}

// TestHealthRefusals: the health routes keep the Host allowlist (T22),
// answer GET and HEAD only, and are never served on a BMC host (T4.2).
func TestHealthRefusals(t *testing.T) {
	t.Parallel()
	h := NewServer(testConfig(fstest.MapFS{})).Handler()
	for _, path := range []string{"/healthz", "/readyz"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		r.Host = "evil.example"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusMisdirectedRequest {
			t.Errorf("%s with a foreign Host = %d, want 421", path, rec.Code)
		}
		r = httptest.NewRequestWithContext(t.Context(), http.MethodPut, path, nil)
		r.Header.Set("Origin", "http://"+testHost)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Errorf("PUT %s = %d, want it refused", path, rec.Code)
		}
	}

	bh := newBMCHarness(t)
	for _, path := range []string{"/healthz", "/readyz"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		r.Host = bh.bmcHost()
		rec := bh.serve(r)
		if rec.Code == http.StatusOK || rec.Header().Get("Content-Type") == "application/json" {
			t.Errorf("%s on a BMC host = %d %q, want the proxy's answer", path, rec.Code, rec.Body)
		}
	}
}

// TestRequestCounts: requests are counted by side only.
func TestRequestCounts(t *testing.T) {
	t.Parallel()
	cfg := testConfig(fstest.MapFS{})
	cfg.Requests = &RequestCounts{}
	h := NewServer(cfg).Handler()
	for range 3 {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil))
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
	r.Host = "evil.example"
	h.ServeHTTP(httptest.NewRecorder(), r)
	if cfg.Requests.App() != 3 || cfg.Requests.BMC() != 0 {
		t.Errorf("app %d bmc %d, want 3 and 0", cfg.Requests.App(), cfg.Requests.BMC())
	}
}

// countingVault counts status reads.
type countingVault struct {
	noVault
	n atomic.Int32
}

func (c *countingVault) Status(ctx context.Context) (vault.Status, error) {
	c.n.Add(1)
	return c.noVault.Status(ctx)
}

// TestHealthCached (T54): probes read the vault at most once a second.
func TestHealthCached(t *testing.T) {
	t.Parallel()
	v := &countingVault{}
	now := time.Unix(1700000000, 0)
	cfg := testConfig(fstest.MapFS{})
	cfg.Vault = v
	cfg.Now = func() time.Time { return now }
	h := NewServer(cfg).Handler()
	for range 10 {
		for _, p := range []string{"/healthz", "/readyz"} {
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, p, nil))
		}
	}
	if got := v.n.Load(); got != 1 {
		t.Fatalf("%d status reads, want 1", got)
	}
	now = now.Add(2 * time.Second)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil))
	if got := v.n.Load(); got != 2 {
		t.Fatalf("%d status reads after the cache expired, want 2", got)
	}
}
