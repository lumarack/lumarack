package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

var builtUI = fstest.MapFS{
	"index.html":                     {Data: []byte("<!doctype html><title>index</title>")},
	"200.html":                       {Data: []byte("<!doctype html><title>fallback</title>")},
	"_app/immutable/entry/start.js":  {Data: []byte("console.log(1)")},
	"_app/immutable/assets/app.css":  {Data: []byte("body{}")},
	"_app/version.json":              {Data: []byte(`{"version":"1"}`)},
	"_app/immutable/assets/font.ttf": {Data: []byte("font")},
	"_app/immutable/assets/logo.svg": {Data: []byte("<svg></svg>")},
	"_app/blob.bin":                  {Data: []byte("bin")},
}

func serve(t *testing.T, ui fstest.MapFS, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	h := NewServer(testConfig(ui)).Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), method, target, nil))
	return rec
}

func TestStatic(t *testing.T) {
	t.Parallel()

	const (
		noCache   = "no-cache"
		noStore   = "no-store"
		immutable = "public, max-age=31536000, immutable"
	)

	tests := []struct {
		name      string
		method    string
		target    string
		wantCode  int
		wantBody  string
		wantType  string
		wantCache string
	}{
		{"root is index", http.MethodGet, "/", 200, "<title>index</title>", "text/html", noCache},
		{"immutable asset", http.MethodGet, "/_app/immutable/entry/start.js", 200, "console.log(1)", "text/javascript", immutable},
		{"stylesheet", http.MethodGet, "/_app/immutable/assets/app.css", 200, "body{}", "text/css", immutable},
		{"mutable file", http.MethodGet, "/_app/version.json", 200, `"version"`, "application/json", noCache},
		{"client route falls back", http.MethodGet, "/hosts/42", 200, "<title>fallback</title>", "text/html", noCache},
		{"index.html is served, not redirected", http.MethodGet, "/index.html", 200, "<title>index</title>", "text/html", noCache},
		{"missing asset is 404", http.MethodGet, "/_app/immutable/missing.js", 404, "", "", noStore},
		{"svg has a fixed type", http.MethodGet, "/_app/immutable/assets/logo.svg", 200, "<svg>", "image/svg+xml", immutable},
		{"font has a fixed type", http.MethodGet, "/_app/immutable/assets/font.ttf", 200, "font", "font/ttf", immutable},
		{"unknown type is octet-stream", http.MethodGet, "/_app/blob.bin", 200, "bin", "application/octet-stream", noCache},
		{"route under immutable dir is not immutable", http.MethodGet, "/_app/immutable/route", 200, "<title>fallback</title>", "text/html", noCache},
		{"directory is not listed", http.MethodGet, "/_app/immutable/", 200, "<title>fallback</title>", "text/html", noCache},
		{"api prefix does not fall back", http.MethodGet, "/api/hosts", 404, "", "", noStore},
		{"post to api without origin", http.MethodPost, "/api/hosts", 403, "", "", noStore},
		{"head has no body", http.MethodHead, "/", 200, "", "text/html", noCache},
		{"post without origin", http.MethodPost, "/", 403, "", "", noStore},
		{"healthz still works", http.MethodGet, "/healthz", 200, `"status":"ok"`, "application/json", noStore},
		{"readyz answers sealed", http.MethodGet, "/readyz", 503, `"status":"sealed"`, "application/json", noStore},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := serve(t, builtUI, tc.method, tc.target)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantCode)
			}
			if tc.wantBody != "" && !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Errorf("body = %q, want it to contain %q", rec.Body.String(), tc.wantBody)
			}
			if tc.method == http.MethodHead && rec.Body.Len() != 0 {
				t.Errorf("HEAD body has %d bytes, want 0", rec.Body.Len())
			}
			if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, tc.wantType) {
				t.Errorf("Content-Type = %q, want prefix %q", got, tc.wantType)
			}
			if got := rec.Header().Get("Cache-Control"); got != tc.wantCache {
				t.Errorf("Cache-Control = %q, want %q", got, tc.wantCache)
			}
		})
	}
}

func TestDirectoryIsNeverListed(t *testing.T) {
	t.Parallel()
	// Without a fallback page, a directory must still not produce a listing.
	ui := fstest.MapFS{"_app/immutable/a.js": {Data: []byte("a")}}
	rec := serve(t, ui, http.MethodGet, "/_app/immutable/")
	if strings.Contains(rec.Body.String(), "a.js") {
		t.Fatalf("directory listing leaked: %q", rec.Body.String())
	}
}

func TestStaticNotBuilt(t *testing.T) {
	t.Parallel()
	rec := serve(t, fstest.MapFS{".gitkeep": {}}, http.MethodGet, "/")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
	if !strings.Contains(rec.Body.String(), "make web") {
		t.Fatalf("body = %q, want a hint to run make web", rec.Body.String())
	}
}

func TestStaticPathAbuse(t *testing.T) {
	t.Parallel()

	for _, target := range []string{
		"/_app/../../etc/passwd",
		"/%2e%2e/%2e%2e/etc/passwd",
		"/_app%2f..%2f..%2fgo.mod",
		`/..\..\go.mod`,
		"//evil.example/x",
		"/_app/immutable/..%5c..%5cgo.mod",
	} {
		rec := serve(t, builtUI, http.MethodGet, target)
		switch rec.Code {
		case http.StatusOK, http.StatusNotFound, http.StatusMovedPermanently, http.StatusTemporaryRedirect:
		default:
			t.Errorf("%s: status = %d", target, rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != "" {
			if !strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "//") || strings.Contains(loc, "\\") {
				t.Errorf("%s: Location = %q, want a same-origin absolute path", target, loc)
			}
		}
		if rec.Code == http.StatusOK && !strings.Contains(rec.Body.String(), "<title>") {
			t.Errorf("%s: served %q, want only app pages", target, rec.Body.String())
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	t.Parallel()

	common := map[string]string{
		"X-Content-Type-Options":       "nosniff",
		"Referrer-Policy":              "no-referrer",
		"X-Frame-Options":              "DENY",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
	}
	tests := []struct {
		target  string
		wantCSP string
	}{
		{"/", pageCSP},
		{"/hosts/42", pageCSP},
		{"/_app/immutable/entry/start.js", strictCSP},
		{"/_app/immutable/assets/logo.svg", strictCSP},
		{"/missing.js", strictCSP},
		{"/healthz", strictCSP},
		{"/readyz", strictCSP},
		{"/api/x", strictCSP},
	}
	for _, tc := range tests {
		rec := serve(t, builtUI, http.MethodGet, tc.target)
		for k, v := range common {
			if got := rec.Header().Get(k); got != v {
				t.Errorf("%s: %s = %q, want %q", tc.target, k, got, v)
			}
		}
		if got := rec.Header().Get("Content-Security-Policy"); got != tc.wantCSP {
			t.Errorf("%s: CSP = %q, want %q", tc.target, got, tc.wantCSP)
		}
	}
	for _, csp := range []string{pageCSP, strictCSP} {
		if !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("CSP must forbid framing: %q", csp)
		}
	}
}
