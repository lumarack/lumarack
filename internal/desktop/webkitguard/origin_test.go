package webkitguard

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWithOrigin(t *testing.T) {
	t.Parallel()
	var got []string
	h := WithOrigin("wails://wails", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.Header.Values("Origin")
	}))
	for _, tc := range []struct {
		name, method string
		origin       []string
		want         []string
	}{
		{"post without", http.MethodPost, nil, []string{"wails://wails"}},
		{"delete without", http.MethodDelete, nil, []string{"wails://wails"}},
		{"get without", http.MethodGet, nil, nil},
		{"head without", http.MethodHead, nil, nil},
		{"foreign is kept", http.MethodPost, []string{"https://evil.example"}, []string{"https://evil.example"}},
		{"null is kept", http.MethodPost, []string{"null"}, []string{"null"}},
		{"repeated are kept", http.MethodPost, []string{"wails://wails", "https://evil.example"}, []string{"wails://wails", "https://evil.example"}},
	} {
		r := httptest.NewRequestWithContext(t.Context(), tc.method, "/api/x", nil)
		for _, o := range tc.origin {
			r.Header.Add("Origin", o)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
		if len(got) != len(tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
			}
		}
	}
}
