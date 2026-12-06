package metrics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func families() []Family {
	return []Family{
		{Name: "lumarack_up", Help: "Up.\nTwo lines \\ here.", Type: Gauge,
			Samples: func(context.Context) []Sample { return []Sample{{Value: 1}} }},
		{Name: "lumarack_audit_export_errors_total", Help: "Errors.", Type: Counter,
			Samples: func(context.Context) []Sample {
				return []Sample{
					{Labels: []Label{{Name: "sink", Value: "file"}}, Value: 2},
					{Labels: []Label{{Name: "sink", Value: "10.0.0.5"}}, Value: 9},
					{Labels: []Label{{Name: "sink", Value: "srv01.example.com"}}, Value: 9},
					{Labels: []Label{{Name: "sink", Value: "019a0b1c-0000-7000-8000-000000000000"}}, Value: 9},
					{Labels: []Label{{Name: "sink", Value: `x"} 1`}}, Value: 9},
					{Labels: []Label{{Name: "Bad-Name", Value: "file"}}, Value: 9},
				}
			}},
		{Name: "lumarack_empty", Help: "Skipped.", Type: Gauge, Samples: func(context.Context) []Sample { return nil }},
		{Name: "bad name", Help: "Dropped.", Type: Gauge, Samples: func(context.Context) []Sample { return []Sample{{Value: 1}} }},
	}
}

// expositionLine is one valid line of the text format with the label
// values this package allows.
var expositionLine = regexp.MustCompile(`^(# HELP [a-z_][a-z0-9_]* .*|# TYPE [a-z_][a-z0-9_]* (gauge|counter)|` +
	`[a-z_][a-z0-9_]*(\{[a-z_][a-z0-9_]*="[a-z0-9_]{1,32}"(,[a-z_][a-z0-9_]*="[a-z0-9_]{1,32}")*\})? \S+)$`)

// TestWriteDropsUnsafeLabels (T55): only short lower-case label values
// survive, so no address, host name or ID becomes a label.
func TestWriteDropsUnsafeLabels(t *testing.T) {
	t.Parallel()
	out := string(Write(context.Background(), families()))
	want := "# HELP lumarack_up Up.\\nTwo lines \\\\ here.\n# TYPE lumarack_up gauge\nlumarack_up 1\n" +
		"# HELP lumarack_audit_export_errors_total Errors.\n# TYPE lumarack_audit_export_errors_total counter\n" +
		"lumarack_audit_export_errors_total{sink=\"file\"} 2\n"
	if out != want {
		t.Fatalf("exposition:\n%s\nwant:\n%s", out, want)
	}
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if !expositionLine.MatchString(line) {
			t.Errorf("invalid line %q", line)
		}
	}
}

func serve(h http.Handler, method, target string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), method, target, nil)
	for k, v := range hdr {
		if k == "Host" {
			r.Host = v
			continue
		}
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestHandler(t *testing.T) {
	t.Parallel()
	token := strings.Repeat("t", 40)
	withToken := Handler(HandlerConfig{Families: families(), Token: []byte(token)})
	open := Handler(HandlerConfig{Families: families()})
	auth := "Bearer " + token
	cases := []struct {
		name   string
		h      http.Handler
		method string
		path   string
		hdr    map[string]string
		want   int
	}{
		{"token ok", withToken, "GET", "http://lumarack:9464/metrics", map[string]string{"Authorization": auth}, 200},
		{"head ok", withToken, "HEAD", "http://lumarack:9464/metrics", map[string]string{"Authorization": auth}, 200},
		{"no token", withToken, "GET", "http://lumarack:9464/metrics", nil, 401},
		{"wrong token", withToken, "GET", "http://lumarack:9464/metrics", map[string]string{"Authorization": auth + "x"}, 401},
		{"basic scheme", withToken, "GET", "http://lumarack:9464/metrics", map[string]string{"Authorization": "Basic " + token}, 401},
		{"origin", withToken, "GET", "http://lumarack:9464/metrics",
			map[string]string{"Authorization": auth, "Origin": "https://evil.example"}, 403},
		{"fetch metadata", withToken, "GET", "http://lumarack:9464/metrics",
			map[string]string{"Authorization": auth, "Sec-Fetch-Mode": "cors"}, 403},
		{"other path", withToken, "GET", "http://lumarack:9464/", map[string]string{"Authorization": auth}, 404},
		{"api path", withToken, "GET", "http://lumarack:9464/api/session", map[string]string{"Authorization": auth}, 404},
		{"post", withToken, "POST", "http://lumarack:9464/metrics", map[string]string{"Authorization": auth}, 405},
		{"loopback ip", open, "GET", "http://127.0.0.1:9464/metrics", nil, 200},
		{"loopback v6", open, "GET", "http://[::1]:9464/metrics", nil, 200},
		{"localhost", open, "GET", "http://localhost:9464/metrics", nil, 200},
		{"rebinding name", open, "GET", "http://evil.example:9464/metrics", nil, 403},
		{"lan ip", open, "GET", "http://10.0.0.5:9464/metrics", nil, 403},
		{"open with fetch metadata", open, "GET", "http://127.0.0.1:9464/metrics", map[string]string{"Sec-Fetch-Site": "same-origin"}, 403},
	}
	for _, tc := range cases {
		rec := serve(tc.h, tc.method, tc.path, tc.hdr)
		if rec.Code != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, rec.Code, tc.want)
			continue
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: no Cache-Control", tc.name)
		}
		switch rec.Code {
		case 200:
			if ct := rec.Header().Get("Content-Type"); ct != "text/plain; version=0.0.4; charset=utf-8" {
				t.Errorf("%s: Content-Type %q", tc.name, ct)
			}
			if tc.method == "GET" && !strings.Contains(rec.Body.String(), "lumarack_up 1") {
				t.Errorf("%s: body %q", tc.name, rec.Body)
			}
		case 401:
			if rec.Header().Get("WWW-Authenticate") == "" || strings.Contains(rec.Body.String(), "lumarack_") {
				t.Errorf("%s: %v %q", tc.name, rec.Header(), rec.Body)
			}
		}
	}
}
