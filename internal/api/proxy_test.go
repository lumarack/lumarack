package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

var testProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("2001:db8:ff::/48")}

func TestForwardedFor(t *testing.T) {
	t.Parallel()
	long := "198.51.100.2," + strings.Repeat("10.0.0.1, ", maxForwardedFor) + "10.0.0.1"
	tests := []struct {
		name   string
		values []string
		want   string // "" means not usable
	}{
		{name: "one", values: []string{"198.51.100.7"}, want: "198.51.100.7"},
		{name: "rightmost untrusted", values: []string{"203.0.113.9, 198.51.100.7, 10.0.0.4"}, want: "198.51.100.7"},
		{name: "spoofed left entries ignored", values: []string{"1.2.3.4,198.51.100.7"}, want: "198.51.100.7"},
		{name: "several headers are one list", values: []string{"203.0.113.9", "198.51.100.7"}, want: "198.51.100.7"},
		{name: "all trusted", values: []string{"10.0.0.9, 10.0.0.4"}, want: "10.0.0.9"},
		{name: "mapped ipv4", values: []string{"::ffff:198.51.100.7"}, want: "198.51.100.7"},
		{name: "ipv6", values: []string{"2001:db8:1:2::9"}, want: "2001:db8:1:2::9"},
		{name: "trusted ipv6 proxy", values: []string{"2001:db8:1:2::9, 2001:db8:ff::1"}, want: "2001:db8:1:2::9"},
		{name: "empty", values: nil},
		{name: "blank", values: []string{""}},
		{name: "empty entry", values: []string{"198.51.100.7,,10.0.0.4"}},
		{name: "garbage left of the client", values: []string{"unknown, 198.51.100.7"}, want: "198.51.100.7"},
		{name: "garbage right of the client", values: []string{"198.51.100.7, unknown"}},
		{name: "garbage between proxies", values: []string{"198.51.100.7, unknown, 10.0.0.4"}},
		{name: "long client-made prefix", values: []string{strings.Repeat("1.2.3.4,", 100) + "198.51.100.7"}, want: "198.51.100.7"},
		{name: "with port", values: []string{"198.51.100.7:1234"}},
		{name: "bracketed", values: []string{"[2001:db8::1]"}},
		{name: "zone", values: []string{"fe80::1%eth0"}},
		{name: "too many proxies", values: []string{long}},
	}
	for _, tc := range tests {
		got, ok := forwardedFor(tc.values, testProxies)
		if tc.want == "" {
			if ok {
				t.Errorf("%s: got %v, want not usable", tc.name, got)
			}
			continue
		}
		if !ok || got.String() != tc.want {
			t.Errorf("%s: got %v %v, want %s", tc.name, got, ok, tc.want)
		}
	}
}

func TestForwardedProto(t *testing.T) {
	t.Parallel()
	tests := map[string]string{"https": "https", "http": "http", " HTTPS ": "https", "ws": "", "https,http": "", "": ""}
	for v, want := range tests {
		got, ok := forwardedProto([]string{v})
		if got != want || ok != (want != "") {
			t.Errorf("forwardedProto(%q) = %q %v, want %q", v, got, ok, want)
		}
	}
	if _, ok := forwardedProto([]string{"https", "https"}); ok {
		t.Error("two X-Forwarded-Proto headers were believed")
	}
	if _, ok := forwardedProto(nil); ok {
		t.Error("no X-Forwarded-Proto was believed")
	}
}

// proxyHarness serves example.com behind the testProxies, with its own
// TLS as well, so that clients other than the proxies are served too.
func proxyHarness(t *testing.T, fa *fakeAuth) harness {
	t.Helper()
	cert, _ := selfSigned(t)
	c := &testClock{t: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}
	cfg := testConfig(fstest.MapFS{})
	cfg.Auth, cfg.Now, cfg.TrustedProxies, cfg.TLSCertificate = fa, c.now, testProxies, cert
	ev := &eventRecorder{}
	cfg.AuthEvents = ev
	return harness{h: NewServer(cfg).Handler(), auth: fa, clock: c, events: ev}
}

// Only a trusted proxy sets the client address that login throttling and
// auth events use.
func TestTrustedProxyClientIP(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, remote, xff, want string
	}{
		{name: "trusted proxy", remote: "10.0.0.5:4000", xff: "198.51.100.7", want: "198.51.100.7"},
		{name: "trusted mapped proxy", remote: "[::ffff:10.0.0.5]:4000", xff: "198.51.100.7", want: "198.51.100.7"},
		{name: "trusted ipv6 proxy", remote: "[2001:db8:ff::2]:4000", xff: "2001:db8:1:2::9", want: "2001:db8:1:2::/64"},
		{name: "spoofed chain", remote: "10.0.0.5:4000", xff: "203.0.113.1, 198.51.100.7", want: "198.51.100.7"},
		{name: "bad entry", remote: "10.0.0.5:4000", xff: "198.51.100.7, nope", want: "10.0.0.5"},
		{name: "client-made bad entry", remote: "10.0.0.5:4000", xff: "nope, 198.51.100.7", want: "198.51.100.7"},
		{name: "no header", remote: "10.0.0.5:4000", want: "10.0.0.5"},
		{name: "untrusted remote", remote: "192.0.2.1:4000", xff: "198.51.100.7", want: "192.0.2.1"},
		{name: "neighbour of a proxy", remote: "10.0.1.5:4000", xff: "198.51.100.7", want: "10.0.1.5"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := proxyHarness(t, &fakeAuth{hasUsers: true, password: "a long password"})
			hdr := http.Header{}
			if tc.xff != "" {
				hdr.Set("X-Forwarded-For", tc.xff)
			}
			rec := h.do(t, req{method: http.MethodPost, path: "/api/login", origin: "https://" + testHost,
				body: `{"username":"admin","password":"wrong"}`, remote: tc.remote, header: hdr})
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("login = %d %s", rec.Code, rec.Body)
			}
			if got := h.events.last().IP; got != tc.want {
				t.Fatalf("event ip = %q, want %q", got, tc.want)
			}
		})
	}
}

// A client that is not a proxy cannot escape its login budget by sending
// X-Forwarded-For; behind a trusted proxy each forwarded client has its own.
func TestForwardedForThrottling(t *testing.T) {
	t.Parallel()
	login := func(h harness, i int, remote string) int {
		hdr := http.Header{"X-Forwarded-For": {fmt.Sprintf("198.51.100.%d", i+1)}}
		return h.do(t, req{method: http.MethodPost, path: "/api/login", origin: "https://" + testHost, header: hdr,
			body: fmt.Sprintf(`{"username":"u%d","password":"x"}`, i), remote: remote}).Code
	}

	h := proxyHarness(t, &fakeAuth{hasUsers: true, password: "a long password"})
	for i := range loginPerIP {
		if code := login(h, i, "192.0.2.1:1"); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d", i, code)
		}
	}
	if code := login(h, loginPerIP, "192.0.2.1:1"); code != http.StatusTooManyRequests {
		t.Fatalf("spoofed X-Forwarded-For over the limit = %d, want 429", code)
	}

	h = proxyHarness(t, &fakeAuth{hasUsers: true, password: "a long password"})
	for i := range loginPerIP + 5 {
		if code := login(h, i, "10.0.0.5:1"); code != http.StatusUnauthorized {
			t.Fatalf("forwarded client %d = %d, want its own budget", i, code)
		}
	}
}

// HSTS goes out with the server's own TLS or when a trusted proxy says the
// client used https, never on a header from anyone else.
func TestHSTSBehindProxy(t *testing.T) {
	t.Parallel()
	cfg := testConfig(fstest.MapFS{})
	cfg.Addr, cfg.TrustedProxies = "0.0.0.0:8080", testProxies
	h := harness{h: NewServer(cfg).Handler()}
	tests := []struct {
		remote string
		proto  []string
		want   bool
	}{
		{remote: "10.0.0.5:1", proto: []string{"https"}, want: true},
		{remote: "10.0.0.5:1", proto: []string{"http"}},
		{remote: "10.0.0.5:1"},
		{remote: "10.0.0.5:1", proto: []string{"https, http"}},
		{remote: "10.0.0.5:1", proto: []string{"https", "http"}},
		{remote: "127.0.0.1:1", proto: []string{"https"}},
	}
	for _, tc := range tests {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
		r.RemoteAddr = tc.remote
		r.Header["X-Forwarded-Proto"] = tc.proto
		rec := httptest.NewRecorder()
		h.h.ServeHTTP(rec, r)
		if got := rec.Header().Get("Strict-Transport-Security") == hstsValue; got != tc.want || rec.Code != http.StatusOK {
			t.Errorf("%s %v: status %d, HSTS %v, want %v", tc.remote, tc.proto, rec.Code, got, tc.want)
		}
	}
}

// With TLS or a trusted proxy only https origins are accepted, with exact
// host and port; an allowed host without a port means 443. Without either
// and off loopback no Origin is accepted.
func TestExactOrigins(t *testing.T) {
	t.Parallel()
	cert, _ := selfSigned(t)
	login := `{"username":"admin","password":"a long password"}`
	configs := map[string]func(*Config){
		"tls":   func(c *Config) { c.Addr, c.TLSCertificate = "0.0.0.0:443", cert },
		"proxy": func(c *Config) { c.Addr, c.TrustedProxies = "0.0.0.0:8080", testProxies },
		// A proxy on the same host in front of a loopback listener.
		"loopback proxy": func(c *Config) { c.TrustedProxies = testProxies },
	}
	origins := map[string]int{
		"https://example.com":      200,
		"https://example.com:443":  200,
		"https://EXAMPLE.COM/":     200,
		"http://example.com":       403,
		"http://example.com:443":   403,
		"https://example.com:8443": 403,
		"https://bmc.example.com":  403,
		"https://user@example.com": 403,
		"https://example.com:":     403,
		"https://example.com.":     403,
		"null":                     403,
		"-":                        403,
	}
	for name, set := range configs {
		cfg := testConfig(fstest.MapFS{})
		cfg.Auth = &fakeAuth{hasUsers: true, password: "a long password"}
		set(&cfg)
		h := harness{h: NewServer(cfg).Handler()}
		for origin, want := range origins {
			if rec := h.do(t, req{method: http.MethodPost, path: "/api/login", body: login, origin: origin, remote: "10.0.0.5:1"}); rec.Code != want {
				t.Errorf("%s: Origin %q = %d, want %d", name, origin, rec.Code, want)
			}
		}
		for host, want := range map[string]int{"example.com": 200, "example.com:443": 200, "example.com:80": 421} {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
			r.Host, r.RemoteAddr = host, "10.0.0.5:1"
			rec := httptest.NewRecorder()
			h.h.ServeHTTP(rec, r)
			if rec.Code != want {
				t.Errorf("%s: Host %q = %d, want %d", name, host, rec.Code, want)
			}
		}
	}

	// An allowed host with a port matches only that port.
	cfg := testConfig(fstest.MapFS{})
	cfg.Auth, cfg.TLSCertificate, cfg.AllowedHosts = &fakeAuth{hasUsers: true, password: "a long password"}, cert, []string{"lumarack.test:8443"}
	h := harness{h: NewServer(cfg).Handler()}
	for origin, want := range map[string]int{"https://lumarack.test:8443": 200, "https://lumarack.test": 403} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/login", strings.NewReader(login))
		r.Host = "lumarack.test:8443"
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.h.ServeHTTP(rec, r)
		if rec.Code != want {
			t.Errorf("port 8443: Origin %q = %d, want %d", origin, rec.Code, want)
		}
	}

	// Plain HTTP off loopback without a proxy (the server refuses to start
	// so): no Origin is accepted at all.
	cfg = testConfig(fstest.MapFS{})
	cfg.Addr, cfg.Auth = "0.0.0.0:8080", &fakeAuth{hasUsers: true, password: "a long password"}
	h = harness{h: NewServer(cfg).Handler()}
	for _, origin := range []string{"http://example.com", "https://example.com"} {
		if rec := h.do(t, req{method: http.MethodPost, path: "/api/login", body: login, origin: origin}); rec.Code != 403 {
			t.Errorf("plain off loopback: Origin %q = %d, want 403", origin, rec.Code)
		}
	}
}

// T22: the Host allowlist applies to the Host the server receives, even
// from a trusted proxy; X-Forwarded-Host is never believed.
func TestForwardedHostIgnored(t *testing.T) {
	t.Parallel()
	h := proxyHarness(t, &fakeAuth{})
	tests := []struct {
		host, xfh string
		want      int
	}{
		{host: "evil.example", xfh: testHost, want: http.StatusMisdirectedRequest},
		{host: testHost, xfh: "evil.example", want: http.StatusOK},
	}
	for _, remote := range []string{"10.0.0.5:1", "192.0.2.1:1"} {
		for _, tc := range tests {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
			r.Host, r.RemoteAddr = tc.host, remote
			r.Header.Set("X-Forwarded-Host", tc.xfh)
			r.Header.Set("Forwarded", "host="+tc.xfh)
			rec := httptest.NewRecorder()
			h.h.ServeHTTP(rec, r)
			if rec.Code != tc.want {
				t.Errorf("%s: Host %q, X-Forwarded-Host %q = %d, want %d", remote, tc.host, tc.xfh, rec.Code, tc.want)
			}
		}
	}
}

// T20: the session cookie keeps the __Host- prefix and its attributes
// under TLS and behind a trusted proxy, whatever the proxy forwards.
func TestSessionCookieUnderTLSAndProxy(t *testing.T) {
	t.Parallel()
	cert, _ := selfSigned(t)
	configs := map[string]func(*Config){
		"tls":   func(c *Config) { c.Addr, c.TLSCertificate = "0.0.0.0:443", cert },
		"proxy": func(c *Config) { c.Addr, c.TrustedProxies = "0.0.0.0:8080", testProxies },
	}
	for name, set := range configs {
		cfg := testConfig(fstest.MapFS{})
		cfg.Auth = &fakeAuth{hasUsers: true, password: "a long password"}
		set(&cfg)
		h := harness{h: NewServer(cfg).Handler()}
		hdr := http.Header{"X-Forwarded-For": {"198.51.100.7"}, "X-Forwarded-Proto": {"https"},
			"X-Forwarded-Host": {"bmc.example.com"}}
		rec := h.do(t, req{method: http.MethodPost, path: "/api/login", origin: "https://" + testHost,
			body: `{"username":"admin","password":"a long password"}`, remote: "10.0.0.5:1", header: hdr})
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: login = %d %s", name, rec.Code, rec.Body)
		}
		raw := rec.Header().Values("Set-Cookie")
		c := sessionCookie(t, rec)
		if c == nil || len(raw) != 1 {
			t.Fatalf("%s: Set-Cookie = %q", name, raw)
		}
		if !strings.HasPrefix(c.Name, "__Host-") || !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" ||
			c.SameSite != http.SameSiteStrictMode || strings.Contains(strings.ToLower(raw[0]), "domain=") {
			t.Errorf("%s: cookie %q", name, raw[0])
		}
	}
}

// Behind a proxy without its own TLS, the plain-HTTP listener answers only
// the proxies and loopback: a browser that reaches it directly gets no page
// to type a password or setup token into (G8, T5, T39).
func TestPlainListenerServesOnlyProxies(t *testing.T) {
	t.Parallel()
	cfg := testConfig(fstest.MapFS{"index.html": {Data: []byte("app")}})
	cfg.Addr, cfg.TrustedProxies = "0.0.0.0:8080", testProxies
	cfg.Auth = &fakeAuth{hasUsers: true, password: "a long password"}
	h := harness{h: NewServer(cfg).Handler()}
	hdr := http.Header{"X-Forwarded-For": {"10.0.0.9"}}
	for _, remote := range []string{"192.0.2.1:1", "10.0.1.5:1", "[2001:db8::1]:1", "bogus"} {
		for _, r := range []req{
			{method: http.MethodGet, path: "/", header: hdr},
			{method: http.MethodGet, path: "/healthz"},
			{method: http.MethodPost, path: "/api/login", origin: "https://" + testHost, body: `{"username":"admin","password":"a long password"}`},
			{method: http.MethodPost, path: "/api/setup", origin: "https://" + testHost, body: `{}`},
		} {
			r.remote = remote
			rec := h.do(t, r)
			if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "app") || sessionCookie(t, rec) != nil {
				t.Errorf("%s %s from %s = %d %s, want 403", r.method, r.path, remote, rec.Code, rec.Body)
			}
		}
	}
	for _, remote := range []string{"10.0.0.5:1", "127.0.0.1:1", "[::1]:1", "[2001:db8:ff::2]:1"} {
		if rec := h.do(t, req{method: http.MethodGet, path: "/healthz", remote: remote}); rec.Code != http.StatusOK {
			t.Errorf("healthz from %s = %d, want 200", remote, rec.Code)
		}
	}
}
