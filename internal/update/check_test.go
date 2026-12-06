package update

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const releasesPath = "/repos/" + Repo + "/releases"

// fakeGitHub is a TLS server answering the releases path with handler.
func fakeGitHub(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

// testChecker is the production checker pointed at srv, which it trusts.
func testChecker(srv *httptest.Server, timeout time.Duration) *checker {
	c := newChecker()
	c.url = srv.URL + releasesPath + "?per_page=10"
	c.host = srv.Listener.Addr().String()
	client := srv.Client()
	client.CheckRedirect = c.checkRedirect
	client.Timeout = timeout
	c.client = client
	c.timeout = timeout
	return c
}

func releasesJSON(t *testing.T, rels ...release) string {
	t.Helper()
	if rels == nil {
		rels = []release{}
	}
	b, err := json.Marshal(rels)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func serveJSON(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(body))
	}
}

func TestCheckerRequest(t *testing.T) {
	t.Parallel()
	var got *http.Request
	srv := fakeGitHub(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(r.Context())
		serveJSON("[]")(w, r)
	})
	if _, found, err := testChecker(srv, 5*time.Second).latest(t.Context(), false); err != nil || found {
		t.Fatalf("latest: %v, %v", found, err)
	}
	if got.Method != http.MethodGet || got.URL.Path != releasesPath || got.URL.RawQuery != "per_page=10" {
		t.Errorf("request %s %s", got.Method, got.URL)
	}
	if ua := got.Header.Get("User-Agent"); ua != "lumarack-desktop" {
		t.Errorf("User-Agent %q", ua)
	}
	for _, h := range []string{"Cookie", "Authorization"} {
		if got.Header.Get(h) != "" {
			t.Errorf("%s sent", h)
		}
	}
	allowed := map[string]bool{"User-Agent": true, "Accept": true, "X-Github-Api-Version": true, "Accept-Encoding": true}
	for k := range got.Header {
		if !allowed[k] {
			t.Errorf("unexpected header %s", k)
		}
	}
}

func TestCheckerChooses(t *testing.T) {
	t.Parallel()
	rel := func(tag string, pre, draft bool) release { return release{Tag: tag, Prerelease: pre, Draft: draft} }
	cases := []struct {
		name        string
		rels        []release
		prereleases bool
		want        string // "" for none
	}{
		{"empty", nil, false, ""},
		{"highest, not first", []release{rel("v1.1.0", false, false), rel("v1.2.0", false, false), rel("v1.0.5", false, false)}, false, "1.2.0"},
		{"draft skipped", []release{rel("v9.0.0", false, true), rel("v1.1.0", false, false)}, false, "1.1.0"},
		{"prerelease flag skipped", []release{rel("v1.3.0", true, false), rel("v1.2.0", false, false)}, false, "1.2.0"},
		{"prerelease version skipped despite flag", []release{rel("v1.3.0-rc.1", false, false), rel("v1.2.0", false, false)}, false, "1.2.0"},
		{"prerelease opted in", []release{rel("v1.3.0-rc.1", true, false), rel("v1.2.0", false, false)}, true, "1.3.0-rc.1"},
		{"release beats its rc", []release{rel("v1.3.0-rc.1", true, false), rel("v1.3.0", false, false)}, true, "1.3.0"},
		{"invalid tags skipped", []release{rel("1.9.0", false, false), rel("v1.9", false, false), rel("v1.9.0+b", false, false),
			rel("v01.9.0", false, false), rel("release-2", false, false), rel("v1.0.0", false, false)}, false, "1.0.0"},
		{"only plain prerelease forms", []release{rel("v9.9.9-get.it.at.lumarack-update.com", true, false),
			rel("v9.9.9-x", true, false), rel("v9.9.9-rc.1.2", true, false), rel("v9.9.9-rc.a", true, false),
			rel("v1.4.0-beta", true, false), rel("v1.3.0", false, false)}, true, "1.4.0-beta"},
		{"only prereleases", []release{rel("v2.0.0-beta", true, false)}, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := fakeGitHub(t, serveJSON(releasesJSON(t, tc.rels...)))
			v, found, err := testChecker(srv, 5*time.Second).latest(t.Context(), tc.prereleases)
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if found {
				got = v.String()
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCheckerRefuses(t *testing.T) {
	t.Parallel()
	big := "[" + strings.Repeat(`{"tag_name":"v1.0.0","body":"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"},`, maxBody/64) + `{"tag_name":"v1.0.0"}]`
	many := "[" + strings.Repeat(`{},`, maxReleases) + "{}]"
	cases := []struct {
		name string
		h    http.HandlerFunc
		want error
	}{
		{"oversize", serveJSON(big), ErrTooLarge},
		{"object", serveJSON(`{"tag_name":"v9.0.0"}`), ErrMalformed},
		{"null", serveJSON(`null`), ErrMalformed},
		{"truncated", serveJSON(`[{"tag_name":"v9.0.0"`), ErrMalformed},
		{"trailing data", serveJSON(`[] [{"tag_name":"v9.0.0"}]`), ErrMalformed},
		{"wrong type", serveJSON(`[{"tag_name":9}]`), ErrMalformed},
		{"too many", serveJSON(many), ErrMalformed},
		{"html", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`[{"tag_name":"v9.0.0"}]`))
		}, ErrMalformed},
		{"rate limited", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
		}, ErrStatus},
		{"server error", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, ErrStatus},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := fakeGitHub(t, tc.h)
			_, _, err := testChecker(srv, 5*time.Second).latest(t.Context(), true)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), "v9.0.0") || strings.Contains(err.Error(), "rate limit") {
				t.Errorf("the error carries the body: %v", err)
			}
		})
	}
}

func TestCheckerSlow(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	srv := fakeGitHub(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("["))
		w.(http.Flusher).Flush()
		select { // a body that never ends
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	start := time.Now()
	_, _, err := testChecker(srv, 300*time.Millisecond).latest(t.Context(), false)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}

func TestCheckerRedirects(t *testing.T) {
	t.Parallel()
	other := fakeGitHub(t, serveJSON(`[{"tag_name":"v9.0.0"}]`))
	var hops atomic.Int32
	srv := fakeGitHub(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("go") {
		case "":
			if r.URL.Path == "/moved" {
				serveJSON(`[{"tag_name":"v1.5.0"}]`)(w, r)
				return
			}
			http.Redirect(w, r, "/moved", http.StatusMovedPermanently)
		case "away":
			http.Redirect(w, r, other.URL+releasesPath, http.StatusFound)
		case "loop":
			hops.Add(1)
			http.Redirect(w, r, releasesPath+"?per_page=10&go=loop", http.StatusFound)
		}
	})
	c := testChecker(srv, 5*time.Second)
	if v, found, err := c.latest(t.Context(), false); err != nil || !found || v.String() != "1.5.0" {
		t.Fatalf("same-host redirect: %v %v %v", v, found, err)
	}
	for _, q := range []string{"away", "loop"} {
		c := testChecker(srv, 5*time.Second)
		c.url += "&go=" + q
		if _, _, err := c.latest(t.Context(), false); !errors.Is(err, ErrRedirect) {
			t.Errorf("%s: err = %v", q, err)
		}
	}
	if n := hops.Load(); n != maxRedirects+1 {
		t.Errorf("followed %d hops", n)
	}
}

func TestValidReleaseURL(t *testing.T) {
	t.Parallel()
	ok := []string{
		"https://github.com/lumarack/lumarack/releases/tag/v1.2.0",
		"https://github.com/lumarack/lumarack/releases/tag/v1.3.0-rc.1",
	}
	for _, u := range ok {
		if !ValidReleaseURL(u) {
			t.Errorf("%s refused", u)
		}
	}
	bad := []string{
		"", "http://github.com/lumarack/lumarack/releases/tag/v1.2.0",
		"https://github.com.evil.example/lumarack/lumarack/releases/tag/v1.2.0",
		"https://evil.example/lumarack/lumarack/releases/tag/v1.2.0",
		"https://user@github.com/lumarack/lumarack/releases/tag/v1.2.0",
		"https://github.com:444/lumarack/lumarack/releases/tag/v1.2.0",
		"https://github.com/other/lumarack/releases/tag/v1.2.0",
		"https://github.com/lumarack/lumarack/releases/download/v1.2.0/setup.exe",
		"https://github.com/lumarack/lumarack/releases/tag/v1.2.0?x=1",
		"https://github.com/lumarack/lumarack/releases/tag/v1.2.0#x",
		"https://github.com/lumarack/lumarack/releases/tag/v1.2.0/../../../../evil",
		"https://github.com/lumarack/lumarack/releases/tag/v1.2.0%2F..",
		"https://github.com/lumarack/lumarack/releases/tag/1.2.0",
		"https://github.com/lumarack/lumarack/releases/tag/v1.2.0 ",
		"javascript:alert(1)",
	}
	for _, u := range bad {
		if ValidReleaseURL(u) {
			t.Errorf("%q accepted", u)
		}
	}
	if got := ReleaseURL(mustVersion(t, "1.2.0")); got != ok[0] {
		t.Errorf("ReleaseURL = %s", got)
	}
}
