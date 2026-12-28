package supermicro

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
)

// TestGoodbye: what the menu sends when it is left is answered here and ends
// nothing; the Log out button ends the session, however it is sent.
func TestGoodbye(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		method, path, mode string
		logout             bool
	}{
		{http.MethodGet, pathLogout, "navigate", true},
		{http.MethodPost, pathLogout, "navigate", true},
		{http.MethodPost, pathLogout, "cors", true},
		{http.MethodPost, pathLogout, "", true},
		{http.MethodPost, pathLogout, "no-cors", false},
		{http.MethodDelete, pathSessions + "/1", "cors", true},
		{http.MethodPost, "/cgi/op.cgi", "no-cors", false},
	} {
		r := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil)
		r.Header.Set("Sec-Fetch-Mode", tc.mode)
		if got := New().LogoutRequest(r); got != tc.logout {
			t.Errorf("%s %s %q: logout %v", tc.method, tc.path, tc.mode, got)
		}
		if _, answered := New().PanelLogin(r); answered != (tc.path == pathLogout && !tc.logout) {
			t.Errorf("%s %s %q: answered %v", tc.method, tc.path, tc.mode, answered)
		}
	}
}

// TestTrimHeaders: the Redfish token goes to Redfish only.
func TestTrimHeaders(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]string{"/redfish/v1/Systems/1": "secret", "/RedFish/v1//Managers/1": "secret", "/cgi/op.cgi": "", "/js/redfish.js": "", "/": ""} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		r.Header.Set(authHeader, "secret")
		if New().TrimHeaders(r); r.Header.Get(authHeader) != want {
			t.Errorf("%s: %q", path, r.Header.Get(authHeader))
		}
	}
}

// TestKeepAlive: how newer firmware's answer to its menu's request is read, and
// that a board without that request is asked for its menu.
func TestKeepAlive(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		status  int
		kind    string
		body    string
		redfish int
		want    error
	}{
		"xml":              {200, "application/xml; charset=UTF-8", "<a/>", 200, nil},
		"way back":         {200, "text/html", `<script>top.location="/"</script>`, 200, drivers.ErrSessionGone},
		"another page":     {200, "text/html", "busy", 200, errNoData},
		"refused":          {401, "text/html", "", 200, drivers.ErrSessionGone},
		"broken":           {500, "text/html", "", 200, drivers.ErrBMC},
		"unknown":          {404, "text/html", "", 200, nil},
		"no Redfish login": {200, "text/xml", "<a/>", 401, drivers.ErrSessionGone},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case pathData:
					w.Header().Set("Content-Type", tc.kind)
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body)) // #nosec G705 -- a fake for tests
				case pathRedirect:
					_, _ = w.Write([]byte(`<script>SmcCsrfInsert ("CSRF_TOKEN", "0123456789abcdefghij");</script>`))
				default:
					w.WriteHeader(tc.redfish)
				}
			}))
			defer srv.Close()
			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			a := &drivers.Auth{Ref: "1", Headers: http.Header{"CSRF_TOKEN": {"0123456789abcdefghij"}}}
			if err := New().KeepAlive(t.Context(), srv.Client(), drivers.Target{BaseURL: u, Host: u.Host}, a); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestTokenHidden: the page's token never reaches the browser, whichever name
// the page gives it.
func TestTokenHidden(t *testing.T) {
	t.Parallel()
	const secret = "0123456789abcdefghijABCDEFGHIJ-real"
	for _, name := range []string{"CSRF_TOKEN", "CSRF-TOKEN"} {
		page := `<script>SmcCsrfInsert ("` + name + `", "` + secret + `");</script>`
		out, err := New().RewriteResponse(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil), drivers.Rewrite{Body: []byte(page)})
		if want := `<script>SmcCsrfInsert ("` + name + `", "` + placeholder + `");</script>`; err != nil || string(out) != want {
			t.Errorf("%q, %v, want %q", out, err, want)
		}
	}
}
