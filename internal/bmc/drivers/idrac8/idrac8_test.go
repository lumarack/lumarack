package idrac8

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
)

// TestDetect: by the title of the login page, or by the server's generation
// where a script writes the title. Another generation is no iDRAC8.
func TestDetect(t *testing.T) {
	t.Parallel()
	const empty = `<html><title id="t"></title>`
	for name, tc := range map[string]struct {
		login, server string // "" answers 404
		want          bool
	}{
		"title":              {"<title>Integrated Dell Remote Access Controller 8 - Login</title>", "", true},
		"generation":         {empty, "<root><prodServerGen>13G</prodServerGen></root>", true},
		"older server":       {empty, "<root><prodServerGen>12G</prodServerGen></root>", false},
		"another answer":     {empty, "<root><status>ok</status></root>", false},
		"nothing more":       {empty, "", false},
		"no login page here": {"", "<root><prodServerGen>13G</prodServerGen></root>", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				out := map[string]string{"/login.html": tc.login, "/data?get=prodServerGen": tc.server}[r.URL.RequestURI()]
				if out == "" {
					w.WriteHeader(http.StatusNotFound)
				}
				_, _ = io.WriteString(w, out)
			}))
			defer s.Close()
			u, err := url.Parse(s.URL)
			if err != nil {
				t.Fatal(err)
			}
			got, err := New().Detect(t.Context(), s.Client(), drivers.Target{BaseURL: u, Host: u.Host})
			if err != nil || got.Match != tc.want {
				t.Errorf("match = %v, %v", got.Match, err)
			}
		})
	}
}
