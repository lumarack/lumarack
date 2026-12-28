package supermicro

import (
	"net/http"
	"net/http/httptest"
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
