package supermicro

import (
	"net/http"
	"net/http/httptest"
	"testing"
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
