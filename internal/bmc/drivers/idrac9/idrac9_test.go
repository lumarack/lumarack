package idrac9

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestRedfishSessions (T47): the shared session of a card cannot be ended, nor
// a second one opened, through Redfish.
func TestRedfishSessions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		method, path  string
		logout, login bool
	}{
		{http.MethodDelete, "/sysmgmt/2015/bmc/session", true, false},
		{http.MethodDelete, "/redfish/v1/SessionService/Sessions/12", true, false},
		{http.MethodDelete, "/redfish/v1/Sessions/12/", true, false},
		{http.MethodDelete, "/redfish/v1/Managers/iDRAC.Embedded.1/Sessions/12", true, false},
		{http.MethodPost, "/redfish/v1/SessionService/Sessions", false, true},
		{http.MethodPost, "/redfish/v1/Sessions/", false, true},
		{http.MethodGet, "/redfish/v1/SessionService/Sessions", false, false},
		{http.MethodGet, "/redfish/v1/SessionService/Sessions/12", false, false},
		{http.MethodDelete, "/redfish/v1/AccountService/Accounts/3", false, false},
		{http.MethodPost, "/redfish/v1/Systems", false, false},
	} {
		r := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil)
		if got := New().LogoutRequest(r); got != tc.logout {
			t.Errorf("%s %s: logout %v", tc.method, tc.path, got)
		}
		if _, got := New().PanelLogin(r); got != tc.login {
			t.Errorf("%s %s: login %v", tc.method, tc.path, got)
		}
	}
}
