package redfish

import (
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/lumarack/lumarack/internal/bmc/drivers/drivertest"
	"github.com/lumarack/lumarack/internal/core/credential"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
)

// TestTestLogin: a typed BMC login is tried once over the pinned client, and
// not at all when the certificate changed (T157, G7).
func TestTestLogin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	login := func(password string) credential.Credential {
		return credential.Credential{Username: "root", SecretType: credential.SecretPassword, Secret: []byte(password)}
	}
	if err := e.r.TestLogin(t.Context(), e.Admin, e.target(), login(drivertest.Password)); err != nil {
		t.Fatal(err)
	}
	n := len(e.BMC.Requests())
	if err := e.r.TestLogin(t.Context(), e.Admin, e.target(), login("typed-wrong")); !errors.Is(err, rf.ErrAuth) {
		t.Fatalf("wrong password: %v", err)
	}
	sent := 0
	for _, s := range e.BMC.Requests()[n:] {
		if s.Authorization != "" {
			sent++
		}
	}
	if sent != 1 {
		t.Fatalf("the wrong password was sent %d times: %v", sent, e.paths()[n:])
	}
	if len(e.creds.seen) != 0 {
		t.Fatal("a stored credential was read")
	}
	n = len(e.BMC.Requests())
	e.SwapCertificate()
	if err := e.r.TestLogin(t.Context(), e.Admin, e.target(), login("typed-again")); !errors.Is(err, rf.ErrPin) {
		t.Fatalf("changed certificate: %v", err)
	}
	if len(e.BMC.Requests()) != n {
		t.Fatal("a request went to a changed certificate")
	}
}

// A BMC that shows its systems to anyone says nothing about a login, and is
// not sent one.
func TestTestLoginUnasked(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.BMC.Serve(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == rootPath || r.URL.Path == rootPath+"/" {
			_, _ = io.WriteString(w, `{"Systems":{"@odata.id":"/redfish/v1/Systems"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"Members":[]}`)
	})
	n := len(e.BMC.Requests())
	err := e.r.TestLogin(t.Context(), e.Admin, e.target(), credential.Credential{Username: "root",
		SecretType: credential.SecretPassword, Secret: []byte("typed")})
	if !errors.Is(err, rf.ErrUnasked) {
		t.Fatal(err)
	}
	for _, s := range e.BMC.Requests()[n:] {
		if s.Authorization != "" {
			t.Fatal("the login was sent")
		}
	}
}
