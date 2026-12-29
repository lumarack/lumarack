package redfish

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// loginWorld is a world whose reader also tries logins.
type loginWorld struct {
	*world
	tried int
	err   error
}

func (w *loginWorld) TestLogin(context.Context, string, Target, credential.Credential) error {
	w.tried++
	return w.err
}

// TestTestLogin: trying a BMC login needs manage_credentials and connect,
// keeps the endpoint's ten seconds between tries, and is audited without the
// secret (T157).
func TestTestLogin(t *testing.T) {
	t.Parallel()
	h, _ := powerHarness(t)
	w := &loginWorld{world: h.w}
	h.reader = w
	manage := []rbac.Permission{rbac.PermView, rbac.PermConnect, rbac.PermManageCredentials}
	s := newOnService(h.Collector, roles{"admin/A": manage, "oper/A": powerPerms,
		"keeper/A": {rbac.PermView, rbac.PermManageCredentials}})
	login := credential.Credential{Username: "root", SecretType: credential.SecretPassword, Secret: []byte("typed-secret")}
	try := func(user, ws string) error { return s.TestLogin(t.Context(), user, ws, "hA", "eA", login) }

	for user, want := range map[string]error{"oper": rbac.ErrForbidden, "keeper": rbac.ErrForbidden, "stranger": rbac.ErrNotMember} {
		if err := try(user, "A"); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", user, err, want)
		}
	}
	if w.tried != 0 {
		t.Fatal("a refused test reached the BMC")
	}
	if err := try("admin", "A"); err != nil {
		t.Fatal(err)
	}
	if err := try("admin", "A"); !errors.Is(err, ErrRateLimited) || w.tried != 1 {
		t.Fatalf("at once again: %v, %d tried", err, w.tried)
	}
	h.t = h.t.Add(11 * time.Second)
	w.err = ErrAuth
	if err := try("admin", "A"); !errors.Is(err, ErrAuth) || w.tried != 2 {
		t.Fatalf("wrong password: %v, %d tried", err, w.tried)
	}
	// Nothing was sent to a changed certificate, so the next try need not wait.
	h.t = h.t.Add(11 * time.Second)
	w.err = ErrPin
	if err := try("admin", "A"); !errors.Is(err, ErrPin) {
		t.Fatalf("pin: %v", err)
	}
	w.err = nil
	if err := try("admin", "A"); err != nil {
		t.Fatalf("after the pin was fixed: %v", err)
	}
	results := map[string]int{}
	for _, e := range h.w.events {
		if e.Action != ActionLoginTest {
			continue
		}
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), "typed-secret") {
			t.Fatalf("the secret is in %s", raw)
		}
		results[e.Result]++
	}
	if results["success"] != 2 || results["failure"] < 4 {
		t.Fatalf("events %v", results)
	}
}
