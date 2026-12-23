package login

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

type fakeAuthz struct{ err error }

func (f fakeAuthz) Authorize(context.Context, string, rbac.Permission, string) error { return f.err }

// fakeInventory makes the logins it is given, as the inventory service does
// inside its transaction.
type fakeInventory struct{ Inventory }

func (fakeInventory) CreateHostSetup(ctx context.Context, _, _ string, in inventory.HostSetup) (inventory.CreatedHost, error) {
	for _, l := range in.Logins {
		if _, _, err := l.Make(ctx, nil, "h", "web"); err != nil {
			return inventory.CreatedHost{}, err
		}
	}
	return inventory.CreatedHost{}, nil
}

// TestNoKeyWithoutRight: a key is generated only for who may store it, and a
// refusal still reaches the inventory service, which audits it (T155).
func TestNoKeyWithoutRight(t *testing.T) {
	t.Parallel()
	s := &Service{Inv: fakeInventory{}, Authz: fakeAuthz{rbac.ErrForbidden}}
	// Prepare would refuse this kind of key, so another error means that it
	// ran.
	key := func() Login {
		return Login{New: &credential.NewProfile{SecretType: credential.SecretPrivateKey, Username: "root", Generate: "no such key"}}
	}
	_, err := s.CreateHost(t.Context(), "u", "w", inventory.HostSetup{}, []Setup{{Kind: credential.KindSSH, Login: key()}})
	if !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("refused: %v", err)
	}
	s.Authz = fakeAuthz{}
	_, err = s.CreateHost(t.Context(), "u", "w", inventory.HostSetup{}, []Setup{{Kind: credential.KindSSH, Login: key()}})
	if !errors.Is(err, credential.ErrInvalidGenerate) {
		t.Fatalf("allowed: %v", err)
	}
}

// Secrets are cleared even when a later login is refused.
func TestSecretsClearedOnRefusal(t *testing.T) {
	t.Parallel()
	s := &Service{Inv: fakeInventory{}, Authz: fakeAuthz{}}
	secret := []byte("typed-secret")
	_, err := s.CreateHost(t.Context(), "u", "w", inventory.HostSetup{}, []Setup{
		{Kind: credential.KindSSH},
		{Kind: credential.KindSSH, Login: Login{New: &credential.NewProfile{Username: "root", Secret: secret}}}})
	if !errors.Is(err, ErrInvalid) || strings.Trim(string(secret), "\x00") != "" {
		t.Fatalf("%v, secret %q", err, secret)
	}
}

func TestTypedRedacted(t *testing.T) {
	t.Parallel()
	v := Typed{Kind: credential.KindSSH, Secret: []byte("typed-secret")}
	for _, s := range []string{fmt.Sprintf("%v %+v %#v %s", v, v, v, v), v.LogValue().String()} {
		if strings.Contains(s, "typed-secret") || strings.Contains(s, "116 121") || !strings.Contains(s, "REDACTED") {
			t.Fatal(s)
		}
	}
}
