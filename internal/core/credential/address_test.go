package credential

import (
	"errors"
	"testing"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// TestNewAddress: a saved password goes only to an address and key somebody
// confirmed for that very profile (T211); a private key is never sent, so it is
// not asked about.
func TestNewAddress(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.s.anyAddress = false
	ctx := t.Context()
	ws := e.workspace(t, "A")
	ops := e.member(t, ws, rbac.RoleOperator)
	p, other := e.mkProfile(t, ws, "one", KindSSH, "one-Secret-7"), e.mkProfile(t, ws, "two", KindSSH, "two-Secret-7")
	yes := func(profile string, a Address) {
		t.Helper()
		tx, err := e.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.s.ConfirmAddressTx(ctx, tx, AddressUse{ws, profile, a}, "u", "password"); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	use := func(profile string, a Address) error {
		c, err := e.s.Use(ctx, ops, ws, profile, KindSSH, a)
		if err != nil && c.Secret != nil {
			t.Error("a refusal came with the secret")
		}
		_, err2 := e.s.UseUnattended(ctx, ws, profile, KindSSH, a)
		if errors.Is(err, ErrNewAddress) != errors.Is(err2, ErrNewAddress) {
			t.Errorf("attended %v, unattended %v", err, err2)
		}
		return err
	}
	good := Address{"Web-01.example", 22, "SHA256:good"}
	if err := use(p.ID, good); !errors.Is(err, ErrNewAddress) {
		t.Fatalf("an address nobody confirmed: %v", err)
	}
	yes(p.ID, good)
	if err := use(p.ID, Address{"web-01.EXAMPLE", 22, "SHA256:good"}); err != nil {
		t.Fatalf("confirmed: %v", err)
	}
	for name, a := range map[string]Address{"another host": {"evil", 22, "SHA256:good"}, "another port": {"web-01.example", 2222, "SHA256:good"},
		"another key": {"web-01.example", 22, "SHA256:evil"}, "no key": {"web-01.example", 22, ""}, "the word for any key": {"web-01.example", 22, FirstKey}} {
		if err := use(p.ID, a); !errors.Is(err, ErrNewAddress) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := use(other.ID, good); !errors.Is(err, ErrNewAddress) {
		t.Errorf("another profile: %v", err)
	}
	// A login typed with its host takes the first key there, and only that.
	yes(other.ID, Address{"new", 22, FirstKey})
	if err := use(other.ID, Address{"new", 22, ""}); !errors.Is(err, ErrNewAddress) {
		t.Errorf("without any key: %v", err)
	}
	if err := use(other.ID, Address{"new", 22, "SHA256:first"}); err != nil {
		t.Errorf("the first key: %v", err)
	}
	if err := use(other.ID, Address{"new", 22, "SHA256:second"}); !errors.Is(err, ErrNewAddress) {
		t.Errorf("the second key: %v", err)
	}
}
