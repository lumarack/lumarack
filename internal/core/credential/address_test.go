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
	good := Address{Host: "Web-01.example", Port: 22, Key: "SHA256:good"}
	if err := use(p.ID, good); !errors.Is(err, ErrNewAddress) {
		t.Fatalf("an address nobody confirmed: %v", err)
	}
	yes(p.ID, good)
	if err := use(p.ID, Address{Host: "web-01.EXAMPLE", Port: 22, Key: "SHA256:good"}); err != nil {
		t.Fatalf("confirmed: %v", err)
	}
	for name, a := range map[string]Address{"another host": {Host: "evil", Port: 22, Key: "SHA256:good"}, "another port": {Host: "web-01.example", Port: 2222, Key: "SHA256:good"},
		"another key": {Host: "web-01.example", Port: 22, Key: "SHA256:evil"}, "no key": {Host: "web-01.example", Port: 22, Key: ""}, "the word for any key": {Host: "web-01.example", Port: 22, Key: FirstKey("e1"), Endpoint: "e1"}} {
		if err := use(p.ID, a); !errors.Is(err, ErrNewAddress) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := use(other.ID, good); !errors.Is(err, ErrNewAddress) {
		t.Errorf("another profile: %v", err)
	}
	// A login typed with its host takes the first key of that endpoint, and only
	// that: not another endpoint's at the same address, nor one behind a jump host.
	for _, q := range []string{`INSERT INTO hosts (id, workspace_id, name) VALUES ('h1', ?1, 'h1')`,
		`INSERT INTO endpoints (id, host_id, kind, address, port) SELECT 'e1', 'h1', 'ssh', 'new', 22 WHERE ?1 <> ''`} {
		if _, err := e.db.ExecContext(ctx, q, ws); err != nil {
			t.Fatal(err)
		}
	}
	yes(other.ID, Address{Host: "new", Port: 22, Key: FirstKey("e1"), Endpoint: "e1"})
	for _, tc := range []struct {
		key, endpoint string
		want          error
	}{{"", "e1", ErrNewAddress}, {"SHA256:evil", "", ErrNewAddress}, {"SHA256:evil", "e2", ErrNewAddress}, {"SHA256:first", "e1", nil}, {"SHA256:second", "e1", ErrNewAddress}, {"SHA256:first", "", nil}} {
		if err := use(other.ID, Address{Host: "new", Port: 22, Key: tc.key, Endpoint: tc.endpoint}); !errors.Is(err, tc.want) {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	var events int
	if err := e.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action = ? AND details LIKE '%first_key%'`, ActionConfirmAddress).Scan(&events); err != nil || events != 1 {
		t.Errorf("%d events, %v", events, err)
	}
}
