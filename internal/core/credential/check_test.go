package credential

import (
	"errors"
	"testing"
)

// TestCheckOneSecret: a profile's bound secret, or one written before
// binding, proves the key; a damaged one is ErrSecretCheck; no profile
// with a secret checks nothing (T6.1 Decision 5).
func TestCheckOneSecret(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if ok, err := CheckOneSecret(t.Context(), e.db.DB, e.vault); ok || err != nil {
		t.Fatalf("empty: %v, %v", ok, err)
	}
	ws := e.workspace(t, "A")
	p := e.mkProfile(t, ws, "iDRAC", KindBMC, "calvin-Secret-77")
	if ok, err := CheckOneSecret(t.Context(), e.db.DB, e.vault); !ok || err != nil {
		t.Fatalf("bound: %v, %v", ok, err)
	}

	legacy, err := e.vault.PutSecret(t.Context(), []byte("old-unbound"))
	if err != nil {
		t.Fatal(err)
	}
	var old string
	if err := e.db.QueryRowContext(t.Context(), `SELECT secret_ref FROM credential_profiles WHERE id = ?`, p.ID).Scan(&old); err != nil {
		t.Fatal(err)
	}
	e.exec(t, `UPDATE credential_profiles SET secret_ref = ? WHERE id = ?`, legacy, p.ID)
	if ok, err := CheckOneSecret(t.Context(), e.db.DB, e.vault); !ok || err != nil {
		t.Fatalf("unbound: %v, %v", ok, err)
	}

	e.exec(t, `UPDATE secrets SET ciphertext = randomblob(length(ciphertext)) WHERE id = ?`, legacy)
	if ok, err := CheckOneSecret(t.Context(), e.db.DB, e.vault); !ok || !errors.Is(err, ErrSecretCheck) {
		t.Fatalf("damaged: %v, %v", ok, err)
	}
}
