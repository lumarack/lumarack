// Package vaulttest checks that a package names its stored secrets rightly
// for a new data key (R0.17, T212). Only tests import it.
package vaulttest

import (
	"database/sql"
	"testing"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// Owns fails unless owner lists at least want secrets and each opens with the
// binding it gives. A new data key would lose or refuse any other.
func Owns(t testing.TB, db *sql.DB, v *vault.Service, owner vault.SecretOwner, want int) {
	t.Helper()
	refs, err := owner(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) < want {
		t.Errorf("%d secrets are named, want at least %d", len(refs), want)
	}
	for _, r := range refs {
		b, err := v.BoundSecret(t.Context(), db, r.ID, r.Binding)
		if err != nil {
			t.Errorf("a secret does not open with its binding %q: %v", r.Binding, err)
		}
		clear(b)
	}
}
