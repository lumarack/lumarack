package desktop

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

// TestRealServices runs setup, the keychain switch and the launch unlock
// against the real vault, auth service and audit log, with an in-memory
// keychain. It runs Argon2id at the default cost a few times.
func TestRealServices(t *testing.T) {
	if testing.Short() {
		t.Skip("runs Argon2id at the default cost")
	}
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	db, err := store.Open(ctx, storetest.Seeded(t, filepath.Join(dir, DBFileName)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	log := audit.New(db.DB)
	v := vault.New(db.DB)
	a := auth.New(db.DB, v.SetupWithPassphrase, log)
	k := &fakeKeychain{available: true, items: map[string][]byte{}}
	s := New(Config{Vault: VaultService(v), Auth: a, Audit: log, Keychain: k, DataDir: dir})

	if err := s.Setup(ctx, testPass, true); err != nil {
		t.Fatalf("setup: %v", err)
	}
	secretID, err := v.PutSecret(ctx, []byte("bmc password"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.SessionToken(ctx)
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	sess, err := a.Authenticate(ctx, token)
	if err != nil || sess.User.Username != auth.LocalUsername || !sess.User.InstanceAdmin {
		t.Fatalf("session = %+v, %v", sess, err)
	}

	// The stored key is the unseal key, never the DEK: it unwraps the key
	// slot, and the database holds no copy of it.
	key := k.items[s.target]
	var wrapped []byte
	if err := db.QueryRowContext(ctx, `SELECT wrapped_dek FROM vault_keys WHERE mode = 'key'`).Scan(&wrapped); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wrapped, key) {
		t.Fatal("the key slot holds the key")
	}

	if err := s.Lock(ctx, sess.User.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlock(ctx); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if got, err := v.GetSecret(ctx, secretID); err != nil || string(got) != "bmc password" {
		t.Fatalf("secret after unlock: %q, %v", got, err)
	}

	if err := s.SetKeychain(ctx, sess.User.ID, false, nil); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if err := s.Lock(ctx, sess.User.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlock(ctx); err != nil {
		t.Fatalf("unlock without keychain: %v", err)
	}
	if st, _ := v.Status(ctx); st.State != vault.StateSealed {
		t.Fatalf("vault is %v", st.State)
	}
	if err := v.UnsealWithPassphrase(ctx, testPass); err != nil {
		t.Fatalf("passphrase after disable: %v", err)
	}
	if _, err := log.Verify(ctx); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}
