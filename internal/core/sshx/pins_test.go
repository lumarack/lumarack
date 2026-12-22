package sshx

import (
	"path/filepath"
	"testing"

	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

// EndpointPinsTx reads both slots of an endpoint's row, and nothing for an
// endpoint without one (inventory.PinReader, T18).
func TestEndpointPinsTx(t *testing.T) {
	t.Parallel()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO workspaces (id, name) VALUES ('w', 'w')`,
		`INSERT INTO hosts (id, workspace_id, name) VALUES ('h', 'w', 'h')`,
		`INSERT INTO endpoints (id, host_id, kind, address, port, driver) VALUES ('e1', 'h', 'ssh', '10.0.0.1', 22, ''), ('e2', 'h', 'ssh', '10.0.0.2', 22, '')`,
		`INSERT INTO ssh_host_keys (endpoint_id, pinned_type, pinned_key, pinned_fingerprint, pinned_at, pinned_by,
			pending_type, pending_key, pending_fingerprint, observed_at, observed_by)
			VALUES ('e1', 'ssh-ed25519', x'01', 'SHA256:p', 't', 'u', 'ssh-ed25519', x'02', 'SHA256:q', 't', 'u')`,
	} {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if p, q, err := EndpointPinsTx(t.Context(), tx, "e1"); err != nil || p != "SHA256:p" || q != "SHA256:q" {
		t.Fatalf("e1: %q %q %v", p, q, err)
	}
	if p, q, err := EndpointPinsTx(t.Context(), tx, "e2"); err != nil || p != "" || q != "" {
		t.Fatalf("e2: %q %q %v", p, q, err)
	}
}
