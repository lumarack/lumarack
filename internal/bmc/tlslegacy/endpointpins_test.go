package tlslegacy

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
		`INSERT INTO endpoints (id, host_id, kind, address, port, driver) VALUES ('e1', 'h', 'bmc', '10.0.0.1', 443, ''), ('e2', 'h', 'bmc', '10.0.0.2', 443, '')`,
		`INSERT INTO tls_pins (endpoint_id, pinned_fingerprint, pinned_cert, pinned_profile, pinned_tls, pinned_at, pinned_by,
			pending_fingerprint, pending_cert, pending_profile, pending_tls, observed_at, observed_by)
			VALUES ('e1', 'SHA256:p', x'01', 'modern', 'TLS 1.3', 't', 'u', 'SHA256:q', x'02', 'legacy', 'TLS 1.0', 't', 'u')`,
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
