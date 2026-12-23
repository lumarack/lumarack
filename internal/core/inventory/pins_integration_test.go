package inventory_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

type allow struct{}

func (allow) Authorize(context.Context, string, rbac.Permission, string) error { return nil }

// With the real readers, as cmd/server wires them, a move names the SSH
// host keys and the TLS pin that its triggers then remove: the readers run
// before the update (D1, T18).
func TestEndpointMoveRealPinReaders(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, err := store.Open(ctx, storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO workspaces (id, name) VALUES ('w', 'w')`); err != nil {
		t.Fatal(err)
	}
	s := inventory.New(db.DB, audit.New(db.DB), allow{}, inventory.WithPinReaders(sshx.EndpointPinsTx, tlslegacy.EndpointPinsTx))
	h, err := s.CreateHost(ctx, "u", "w", inventory.NewHost{Name: "db-01"})
	if err != nil {
		t.Fatal(err)
	}
	ssh, err := s.CreateEndpoint(ctx, "u", "w", h.ID, inventory.NewEndpoint{Kind: "ssh", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	bmc, err := s.CreateEndpoint(ctx, "u", "w", h.ID, inventory.NewEndpoint{Kind: "bmc", Address: "10.0.0.2", Driver: "idrac"})
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		sql string
		id  string
	}{
		{`INSERT INTO ssh_host_keys (endpoint_id, pinned_type, pinned_key, pinned_fingerprint, pinned_at, pinned_by,
			pending_type, pending_key, pending_fingerprint, observed_at, observed_by)
			VALUES (?, 'ssh-ed25519', x'01', 'SHA256:ssh-p', 't', 'u', 'ssh-ed25519', x'02', 'SHA256:ssh-q', 't', 'u')`, ssh.ID},
		{`INSERT INTO tls_pins (endpoint_id, pinned_fingerprint, pinned_cert, pinned_profile, pinned_tls, pinned_at, pinned_by)
			VALUES (?, 'SHA256:tls-p', x'01', 'modern', 'TLS 1.3', 't', 'u')`, bmc.ID},
	} {
		if _, err := db.ExecContext(ctx, q.sql, q.id); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		ep             inventory.Endpoint
		addr           string
		pins, pendings string
		table          string
	}{
		{ssh, "10.0.1.1", `["SHA256:ssh-p"]`, `["SHA256:ssh-q"]`, "ssh_host_keys"},
		{bmc, "10.0.1.2", `["SHA256:tls-p"]`, ``, "tls_pins"},
	}
	for _, tc := range tests {
		got, err := s.UpdateEndpoint(ctx, "u", "w", h.ID, tc.ep.ID, inventory.EndpointUpdate{Address: &tc.addr})
		if err != nil {
			t.Fatal(err)
		}
		// The answer carries it, so that the page need not be read again.
		if got.Former == nil || got.Former.Address != tc.ep.Address || got.Former.RemovedAt.IsZero() {
			t.Errorf("%s: former pin %+v", tc.table, got.Former)
		}
		var raw string
		if err := db.QueryRowContext(ctx, `SELECT details FROM audit_events WHERE action = ? ORDER BY seq DESC LIMIT 1`,
			inventory.ActionEndpointUpdate).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var d map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			t.Fatal(err)
		}
		if string(d["fingerprint_cleared"]) != "true" || string(d["removed_pins"]) != tc.pins ||
			string(d["removed_pending"]) != tc.pendings {
			t.Errorf("%s: details %s", tc.table, raw)
		}
		var left int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM `+tc.table+` WHERE endpoint_id = ?`, tc.ep.ID).Scan(&left); err != nil || left != 0 {
			t.Errorf("%s: %d rows left, %v", tc.table, left, err)
		}
	}
	// What was trusted before stays known, as information for whoever
	// confirms the new device (T161).
	_, eps, err := s.Host(ctx, "w", h.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]inventory.FormerPin{
		ssh.ID: {Fingerprint: "SHA256:ssh-p", Address: "10.0.0.1", Port: 22},
		bmc.ID: {Fingerprint: "SHA256:tls-p", Address: "10.0.0.2", Port: 443}}
	for _, ep := range eps {
		w := want[ep.ID]
		if f := ep.Former; f == nil || f.Fingerprint != w.Fingerprint || f.Address != w.Address || f.Port != w.Port || f.RemovedAt.IsZero() {
			t.Errorf("former pin of %s: %+v", ep.Kind, ep.Former)
		}
	}
}
