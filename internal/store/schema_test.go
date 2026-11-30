package store

import (
	"testing"
)

func migratedDB(t *testing.T) *DB {
	t.Helper()
	db := openTemp(t)
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return db
}

func TestInitialSchemaTables(t *testing.T) {
	t.Parallel()
	db := migratedDB(t)

	for _, table := range []string{
		"workspaces", "folders", "hosts", "endpoints", "tags", "host_tags",
		"smart_folders", "credential_profiles", "secrets", "vault_keys", "users",
		"memberships", "sessions", "redfish_cache", "discovery_runs", "audit_events",
	} {
		if !tableExists(t, db.DB, table) {
			t.Errorf("table %s is missing", table)
		}
	}
}

func TestInitialSchemaConstraints(t *testing.T) {
	t.Parallel()
	db := migratedDB(t)
	ctx := t.Context()

	setup := []string{
		`INSERT INTO workspaces (id, name) VALUES ('ws-a', 'Client A'), ('ws-b', 'Client B')`,
		`INSERT INTO folders (id, workspace_id, name) VALUES ('f-a', 'ws-a', 'DC1'), ('f-b', 'ws-b', 'DC1')`,
		`INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES ('h-a', 'ws-a', 'f-a', 'db-01')`,
		`INSERT INTO users (id, username) VALUES ('u-1', 'alice')`,
		`INSERT INTO audit_events (id, ts, target, action, result, prev_hash, hash)
		 VALUES ('ev-1', '2026-11-30T00:00:00Z', 'h-a', 'connect', 'ok', '', 'hash-1')`,
	}
	for _, q := range setup {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("setup %q: %v", q, err)
		}
	}

	rejected := []struct {
		name  string
		query string
	}{
		{"host in unknown workspace", `INSERT INTO hosts (id, workspace_id, name) VALUES ('h-x', 'ws-none', 'x')`},
		{"host in other workspace's folder", `INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES ('h-x', 'ws-a', 'f-b', 'x')`},
		{"folder under other workspace's folder", `INSERT INTO folders (id, workspace_id, parent_id, name) VALUES ('f-x', 'ws-a', 'f-b', 'x')`},
		{"invalid JSON settings", `INSERT INTO folders (id, workspace_id, name, settings) VALUES ('f-x', 'ws-a', 'x', '{bad')`},
		{"unknown endpoint kind", `INSERT INTO endpoints (id, host_id, kind, address, port) VALUES ('e-x', 'h-a', 'telnet', '10.0.0.1', 23)`},
		{"port out of range", `INSERT INTO endpoints (id, host_id, kind, address, port) VALUES ('e-x', 'h-a', 'ssh', '10.0.0.1', 70000)`},
		{"unknown role", `INSERT INTO memberships (user_id, workspace_id, role) VALUES ('u-1', 'ws-a', 'root')`},
		{"wrong column type (STRICT)", `INSERT INTO folders (id, workspace_id, name, sort_order) VALUES ('f-x', 'ws-a', 'x', 'first')`},
		{"audit update", `UPDATE audit_events SET result = 'denied' WHERE id = 'ev-1'`},
		{"audit delete", `DELETE FROM audit_events WHERE id = 'ev-1'`},
	}
	for _, tc := range rejected {
		if _, err := db.ExecContext(ctx, tc.query); err == nil {
			t.Errorf("%s: statement succeeded, want constraint error", tc.name)
		}
	}

	// Deleting a host removes its endpoints.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO endpoints (id, host_id, kind, address, port) VALUES ('e-1', 'h-a', 'bmc', '10.0.0.2', 443)`); err != nil {
		t.Fatalf("insert endpoint: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM hosts WHERE id = 'h-a'`); err != nil {
		t.Fatalf("delete host: %v", err)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM endpoints WHERE host_id = 'h-a'`).Scan(&n); err != nil {
		t.Fatalf("count endpoints: %v", err)
	}
	if n != 0 {
		t.Fatalf("endpoints after host delete = %d, want 0", n)
	}
}
