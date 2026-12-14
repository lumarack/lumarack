package store

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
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
		"memberships", "sessions", "redfish_cache", "discovery_runs", "discovery_ranges", "discovery_schedules", "audit_events",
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
		`INSERT INTO hosts (id, workspace_id, name) VALUES ('h-b', 'ws-b', 'db-01')`,
		`INSERT INTO tags (id, workspace_id, key, value) VALUES ('t-a', 'ws-a', 'role', 'db'), ('t-b', 'ws-b', 'role', 'db')`,
		`INSERT INTO host_tags (workspace_id, host_id, tag_id) VALUES ('ws-a', 'h-a', 't-a')`,
		`INSERT INTO secrets (id, ciphertext, nonce, created_at)
		 VALUES ('s-1', x'00', zeroblob(12), '2026-11-30T00:00:00Z'), ('s-2', x'00', zeroblob(12), '2026-11-30T00:00:00Z')`,
		`INSERT INTO credential_profiles (id, workspace_id, name, kind, secret_ref) VALUES ('p-a', 'ws-a', 'DC1 iDRAC root', 'bmc', 's-1')`,
		`INSERT INTO users (id, username) VALUES ('u-1', 'alice')`,
		`INSERT INTO users (id, username, totp_secret_ref) VALUES ('u-2', 'bob', 's-2')`,
		`INSERT INTO vault_keys (id, mode, wrapped_dek) VALUES ('vk-1', 'key', x'00')`,
		`INSERT INTO audit_events (id, seq, ts, target, action, result, prev_hash, hash)
		 VALUES ('ev-1', 1, '2026-11-30T00:00:00Z', 'h-a', 'connect', 'ok', '', 'hash-1')`,
		`INSERT INTO audit_events (id, seq, ts, target, action, result, prev_hash, hash)
		 VALUES ('ev-2', 2, '2026-11-30T00:00:01Z', 'h-a', 'connect', 'ok', 'hash-1', 'hash-2')`,
		`INSERT INTO discovery_ranges (workspace_id, cidr, created_at, created_by) VALUES ('ws-a', '10.0.0.0/24', 't', 'u-1')`,
	}
	for _, q := range setup {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("setup %q: %v", q, err)
		}
	}

	const (
		check      = "CHECK constraint"
		fk         = "FOREIGN KEY constraint"
		unique     = "UNIQUE constraint"
		appendOnly = "append-only"
		owned      = "secret already has an owner"
	)
	rejected := []struct {
		name  string
		query string
		want  string // substring of the error; empty means any error
	}{
		{"host in unknown workspace", `INSERT INTO hosts (id, workspace_id, name) VALUES ('h-x', 'ws-none', 'x')`, ""},
		{"host in other workspace's folder", `INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES ('h-x', 'ws-a', 'f-b', 'x')`, ""},
		{"folder under other workspace's folder", `INSERT INTO folders (id, workspace_id, parent_id, name) VALUES ('f-x', 'ws-a', 'f-b', 'x')`, ""},
		{"invalid JSON settings", `INSERT INTO folders (id, workspace_id, name, settings) VALUES ('f-x', 'ws-a', 'x', '{bad')`, ""},
		{"unknown endpoint kind", `INSERT INTO endpoints (id, host_id, kind, address, port) VALUES ('e-x', 'h-a', 'telnet', '10.0.0.1', 23)`, ""},
		{"port out of range", `INSERT INTO endpoints (id, host_id, kind, address, port) VALUES ('e-x', 'h-a', 'ssh', '10.0.0.1', 70000)`, ""},
		{"unknown role", `INSERT INTO memberships (user_id, workspace_id, role) VALUES ('u-1', 'ws-a', 'root')`, ""},
		{"wrong column type (STRICT)", `INSERT INTO folders (id, workspace_id, name, sort_order) VALUES ('f-x', 'ws-a', 'x', 'first')`, ""},
		{"audit update", `UPDATE audit_events SET result = 'denied' WHERE id = 'ev-1'`, appendOnly},
		{"audit delete", `DELETE FROM audit_events WHERE id = 'ev-1'`, appendOnly},
		{"audit insert or replace", `INSERT OR REPLACE INTO audit_events (id, seq, ts, target, action, result, prev_hash, hash)
			VALUES ('ev-1', 1, '2026-11-30T00:00:00Z', 'h-a', 'connect', 'denied', '', 'hash-1')`, appendOnly},
		{"audit chain fork", `INSERT INTO audit_events (id, seq, ts, target, action, result, prev_hash, hash)
			VALUES ('ev-3', 3, '2026-11-30T00:00:02Z', 'h-a', 'connect', 'ok', 'hash-1', 'hash-3')`, appendOnly},
		{"second audit genesis", `INSERT INTO audit_events (id, seq, ts, target, action, result, prev_hash, hash)
			VALUES ('ev-3', 3, '2026-11-30T00:00:02Z', 'h-a', 'connect', 'ok', '', 'hash-3')`, appendOnly},
		{"duplicate audit seq", `INSERT INTO audit_events (id, seq, ts, target, action, result, prev_hash, hash)
			VALUES ('ev-3', 2, '2026-11-30T00:00:02Z', 'h-a', 'connect', 'ok', 'hash-2', 'hash-3')`, appendOnly},
		{"audit seq below 1", `INSERT INTO audit_events (id, seq, ts, target, action, result, prev_hash, hash)
			VALUES ('ev-3', 0, '2026-11-30T00:00:02Z', 'h-a', 'connect', 'ok', 'hash-2', 'hash-3')`, check},
		{"empty audit user_id", `INSERT INTO audit_events (id, seq, ts, user_id, target, action, result, prev_hash, hash)
			VALUES ('ev-3', 3, '2026-11-30T00:00:02Z', '', 'h-a', 'connect', 'ok', 'hash-2', 'hash-3')`, check},
		{"audit details not JSON", `INSERT INTO audit_events (id, seq, ts, target, action, result, details, prev_hash, hash)
			VALUES ('ev-3', 3, '2026-11-30T00:00:02Z', 'h-a', 'connect', 'ok', 'nope', 'hash-2', 'hash-3')`, check},
		{"folder is its own parent", `INSERT INTO folders (id, workspace_id, parent_id, name) VALUES ('f-x', 'ws-a', 'f-x', 'x')`, check},
		{"tag from other workspace", `INSERT INTO host_tags (workspace_id, host_id, tag_id) VALUES ('ws-a', 'h-a', 't-b')`, fk},
		{"host from other workspace", `INSERT INTO host_tags (workspace_id, host_id, tag_id) VALUES ('ws-b', 'h-a', 't-b')`, fk},
		{"secret shared by two profiles", `INSERT INTO credential_profiles (id, workspace_id, name, kind, secret_ref) VALUES ('p-x', 'ws-b', 'x', 'bmc', 's-1')`, unique},
		{"profile takes a user's TOTP secret", `INSERT INTO credential_profiles (id, workspace_id, name, kind, secret_ref) VALUES ('p-x', 'ws-a', 'x', 'bmc', 's-2')`, owned},
		{"profile moved to a user's TOTP secret", `UPDATE credential_profiles SET secret_ref = 's-2' WHERE id = 'p-a'`, owned},
		{"user takes a profile's secret", `INSERT INTO users (id, username, totp_secret_ref) VALUES ('u-x', 'carol', 's-1')`, owned},
		{"user moved to a profile's secret", `UPDATE users SET totp_secret_ref = 's-1' WHERE id = 'u-1'`, owned},
		{"username differs only in case", `INSERT INTO users (id, username) VALUES ('u-x', 'ALICE')`, unique},
		{"workspace name differs only in case", `INSERT INTO workspaces (id, name) VALUES ('ws-x', 'client a')`, unique},
		{"unknown profile kind", `INSERT INTO credential_profiles (id, workspace_id, name, kind) VALUES ('p-x', 'ws-a', 'x', 'telnet')`, "kind or secret type"},
		{"BMC profile with a private key", `INSERT INTO credential_profiles (id, workspace_id, name, kind, secret_type) VALUES ('p-x', 'ws-a', 'x', 'bmc', 'private_key')`, "kind or secret type"},
		{"profile kind changed to unknown", `UPDATE credential_profiles SET kind = 'api' WHERE id = 'p-a'`, "kind or secret type"},
		{"unknown secret type", `INSERT INTO credential_profiles (id, workspace_id, name, kind, secret_type) VALUES ('p-x', 'ws-a', 'x', 'ssh', 'token')`, check},
		{"nonce not 12 bytes", `INSERT INTO secrets (id, ciphertext, nonce, created_at) VALUES ('s-x', x'00', zeroblob(8), '2026-11-30T00:00:00Z')`, check},
		{"duplicate discovery range", `INSERT INTO discovery_ranges (workspace_id, cidr, created_at, created_by)
			VALUES ('ws-a', '10.0.0.0/24', 't', 'u-1')`, unique},
		{"discovery range in unknown workspace", `INSERT INTO discovery_ranges (workspace_id, cidr, created_at, created_by)
			VALUES ('ws-none', '10.0.0.0/24', 't', 'u-1')`, fk},
		{"discovery run counts above 1,024", `INSERT INTO discovery_runs (id, workspace_id, cidr, status, total)
			VALUES ('r-x', 'ws-a', '10.0.0.0/21', 'done', 2048)`, check},
		{"discovery schedule in unknown workspace", `INSERT INTO discovery_schedules (id, workspace_id, cidr, frequency,
			minute, created_by, created_at, updated_at) VALUES ('s-x', 'ws-none', '10.0.0.0/24', 'daily', 0, 'u-1', 't', 't')`, fk},
		{"discovery schedule of unknown frequency", `INSERT INTO discovery_schedules (id, workspace_id, cidr, frequency,
			minute, created_by, created_at, updated_at) VALUES ('s-x', 'ws-a', '10.0.0.0/24', 'hourly', 0, 'u-1', 't', 't')`, check},
		{"discovery schedule minute past the day", `INSERT INTO discovery_schedules (id, workspace_id, cidr, frequency,
			minute, created_by, created_at, updated_at) VALUES ('s-x', 'ws-a', '10.0.0.0/24', 'daily', 1440, 'u-1', 't', 't')`, check},
		{"discovery run of unknown trigger", `INSERT INTO discovery_runs (id, workspace_id, cidr, status, trigger)
			VALUES ('r-x', 'ws-a', '10.0.0.0/24', 'done', 'cron')`, check},
		{"passphrase key without KDF params", `INSERT INTO vault_keys (id, mode, wrapped_dek) VALUES ('vk-x', 'passphrase', x'00')`, check},
	}
	for _, tc := range rejected {
		_, err := db.ExecContext(ctx, tc.query)
		if err == nil {
			t.Errorf("%s: statement succeeded, want constraint error", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to mention %q", tc.name, err, tc.want)
		}
	}

	var result string
	if err := db.QueryRowContext(ctx, `SELECT result FROM audit_events WHERE id = 'ev-1'`).Scan(&result); err != nil {
		t.Fatalf("read audit event: %v", err)
	}
	if result != "ok" {
		t.Fatalf("audit event result = %q after rejected writes, want ok", result)
	}

	// Deleting a host removes its endpoints and tag links.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO endpoints (id, host_id, kind, address, port) VALUES ('e-1', 'h-a', 'bmc', '10.0.0.2', 443)`); err != nil {
		t.Fatalf("insert endpoint: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM hosts WHERE id = 'h-a'`); err != nil {
		t.Fatalf("delete host: %v", err)
	}
	var n int
	if err := db.QueryRowContext(ctx,
		`SELECT (SELECT count(*) FROM endpoints WHERE host_id = 'h-a') + (SELECT count(*) FROM host_tags WHERE host_id = 'h-a')`).Scan(&n); err != nil {
		t.Fatalf("count endpoints: %v", err)
	}
	if n != 0 {
		t.Fatalf("endpoints and host tags after host delete = %d, want 0", n)
	}
}

// 0003 marks setup complete on installs that already have a user, and only
// on those.
func TestSetupCompleteBackfill(t *testing.T) {
	t.Parallel()
	for _, withUser := range []bool{false, true} {
		db := openTemp(t)
		ctx := t.Context()
		before := fstest.MapFS{}
		for _, name := range []string{"0001_initial.sql", "0002_auth.sql"} {
			b, err := fs.ReadFile(embeddedMigrations(), name)
			if err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			before[name] = &fstest.MapFile{Data: b}
		}
		if err := migrate(ctx, db.DB, before); err != nil {
			t.Fatalf("migrate to 0002: %v", err)
		}
		if withUser {
			if _, err := db.ExecContext(ctx, `INSERT INTO users (id, username) VALUES ('u-1', 'alice')`); err != nil {
				t.Fatalf("insert user: %v", err)
			}
		}
		if err := db.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM instance_settings WHERE key = 'setup_complete'`).Scan(&n); err != nil {
			t.Fatalf("count: %v", err)
		}
		if want := map[bool]int{false: 0, true: 1}[withUser]; n != want {
			t.Errorf("with user %v: %d setup_complete rows, want %d", withUser, n, want)
		}
	}
}

// 0004 rebuilds audit_events and must never drop events: it aborts if the
// table has rows.
func TestAuditChainMigrationRefusesExistingEvents(t *testing.T) {
	t.Parallel()
	for _, withEvent := range []bool{false, true} {
		db := openTemp(t)
		ctx := t.Context()
		before := fstest.MapFS{}
		for _, name := range []string{"0001_initial.sql", "0002_auth.sql", "0003_setup_complete.sql"} {
			b, err := fs.ReadFile(embeddedMigrations(), name)
			if err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			before[name] = &fstest.MapFile{Data: b}
		}
		if err := migrate(ctx, db.DB, before); err != nil {
			t.Fatalf("migrate to 0003: %v", err)
		}
		if withEvent {
			if _, err := db.ExecContext(ctx, `INSERT INTO audit_events (id, ts, target, action, result, prev_hash, hash)
				VALUES ('ev-1', 't', 'x', 'a', 'r', '', 'h')`); err != nil {
				t.Fatalf("insert event: %v", err)
			}
		}
		err := db.Migrate(ctx)
		if withEvent {
			if err == nil {
				t.Fatal("migration dropped an existing audit event")
			}
			var n int
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events`).Scan(&n); err != nil || n != 1 {
				t.Fatalf("events after failed migration: %d, %v", n, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("migrate: %v", err)
		}
	}
}

// 0014 adds the run_fleet grant (T9.3a): existing memberships get 0, and
// the grant is refused on any role but operator, including by a role change
// that leaves it set.
func TestMembershipFleetMigration(t *testing.T) {
	t.Parallel()
	db := openTemp(t)
	ctx := t.Context()
	entries, err := fs.ReadDir(embeddedMigrations(), ".")
	if err != nil {
		t.Fatalf("read migrations: %v", err)
	}
	before := fstest.MapFS{}
	for _, e := range entries {
		if e.Name() >= "0014" {
			continue
		}
		b, err := fs.ReadFile(embeddedMigrations(), e.Name())
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		before[e.Name()] = &fstest.MapFile{Data: b}
	}
	if err := migrate(ctx, db.DB, before); err != nil {
		t.Fatalf("migrate to 0013: %v", err)
	}
	for _, q := range []string{
		`INSERT INTO workspaces (id, name) VALUES ('ws-a', 'A')`,
		`INSERT INTO users (id, username) VALUES ('u-1', 'alice'), ('u-2', 'bob'), ('u-3', 'carol')`,
		`INSERT INTO memberships (user_id, workspace_id, role) VALUES ('u-1', 'ws-a', 'admin'), ('u-2', 'ws-a', 'operator'), ('u-3', 'ws-a', 'viewer')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("setup %q: %v", q, err)
		}
	}
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var granted int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM memberships WHERE fleet <> 0`).Scan(&granted); err != nil || granted != 0 {
		t.Fatalf("grants after migration: %d, %v", granted, err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE memberships SET fleet = 1 WHERE user_id = 'u-2'`); err != nil {
		t.Fatalf("grant an operator: %v", err)
	}
	for name, q := range map[string]string{
		"grant an admin":             `UPDATE memberships SET fleet = 1 WHERE user_id = 'u-1'`,
		"grant a viewer":             `UPDATE memberships SET fleet = 1 WHERE user_id = 'u-3'`,
		"grant other than 0 or 1":    `UPDATE memberships SET fleet = 2 WHERE user_id = 'u-2'`,
		"demote and keep the grant":  `UPDATE memberships SET role = 'viewer' WHERE user_id = 'u-2'`,
		"promote and keep the grant": `UPDATE memberships SET role = 'admin' WHERE user_id = 'u-2'`,
		"insert a granted viewer": `INSERT INTO memberships (user_id, workspace_id, role, fleet)
			VALUES ('u-x', 'ws-a', 'viewer', 1)`,
	} {
		if _, err := db.ExecContext(ctx, q); err == nil || !strings.Contains(err.Error(), "CHECK constraint") {
			t.Errorf("%s: err = %v, want a CHECK constraint error", name, err)
		}
	}
}

// 0022 adds folder-scoped memberships and folder grants (T10.1a): existing
// memberships keep their role and run_fleet grant with workspace scope,
// and the database refuses every state internal/core/rbac never writes.
func TestFolderGrantsMigration(t *testing.T) {
	t.Parallel()
	db := openTemp(t)
	ctx := t.Context()
	entries, err := fs.ReadDir(embeddedMigrations(), ".")
	if err != nil {
		t.Fatalf("read migrations: %v", err)
	}
	before := fstest.MapFS{}
	for _, e := range entries {
		if e.Name() >= "0022" {
			continue
		}
		b, err := fs.ReadFile(embeddedMigrations(), e.Name())
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		before[e.Name()] = &fstest.MapFile{Data: b}
	}
	if err := migrate(ctx, db.DB, before); err != nil {
		t.Fatalf("migrate to 0021: %v", err)
	}
	for _, q := range []string{
		`INSERT INTO workspaces (id, name) VALUES ('ws-a', 'A'), ('ws-b', 'B')`,
		`INSERT INTO users (id, username) VALUES ('u-1', 'alice'), ('u-2', 'bob'), ('u-3', 'carol'), ('u-4', 'dave'), ('u-5', 'erin')`,
		`INSERT INTO memberships (user_id, workspace_id, role, fleet) VALUES ('u-1', 'ws-a', 'admin', 0),
			('u-2', 'ws-a', 'operator', 1), ('u-3', 'ws-a', 'viewer', 0)`,
		`INSERT INTO folders (id, workspace_id, name) VALUES ('f-a', 'ws-a', 'DC1'), ('f-b', 'ws-b', 'DC1')`,
		`INSERT INTO folders (id, workspace_id, parent_id, name) VALUES ('f-a2', 'ws-a', 'f-a', 'Rack 1')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("setup %q: %v", q, err)
		}
	}
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var kept string
	if err := db.QueryRowContext(ctx, `SELECT group_concat(user_id || ':' || role || ':' || fleet || ':' || scope, ' ')
		FROM (SELECT * FROM memberships ORDER BY user_id)`).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if want := "u-1:admin:0:workspace u-2:operator:1:workspace u-3:viewer:0:workspace"; kept != want {
		t.Fatalf("memberships after migration: %s, want %s", kept, want)
	}
	for _, q := range []string{
		`INSERT INTO memberships (user_id, workspace_id, role, scope) VALUES ('u-4', 'ws-a', 'none', 'folders'), ('u-5', 'ws-a', 'viewer', 'folders')`,
		`INSERT INTO folder_grants (workspace_id, user_id, folder_id, role, fleet) VALUES ('ws-a', 'u-4', 'f-a', 'operator', 1), ('ws-a', 'u-5', 'f-a2', 'viewer', 0)`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("scoped setup %q: %v", q, err)
		}
	}
	const check, fk, scoped = "CHECK constraint", "FOREIGN KEY constraint", "folder-scoped membership"
	for name, tc := range map[string]struct{ q, want string }{
		"workspace member with no role":   {`INSERT INTO memberships (user_id, workspace_id, role) VALUES ('u-4', 'ws-b', 'none')`, check},
		"scoped admin":                    {`INSERT INTO memberships (user_id, workspace_id, role, scope) VALUES ('u-4', 'ws-b', 'admin', 'folders')`, check},
		"scoped operator":                 {`INSERT INTO memberships (user_id, workspace_id, role, scope) VALUES ('u-4', 'ws-b', 'operator', 'folders')`, check},
		"unknown scope":                   {`INSERT INTO memberships (user_id, workspace_id, role, scope) VALUES ('u-4', 'ws-b', 'viewer', 'hosts')`, check},
		"scoped base promoted":            {`UPDATE memberships SET role = 'operator' WHERE user_id = 'u-5'`, check},
		"admin grant":                     {`INSERT INTO folder_grants (workspace_id, user_id, folder_id, role) VALUES ('ws-a', 'u-5', 'f-a', 'admin')`, check},
		"fleet on a viewer grant":         {`INSERT INTO folder_grants (workspace_id, user_id, folder_id, role, fleet) VALUES ('ws-a', 'u-5', 'f-a', 'viewer', 1)`, check},
		"grant on another workspace":      {`INSERT INTO folder_grants (workspace_id, user_id, folder_id, role) VALUES ('ws-a', 'u-5', 'f-b', 'viewer')`, fk},
		"grant without a membership":      {`INSERT INTO folder_grants (workspace_id, user_id, folder_id, role) VALUES ('ws-b', 'u-5', 'f-b', 'viewer')`, ""},
		"grant on a workspace membership": {`INSERT INTO folder_grants (workspace_id, user_id, folder_id, role) VALUES ('ws-a', 'u-3', 'f-a', 'viewer')`, scoped},
		"scope change keeping grants":     {`UPDATE memberships SET scope = 'workspace', role = 'viewer' WHERE user_id = 'u-5'`, "delete the folder grants"},
	} {
		_, err := db.ExecContext(ctx, tc.q)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.want)
		}
	}
	count := func() int {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM folder_grants`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Deleting a folder deletes the grants on it; deleting a membership
	// (here through its user) deletes the member's grants.
	if _, err := db.ExecContext(ctx, `DELETE FROM folders WHERE id = 'f-a2'`); err != nil {
		t.Fatalf("delete folder: %v", err)
	}
	if n := count(); n != 1 {
		t.Fatalf("grants after folder delete: %d, want 1", n)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM users WHERE id = 'u-4'`); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	if n := count(); n != 0 {
		t.Fatalf("grants after membership delete: %d, want 0", n)
	}
}
