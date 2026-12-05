package inventory

import (
	"context"
	"errors"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// editors is a test Authorizer: the listed users hold every workspace
// permission but manage_credentials.
type editors map[string]bool

func (a editors) Authorize(_ context.Context, userID string, perm rbac.Permission, _ string) error {
	if !a[userID] || perm == rbac.PermManageCredentials {
		return rbac.ErrForbidden
	}
	return nil
}

func importEnv(t *testing.T) (env, *Service) {
	t.Helper()
	e := newEnv(t)
	return e, New(e.db.DB, audit.New(e.db.DB), editors{"op": true})
}

func (e env) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func doneEvent(ws string) audit.Event {
	return audit.Event{UserID: "op", WorkspaceID: ws, Target: "workspace:" + ws, Action: "inventory.import",
		Result: "success", Details: map[string]any{"hosts_created": 2}}
}

func TestApplyImport(t *testing.T) {
	t.Parallel()
	e, s := importEnv(t)
	ws := e.workspace(t, "W")
	top := e.folder(t, ws, "", "Top", org.Settings{})
	bastion := e.host(t, ws, "", "bastion")
	p := ImportPlan{ImportID: "imp-1",
		Folders: []ImportFolder{
			{Parent: ImportRef{ID: top}, Name: "DC1", Settings: &org.Settings{Environment: ptr("prod")}, JumpHost: ImportRef{New: 1}},
			{Parent: ImportRef{New: 1}, Name: "Rack"},
		},
		Hosts: []ImportHost{
			{Folder: ImportRef{New: 2}, Name: "jump-1", Endpoints: []NewEndpoint{{Kind: "ssh", Address: "10.0.0.1"}},
				JumpHost: ImportRef{ID: bastion.ID}},
			{Folder: ImportRef{New: 1}, Name: "db-1", Notes: "n", Tags: []string{"role:db"},
				Endpoints: []NewEndpoint{{Kind: "bmc", Address: "10.0.0.2", Driver: "idrac"}, {Kind: "ssh", Address: "db-1.example", Port: 2222}},
				Settings:  org.Settings{SSHUser: ptr("root")}, JumpHost: ImportRef{New: 1}},
		},
	}
	if err := s.ApplyImport(t.Context(), "op", ws, p, doneEvent(ws)); err != nil {
		t.Fatal(err)
	}
	e.wantEvent(t, "inventory.import", "success")
	if n := e.count(t, `SELECT count(*) FROM hosts WHERE workspace_id = ?`, ws); n != 3 {
		t.Fatalf("%d hosts, want 3", n)
	}
	if n := e.count(t, `SELECT count(*) FROM endpoints WHERE tls_fingerprint <> ''`); n != 0 {
		t.Fatalf("%d imported endpoints are pinned", n)
	}
	recs, next, err := s.HostRecords(t.Context(), ws, "", MaxPage)
	if err != nil || next != "" || len(recs) != 3 {
		t.Fatalf("records %d %q %v", len(recs), next, err)
	}
	db, jump := recs[1], recs[2]
	if db.Name != "db-1" || *db.Overrides.JumpHost != jump.ID || *db.Overrides.SSHUser != "root" ||
		db.Overrides.SSHCredentialProfile != nil || len(db.Endpoints) != 2 || db.Tags[0] != "role:db" {
		t.Fatalf("db-1 %+v", db)
	}
	if *jump.Overrides.JumpHost != bastion.ID {
		t.Fatalf("jump-1 overrides %+v", jump.Overrides)
	}
	fs, err := e.org.FoldersWithSettings(t.Context(), ws)
	if err != nil || len(fs) != 3 {
		t.Fatalf("folders %v %v", fs, err)
	}
	for _, f := range fs {
		if f.Name == "DC1" && (f.ParentID != top || *f.Settings.JumpHost != jump.ID || *f.Settings.Environment != "prod") {
			t.Fatalf("DC1 %+v", f)
		}
	}
	// Every object's event names the import.
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE json_extract(details, '$.via') = 'import'
		AND json_extract(details, '$.import') = 'imp-1'`); n != 2+2+3+1+3 {
		t.Fatalf("%d import object events, want 11", n)
	}
}

// TestApplyImportAllOrNothing: a refusal in the last host rolls back every
// folder, host and event of the import.
func TestApplyImportAllOrNothing(t *testing.T) {
	t.Parallel()
	e, s := importEnv(t)
	ws, other := e.workspace(t, "W"), e.workspace(t, "O")
	e.host(t, ws, "", "taken")
	foreign := e.host(t, other, "", "foreign")
	events := e.count(t, `SELECT count(*) FROM audit_events`)
	plans := map[string]ImportPlan{
		"name taken": {Folders: []ImportFolder{{Name: "F"}},
			Hosts: []ImportHost{{Name: "a", Endpoints: []NewEndpoint{{Kind: "ssh", Address: "10.0.0.1"}}}, {Name: "TAKEN"}}},
		"bad ref":      {Hosts: []ImportHost{{Name: "a"}, {Name: "b", JumpHost: ImportRef{New: 3}}}},
		"foreign jump": {Hosts: []ImportHost{{Name: "a", JumpHost: ImportRef{ID: foreign.ID}}}},
		// An operator's plan cannot assign a profile (T45).
		"profile":        {Hosts: []ImportHost{{Name: "a", Settings: org.Settings{SSHCredentialProfile: ptr("0190a0a0-0000-7000-8000-000000000000")}}}},
		"folder profile": {Folders: []ImportFolder{{Name: "F", Settings: &org.Settings{BMCCredentialProfile: ptr("0190a0a0-0000-7000-8000-000000000000")}}}},
	}
	for name, p := range plans {
		err := s.ApplyImport(t.Context(), "op", ws, p, doneEvent(ws))
		if err == nil {
			t.Fatalf("%s: applied", name)
		}
		if (name == "profile" || name == "folder profile") && !errors.Is(err, org.ErrProfileAssignment) {
			t.Fatalf("%s: %v", name, err)
		}
		if n := e.count(t, `SELECT count(*) FROM hosts WHERE workspace_id = ?`, ws); n != 1 {
			t.Fatalf("%s: %d hosts left", name, n)
		}
		if n := e.count(t, `SELECT count(*) FROM folders WHERE workspace_id = ?`, ws); n != 0 {
			t.Fatalf("%s: %d folders left", name, n)
		}
		if n := e.count(t, `SELECT count(*) FROM audit_events`); n != events {
			t.Fatalf("%s: %d events written", name, n-events)
		}
	}
	if err := s.ApplyImport(t.Context(), "viewer", ws, ImportPlan{Hosts: []ImportHost{{Name: "x"}}}, doneEvent(ws)); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("unauthorized: %v", err)
	}
}

func TestHostRecordsPages(t *testing.T) {
	t.Parallel()
	e, s := importEnv(t)
	ws, other := e.workspace(t, "W"), e.workspace(t, "O")
	for _, n := range []string{"c", "A", "b"} {
		e.host(t, ws, "", n)
	}
	e.host(t, other, "", "x")
	var names []string
	after := ""
	for {
		page, next, err := s.HostRecords(t.Context(), ws, after, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range page {
			names = append(names, r.Name)
		}
		if next == "" {
			break
		}
		after = next
	}
	if len(names) != 3 || names[0] != "A" || names[1] != "b" || names[2] != "c" {
		t.Fatalf("names %v", names)
	}
	if _, _, err := s.HostRecords(t.Context(), ws, "", 0); !errors.Is(err, ErrInvalidPage) {
		t.Fatalf("limit 0: %v", err)
	}
}
