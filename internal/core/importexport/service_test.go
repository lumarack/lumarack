package importexport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

type svcEnv struct {
	s   *Service
	org *org.Service
	inv *inventory.Service
	db  *store.DB
}

// newSvcEnv opens a database with users u-root (instance admin), u-op
// (operator of every workspace it makes) and u-view (viewer).
func newSvcEnv(t *testing.T) svcEnv {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"u-root", "u-op", "u-view"} {
		admin := 0
		if u == "u-root" {
			admin = 1
		}
		if _, err := db.ExecContext(t.Context(), `INSERT INTO users (id, username, instance_admin) VALUES (?, ?, ?)`,
			u, u, admin); err != nil {
			t.Fatal(err)
		}
	}
	log := audit.New(db.DB)
	authz := rbac.New(db.DB, log)
	o := org.New(db.DB, log, authz)
	inv := inventory.New(db.DB, log, authz)
	return svcEnv{s: New(Config{Org: o, Inventory: inv, Audit: log, Authz: authz}), org: o, inv: inv, db: db}
}

func (e svcEnv) workspace(t *testing.T, name string) string {
	t.Helper()
	w, err := e.org.CreateWorkspace(t.Context(), "u-root", name, "")
	if err != nil {
		t.Fatal(err)
	}
	authz := rbac.New(e.db.DB, audit.New(e.db.DB))
	for user, role := range map[string]rbac.Role{"u-root": rbac.RoleAdmin, "u-op": rbac.RoleOperator, "u-view": rbac.RoleViewer} {
		if err := authz.SetMembership(t.Context(), "u-root", user, w.ID, role); err != nil {
			t.Fatal(err)
		}
	}
	return w.ID
}

func (e svcEnv) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := e.db.ExecContext(t.Context(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func (e svcEnv) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func ptr[T any](v T) *T { return &v }

func (e svcEnv) export(t *testing.T, user, ws, format string) string {
	t.Helper()
	var buf bytes.Buffer
	if err := e.s.Export(t.Context(), user, ws, format, func(string, string, int64) io.Writer { return &buf }); err != nil {
		t.Fatalf("export %s: %v", format, err)
	}
	return buf.String()
}

// importFile previews data and applies it with the preview's hash.
func (e svcEnv) importFile(t *testing.T, ws string, o Options, data string) Preview {
	t.Helper()
	pv, err := e.s.Preview(t.Context(), "u-op", ws, o, strings.NewReader(data))
	if err != nil || pv.ErrorCount > 0 {
		t.Fatalf("preview: %v %+v", err, pv.Errors)
	}
	got, err := e.s.Import(t.Context(), "u-op", ws, o, pv.PlanHash, strings.NewReader(data))
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	return got
}

type seeded struct {
	ws, profile, fingerprint string
}

// seed builds a workspace with nested folders, settings, tags, every
// endpoint kind and a jump host chain, plus a credential profile with a
// known secret, a TLS pin and an SSH host key.
func (e svcEnv) seed(t *testing.T) seeded {
	t.Helper()
	ctx := t.Context()
	ws := e.workspace(t, "Prod")
	sd := seeded{ws: ws, profile: "0190a0a0-1111-7000-8000-000000000001", fingerprint: "SHA256:pinnedfingerprintvalue"}
	e.exec(t, `INSERT INTO secrets (id, ciphertext, nonce, created_at) VALUES ('0190a0a0-2222-7000-8000-000000000002', CAST('TOPSECRETBYTES' AS BLOB), CAST('nonce-bytes1' AS BLOB), '2026-01-01T00:00:00Z')`)
	e.exec(t, `INSERT INTO credential_profiles (id, workspace_id, name, kind, username, secret_ref)
		VALUES (?, ?, 'root-profile-name', 'ssh', 'profileuser', '0190a0a0-2222-7000-8000-000000000002')`, sd.profile, ws)
	bastion, err := e.inv.CreateHost(ctx, "u-root", ws, inventory.NewHost{Name: "bastion"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.inv.CreateEndpoint(ctx, "u-root", ws, bastion.ID, inventory.NewEndpoint{Kind: "ssh", Address: "10.0.0.9"}); err != nil {
		t.Fatal(err)
	}
	top, err := e.org.CreateFolder(ctx, "u-root", ws, org.NewFolder{Name: "=Frankfurt"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.org.SetFolderSettings(ctx, "u-root", ws, top.ID, org.Settings{Environment: ptr("prod"), SSHUser: ptr("ops"),
		JumpHost: &bastion.ID, DefaultTags: &[]string{"site:fra"}, SSHCredentialProfile: &sd.profile}); err != nil {
		t.Fatal(err)
	}
	sub, err := e.org.CreateFolder(ctx, "u-root", ws, org.NewFolder{ParentID: top.ID, Name: "DC1/a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.org.CreateFolder(ctx, "u-root", ws, org.NewFolder{Name: "Empty"}); err != nil {
		t.Fatal(err)
	}
	db, err := e.inv.CreateHost(ctx, "u-root", ws, inventory.NewHost{FolderID: sub.ID, Name: "db-01", Notes: "line1\nline2"})
	if err != nil {
		t.Fatal(err)
	}
	var eps []inventory.Endpoint
	for _, ep := range []inventory.NewEndpoint{{Kind: "ssh", Address: "10.0.1.1", Port: 2222},
		{Kind: "bmc", Address: "10.0.1.2", Driver: "idrac"}, {Kind: "https", Address: "db-01.example.net"}} {
		x, err := e.inv.CreateEndpoint(ctx, "u-root", ws, db.ID, ep)
		if err != nil {
			t.Fatal(err)
		}
		eps = append(eps, x)
	}
	if _, err := e.inv.SetHostTags(ctx, "u-root", ws, db.ID, []string{"role:db", "tier:1"}); err != nil {
		t.Fatal(err)
	}
	if err := e.inv.SetHostSettings(ctx, "u-root", ws, db.ID, org.Settings{JumpHost: &bastion.ID, SSHPort: ptr(2200),
		BMCCredentialProfile: nil, TerminalFontSize: ptr(18)}); err != nil {
		t.Fatal(err)
	}
	web, err := e.inv.CreateHost(ctx, "u-root", ws, inventory.NewHost{FolderID: top.ID, Name: "web-01"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.inv.SetHostSettings(ctx, "u-root", ws, web.ID, org.Settings{JumpHost: &db.ID, Environment: ptr("staging"),
		SSHCredentialProfile: &sd.profile}); err != nil {
		t.Fatal(err)
	}
	e.exec(t, `UPDATE endpoints SET tls_fingerprint = ? WHERE id = ?`, sd.fingerprint, eps[1].ID)
	e.exec(t, `INSERT INTO tls_pins (endpoint_id, pinned_fingerprint, pinned_cert, pinned_profile, pinned_tls, pinned_at, pinned_by) VALUES (?, ?, X'0102', 'modern', 'TLS 1.3', '2026-01-01T00:00:00Z', 'u-root')`, eps[2].ID, sd.fingerprint+"tls")
	e.exec(t, `INSERT INTO ssh_host_keys (endpoint_id, pending_type, pending_key, pending_fingerprint, observed_at, observed_by)
		VALUES (?, 'ssh-ed25519', X'0102', ?, '2026-01-01T00:00:00Z', 'u-root')`, eps[0].ID, sd.fingerprint+"ssh")
	return sd
}

// stripMeta removes the lines that differ between workspaces' JSON exports.
func stripMeta(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, `"exported_at"`) || strings.Contains(l, `"workspace"`) {
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// TestRoundTripThroughDatabase: export a seeded workspace, import it into
// an empty one, export again: the files are equal (T6.1 tests b).
func TestRoundTripThroughDatabase(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	sd := e.seed(t)
	for _, format := range []string{FormatJSON, FormatCSV} {
		first := e.export(t, "u-op", sd.ws, format)
		// JSON carries the terminal font size (U1); CSV has no column for it.
		if strings.Contains(first, "terminal_font_size") != (format == FormatJSON) {
			t.Fatalf("%s export and terminal_font_size: %s", format, first)
		}
		ws2 := e.workspace(t, "Copy-"+format)
		pv := e.importFile(t, ws2, Options{Format: format, OnConflict: OnConflictFail}, first)
		if pv.HostsCreated != 3 || pv.Endpoints != 4 {
			t.Fatalf("%s import %+v", format, pv.Summary)
		}
		second := e.export(t, "u-op", ws2, format)
		if stripMeta(first) != stripMeta(second) {
			t.Fatalf("%s round trip differs:\n%s\n---\n%s", format, first, second)
		}
	}
	// Imported endpoints have no pin, and imported hosts no profile.
	if n := e.count(t, `SELECT count(*) FROM endpoints e JOIN hosts h ON h.id = e.host_id
		WHERE h.workspace_id <> ? AND e.tls_fingerprint <> ''`, sd.ws); n != 0 {
		t.Fatalf("%d imported endpoints pinned", n)
	}
	if n := e.count(t, `SELECT count(*) FROM tls_pins`) + e.count(t, `SELECT count(*) FROM ssh_host_keys`); n != 2 {
		t.Fatalf("%d pins and host keys, want only the seeded 2", n)
	}
	if n := e.count(t, `SELECT count(*) FROM hosts WHERE workspace_id <> ? AND setting_overrides LIKE '%profile%'`, sd.ws) +
		e.count(t, `SELECT count(*) FROM folders WHERE workspace_id <> ? AND settings LIKE '%profile%'`, sd.ws); n != 0 {
		t.Fatalf("%d imported objects name a profile", n)
	}
}

var uuidPattern = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)

// TestExportHoldsNoSecret: no secret bytes, profile name, username or ID,
// fingerprint or any UUID in either format (G1, T15).
func TestExportHoldsNoSecret(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	sd := e.seed(t)
	for _, format := range []string{FormatJSON, FormatCSV} {
		out := e.export(t, "u-view", sd.ws, format)
		for _, bad := range []string{"TOPSECRETBYTES", "nonce-bytes", "root-profile-name", "profileuser", sd.profile,
			sd.fingerprint, "profile", "fingerprint"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s export holds %q", format, bad)
			}
		}
		if id := uuidPattern.FindString(out); id != "" {
			t.Errorf("%s export holds an ID %s", format, id)
		}
		if !strings.Contains(out, "db-01") {
			t.Errorf("%s export lacks hosts:\n%s", format, out)
		}
	}
	// The CSV neutralises a leading "=" (T35).
	if out := e.export(t, "u-view", sd.ws, FormatCSV); !strings.Contains(out, `"'=Frankfurt`) {
		t.Errorf("CSV does not neutralise =Frankfurt:\n%s", out)
	}
	var details string
	if err := e.db.QueryRowContext(t.Context(), `SELECT details FROM audit_events WHERE action = ? ORDER BY seq DESC LIMIT 1`,
		ActionExport).Scan(&details); err != nil || details != `{"endpoints":4,"folders":3,"format":"csv","hosts":3}` {
		t.Fatalf("export event %s %v", details, err)
	}
}

const sampleJSON = `{"format":"lumarack-inventory","version":1,
 "folders":[{"path":["F"],"settings":{"environment":"lab"}}],
 "hosts":[{"name":"h1","folder":["F","G"],"tags":["a:b"],"endpoints":[{"kind":"ssh","address":"10.9.0.1"}]},
          {"name":"h2","settings":{"jump_host":"h1"},"endpoints":[{"kind":"bmc","address":"10.9.0.2","driver":"ilo"}]}]}`

func (e svcEnv) state(t *testing.T, ws string) string {
	t.Helper()
	return fmt.Sprint(e.count(t, `SELECT count(*) FROM hosts WHERE workspace_id = ?`, ws),
		e.count(t, `SELECT count(*) FROM folders WHERE workspace_id = ?`, ws),
		e.count(t, `SELECT count(*) FROM endpoints`), e.count(t, `SELECT count(*) FROM audit_events`))
}

func (e svcEnv) lastImportEvent(t *testing.T) (string, map[string]any) {
	t.Helper()
	var result, details string
	if err := e.db.QueryRowContext(t.Context(), `SELECT result, details FROM audit_events WHERE action = ?
		ORDER BY seq DESC LIMIT 1`, ActionImport).Scan(&result, &details); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(details), &m); err != nil {
		t.Fatal(err)
	}
	return result, m
}

// TestPreviewChangesNothing: a preview writes no object and no event.
func TestPreviewChangesNothing(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	ws := e.workspace(t, "W")
	before := e.state(t, ws)
	pv, err := e.s.Preview(t.Context(), "u-op", ws, Options{Format: FormatJSON, OnConflict: OnConflictSkip}, strings.NewReader(sampleJSON))
	if err != nil || pv.FoldersCreated != 2 || pv.HostsCreated != 2 || pv.Endpoints != 2 || len(pv.PlanHash) != 64 {
		t.Fatalf("preview %+v %v", pv, err)
	}
	if after := e.state(t, ws); after != before {
		t.Fatalf("preview changed %s to %s", before, after)
	}
}

// TestImportAudit: the import and every object are audited with counts and
// the file hash, never cell values.
func TestImportAudit(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	ws := e.workspace(t, "W")
	e.importFile(t, ws, Options{Format: FormatJSON, OnConflict: OnConflictSkip}, sampleJSON)
	result, d := e.lastImportEvent(t)
	if result != "success" || d["hosts_created"] != 2.0 || d["folders_created"] != 2.0 || d["endpoints"] != 2.0 ||
		d["format"] != "json" || len(d["file_sha256"].(string)) != 64 || d["import"] == "" {
		t.Fatalf("import event %s %v", result, d)
	}
	raw, _ := json.Marshal(d)
	if strings.Contains(string(raw), "h1") || strings.Contains(string(raw), "10.9.0.1") {
		t.Fatalf("import event holds file values: %s", raw)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE json_extract(details, '$.import') = ?
		AND action IN ('folder.create', 'host.create', 'endpoint.create')`, d["import"]); n != 6 {
		t.Fatalf("%d object events, want 6", n)
	}
	// h2 jumps through h1, which the same import created.
	recs, _, err := e.inv.HostRecords(t.Context(), ws, "", inventory.MaxPage)
	if err != nil || recs[1].Overrides.JumpHost == nil || *recs[1].Overrides.JumpHost != recs[0].ID {
		t.Fatalf("jump host %+v %v", recs, err)
	}
}

// TestImportAllOrNothing: an error in the last row refuses the file; the
// workspace is unchanged and only the refusal event is written.
func TestImportAllOrNothing(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	ws := e.workspace(t, "W")
	csv := "folder,host,notes,tags,environment,ssh_user,ssh_port,jump_host,kind,address,port,driver\n" +
		"F,a,,,,,,,ssh,10.0.0.1,,\nF,b,,,,,,,ssh,10.0.0.2,,\nF,c,,,,,,,ssh,127.0.0.1,,\n"
	before := e.state(t, ws)
	pv, err := e.s.Import(t.Context(), "u-op", ws, Options{Format: FormatCSV, OnConflict: OnConflictSkip},
		strings.Repeat("0", 64), strings.NewReader(csv))
	if !errors.Is(err, ErrInvalid) || pv.ErrorCount != 1 || pv.Errors[0].Line != 4 || pv.Errors[0].Code != CodeInvalidAddress {
		t.Fatalf("import %v %+v", err, pv.Errors)
	}
	result, d := e.lastImportEvent(t)
	if result != "failure" || d["reason"] != "invalid" || d["errors"] != 1.0 {
		t.Fatalf("refusal %s %v", result, d)
	}
	b := strings.Fields(before)
	a := strings.Fields(e.state(t, ws))
	if a[0] != b[0] || a[1] != b[1] || a[2] != b[2] || a[3] != fmt.Sprint(atoi(b[3])+1) {
		t.Fatalf("state %v, was %v", a, b)
	}
}

func atoi(s string) int {
	n := 0
	_, _ = fmt.Sscan(s, &n)
	return n
}

// TestImportChanged: the plan hash binds the file, options and workspace.
func TestImportChanged(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	ws := e.workspace(t, "W")
	o := Options{Format: FormatJSON, OnConflict: OnConflictSkip}
	pv, err := e.s.Preview(t.Context(), "u-op", ws, o, strings.NewReader(sampleJSON))
	if err != nil {
		t.Fatal(err)
	}
	// Another option, then a workspace that now holds folder F.
	if _, err := e.s.Import(t.Context(), "u-op", ws, Options{Format: FormatJSON, OnConflict: OnConflictFail}, pv.PlanHash,
		strings.NewReader(sampleJSON)); !errors.Is(err, ErrChanged) {
		t.Fatalf("other mode: %v", err)
	}
	if _, err := e.org.CreateFolder(t.Context(), "u-root", ws, org.NewFolder{Name: "f"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Import(t.Context(), "u-op", ws, o, pv.PlanHash, strings.NewReader(sampleJSON)); !errors.Is(err, ErrChanged) {
		t.Fatalf("changed workspace: %v", err)
	}
	if result, d := e.lastImportEvent(t); result != "failure" || d["reason"] != "changed" {
		t.Fatalf("event %s %v", result, d)
	}
	if n := e.count(t, `SELECT count(*) FROM hosts`); n != 0 {
		t.Fatalf("%d hosts imported", n)
	}
}

// TestConflictModes: skip leaves an existing host untouched, fail refuses.
func TestConflictModes(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	ws := e.workspace(t, "W")
	if _, err := e.inv.CreateHost(t.Context(), "u-root", ws, inventory.NewHost{Name: "H1", Notes: "keep"}); err != nil {
		t.Fatal(err)
	}
	pv := e.importFile(t, ws, Options{Format: FormatJSON, OnConflict: OnConflictSkip}, sampleJSON)
	if pv.HostsCreated != 1 || pv.HostsSkipped != 1 || pv.WarningCount != 1 || pv.Warnings[0].Code != CodeHostConflict {
		t.Fatalf("skip %+v", pv)
	}
	recs, _, _ := e.inv.HostRecords(t.Context(), ws, "", inventory.MaxPage)
	if len(recs) != 2 || recs[0].Notes != "keep" || len(recs[0].Endpoints) != 0 || *recs[1].Overrides.JumpHost != recs[0].ID {
		t.Fatalf("after skip %+v", recs)
	}
	ws2 := e.workspace(t, "W2")
	if _, err := e.inv.CreateHost(t.Context(), "u-root", ws2, inventory.NewHost{Name: "h2"}); err != nil {
		t.Fatal(err)
	}
	pv, err := e.s.Preview(t.Context(), "u-op", ws2, Options{Format: FormatJSON, OnConflict: OnConflictFail}, strings.NewReader(sampleJSON))
	if err != nil || pv.ErrorCount != 1 || pv.Errors[0].Code != CodeHostConflict || pv.PlanHash != "" {
		t.Fatalf("fail %+v %v", pv, err)
	}
}

// TestImportAccess: viewers may export but not preview or import; another
// workspace's folder is not found (T12, T13).
func TestImportAccess(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	ws, other := e.workspace(t, "W"), e.workspace(t, "O")
	f, err := e.org.CreateFolder(t.Context(), "u-root", other, org.NewFolder{Name: "X"})
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Format: FormatJSON, OnConflict: OnConflictSkip}
	if _, err := e.s.Preview(t.Context(), "u-view", ws, o, strings.NewReader(sampleJSON)); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer preview: %v", err)
	}
	if _, err := e.s.Import(t.Context(), "u-view", ws, o, strings.Repeat("0", 64), strings.NewReader(sampleJSON)); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer import: %v", err)
	}
	if result, d := e.lastImportEvent(t); result != "failure" || d["reason"] != "forbidden" {
		t.Fatalf("event %s %v", result, d)
	}
	o.FolderID = f.ID
	if _, err := e.s.Preview(t.Context(), "u-op", ws, o, strings.NewReader(sampleJSON)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign folder: %v", err)
	}
	if err := e.s.Export(t.Context(), "u-nobody", ws, FormatJSON, nil); !errors.Is(err, rbac.ErrNotMember) {
		t.Fatalf("non-member export: %v", err)
	}
	if !e.s.lock(ws) {
		t.Fatal("lock")
	}
	if _, err := e.s.Import(t.Context(), "u-op", ws, Options{Format: FormatJSON, OnConflict: OnConflictSkip},
		strings.Repeat("0", 64), strings.NewReader(sampleJSON)); !errors.Is(err, ErrBusy) {
		t.Fatalf("busy: %v", err)
	}
	e.s.unlock(ws)
	if _, err := e.s.Preview(t.Context(), "u-op", ws, Options{Format: "xml", OnConflict: OnConflictSkip}, strings.NewReader("")); !errors.Is(err, ErrInvalidOptions) {
		t.Fatalf("bad format: %v", err)
	}
}

// TestSSHConfigJumps: ProxyJump hops resolve to one host of the file or
// the workspace, agree with user and port, and match existing chains (T34).
func TestSSHConfigJumps(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	ws := e.workspace(t, "W")
	bastion, err := e.inv.CreateHost(t.Context(), "u-root", ws, inventory.NewHost{Name: "bastion"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.inv.CreateEndpoint(t.Context(), "u-root", ws, bastion.ID, inventory.NewEndpoint{Kind: "ssh", Address: "10.0.0.9"}); err != nil {
		t.Fatal(err)
	}
	good := "Host a\n HostName 10.1.0.1\n ProxyJump bastion:22\nHost b\n HostName 10.1.0.2\n ProxyJump 10.0.0.9,a\n"
	bad := "Host c\n HostName 10.1.0.3\n ProxyJump a,bastion\n" + // a already jumps through bastion
		"Host d\n HostName 10.1.0.4\n ProxyJump root@bastion\n" + // bastion has no user root
		"Host e\n HostName 10.1.0.5\n ProxyJump 192.0.2.77\n" + // not in inventory
		"Host f\n HostName 10.1.0.6\n ProxyJump bastion:2222\n" // wrong port
	o := Options{Format: FormatSSHConfig, OnConflict: OnConflictSkip}
	pv, err := e.s.Preview(t.Context(), "u-op", ws, o, strings.NewReader(good+bad))
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, i := range pv.Errors {
		if i.Code != CodeInvalidJumpHost {
			t.Fatalf("issue %+v", i)
		}
		lines = append(lines, i.Line)
	}
	if fmt.Sprint(lines) != "[7 10 13 16]" {
		t.Fatalf("errors at %v, want hosts c, d, e, f", lines)
	}
	e.importFile(t, ws, o, good)
	recs, _, _ := e.inv.HostRecords(t.Context(), ws, "", inventory.MaxPage)
	if recs[0].Name != "a" || *recs[0].Overrides.JumpHost != bastion.ID || recs[1].Name != "b" || *recs[1].Overrides.JumpHost != recs[0].ID {
		t.Fatalf("records %+v", recs)
	}
}

// TestImportBounds: per-import and workspace caps on the plan (T38).
func TestImportBounds(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	ws := e.workspace(t, "W")
	var b strings.Builder
	b.WriteString("folder,host,notes,tags,environment,ssh_user,ssh_port,jump_host,kind,address,port,driver\n")
	for i := range MaxNewHosts + 1 {
		fmt.Fprintf(&b, ",h%d,,,,,,,,,,\n", i)
	}
	pv, err := e.s.Preview(t.Context(), "u-op", ws, Options{Format: FormatCSV, OnConflict: OnConflictSkip}, strings.NewReader(b.String()))
	if err != nil || pv.ErrorCount != 1 || pv.Errors[0].Code != CodeTooManyHosts || pv.PlanHash != "" {
		t.Fatalf("too many hosts %v %+v", err, pv.Errors)
	}
	deep := `{"format":"lumarack-inventory","version":1,"hosts":[{"name":"x","folder":["1","2","3","4","5","6","7","8",` +
		`"9","10","11","12","13","14","15","16","17","18","19","20","21","22","23","24","25","26","27","28","29","30","31","32"]}]}`
	top, err := e.org.CreateFolder(t.Context(), "u-root", ws, org.NewFolder{Name: "T"})
	if err != nil {
		t.Fatal(err)
	}
	pv, err = e.s.Preview(t.Context(), "u-op", ws, Options{Format: FormatJSON, OnConflict: OnConflictSkip, FolderID: top.ID}, strings.NewReader(deep))
	if err != nil || pv.ErrorCount != 1 || pv.Errors[0].Code != CodeInvalidFolder {
		t.Fatalf("too deep %v %+v", err, pv.Errors)
	}
	big := strings.Repeat("#", int(DefaultLimits.MaxBytes)+1)
	if _, err := e.s.Import(t.Context(), "u-op", ws, Options{Format: FormatSSHConfig, OnConflict: OnConflictSkip},
		strings.Repeat("0", 64), strings.NewReader(big)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("too large: %v", err)
	}
	if result, d := e.lastImportEvent(t); result != "failure" || d["reason"] != "too_large" {
		t.Fatalf("event %s %v", result, d)
	}
}

// TestJumpHostStaysInWorkspace: a jump host or ProxyJump name that exists
// only in another workspace is refused (T34).
func TestJumpHostStaysInWorkspace(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	ws, other := e.workspace(t, "W"), e.workspace(t, "O")
	h, err := e.inv.CreateHost(t.Context(), "u-root", other, inventory.NewHost{Name: "far"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.inv.CreateEndpoint(t.Context(), "u-root", other, h.ID, inventory.NewEndpoint{Kind: "ssh", Address: "10.7.0.1"}); err != nil {
		t.Fatal(err)
	}
	for format, data := range map[string]string{
		FormatJSON:      `{"format":"lumarack-inventory","version":1,"hosts":[{"name":"x","settings":{"jump_host":"far"}}]}`,
		FormatSSHConfig: "Host x\n HostName 10.1.0.1\n ProxyJump far\nHost y\n HostName 10.1.0.2\n ProxyJump 10.7.0.1\n",
	} {
		pv, err := e.s.Preview(t.Context(), "u-op", ws, Options{Format: format, OnConflict: OnConflictSkip}, strings.NewReader(data))
		if err != nil || pv.ErrorCount == 0 || pv.PlanHash != "" {
			t.Fatalf("%s: %v %+v", format, err, pv)
		}
		for _, i := range pv.Errors {
			if i.Code != CodeInvalidJumpHost {
				t.Fatalf("%s: issue %+v", format, i)
			}
		}
	}
}

// TestExportLimits: one export per user at a time, and busy refusals are
// audited at most once a minute (T38).
func TestExportLimits(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	ws := e.workspace(t, "W")
	if !e.s.lockUser("u-view") {
		t.Fatal("lock")
	}
	for range 3 {
		if err := e.s.Export(t.Context(), "u-view", ws, FormatJSON, nil); !errors.Is(err, ErrBusy) {
			t.Fatalf("second export: %v", err)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events WHERE action = ? AND json_extract(details, '$.reason') = 'busy'`,
		ActionExport); n != 1 {
		t.Fatalf("%d busy events, want 1", n)
	}
	e.s.unlockUser("u-view")
	if out := e.export(t, "u-view", ws, FormatJSON); !strings.Contains(out, `"lumarack-inventory"`) {
		t.Fatalf("export after unlock: %s", out)
	}
}

// TestImportKeepBoth: in copy mode an existing name gets the next free copy
// name, references inside the file follow the copy, and the plan hash
// covers the mode and the names (R0.10).
func TestImportKeepBoth(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	ws := e.workspace(t, "W")
	o := Options{Format: FormatJSON, OnConflict: OnConflictSkip}
	e.importFile(t, ws, o, sampleJSON)
	o.OnConflict = OnConflictCopy
	pv := e.importFile(t, ws, o, sampleJSON)
	if pv.HostsCreated != 2 || pv.HostsCopied != 2 || pv.HostsSkipped != 0 {
		t.Fatalf("preview %+v", pv)
	}
	again := e.importFile(t, ws, o, sampleJSON)
	if again.HostsCopied != 2 || again.PlanHash == pv.PlanHash {
		t.Fatalf("second copy %+v", again)
	}
	recs, _, err := e.inv.HostRecords(t.Context(), ws, "", inventory.MaxPage)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]inventory.HostRecord{}
	for _, r := range recs {
		byName[r.Name] = r
	}
	for _, n := range []string{"h1", "h2", "h1 (copy)", "h2 (copy)", "h1 (copy 2)", "h2 (copy 2)"} {
		if _, ok := byName[n]; !ok {
			t.Fatalf("missing %q in %v", n, byName)
		}
	}
	if j := byName["h2 (copy)"].Overrides.JumpHost; j == nil || *j != byName["h1 (copy)"].ID {
		t.Fatalf("copy jumps through %v, want h1 (copy)", j)
	}
}
