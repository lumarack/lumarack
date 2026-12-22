package inventory

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

type env struct {
	s   *Service
	org *org.Service
	db  *store.DB
}

func newEnv(t testing.TB) env {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	log := audit.New(db.DB)
	authz := admins{"actor": true, "u": true}
	return env{s: New(db.DB, log, authz), org: org.New(db.DB, log, authz), db: db}
}

func ptr[T any](v T) *T { return &v }

func (e env) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := e.db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func (e env) workspace(t *testing.T, name string) string {
	t.Helper()
	w, err := e.org.CreateWorkspace(t.Context(), "actor", name, "")
	if err != nil {
		t.Fatal(err)
	}
	return w.ID
}

func (e env) folder(t *testing.T, ws, parent, name string, st org.Settings) string {
	t.Helper()
	f, err := e.org.CreateFolder(t.Context(), "actor", ws, org.NewFolder{ParentID: parent, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	if st != (org.Settings{}) {
		if err := e.org.SetFolderSettings(t.Context(), "actor", ws, f.ID, st); err != nil {
			t.Fatal(err)
		}
	}
	return f.ID
}

func (e env) host(t *testing.T, ws, folder, name string) Host {
	t.Helper()
	h, err := e.s.CreateHost(t.Context(), "u", ws, NewHost{FolderID: folder, Name: name})
	if err != nil {
		t.Fatalf("create host %q: %v", name, err)
	}
	return h
}

type event struct {
	action, result, workspace string
	details                   map[string]any
}

func (e env) lastEvent(t *testing.T) event {
	t.Helper()
	var ev event
	var ws *string
	var details string
	if err := e.db.QueryRowContext(t.Context(), `SELECT workspace_id, action, result, details
		FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&ws, &ev.action, &ev.result, &details); err != nil {
		t.Fatal(err)
	}
	if ws != nil {
		ev.workspace = *ws
	}
	if err := json.Unmarshal([]byte(details), &ev.details); err != nil {
		t.Fatal(err)
	}
	return ev
}

func (e env) wantEvent(t *testing.T, action, result string) event {
	t.Helper()
	ev := e.lastEvent(t)
	if ev.action != action || ev.result != result {
		t.Fatalf("event %s/%s %+v, want %s/%s", ev.action, ev.result, ev.details, action, result)
	}
	return ev
}

// TestAcceptance: an operator creates db-01 in Frankfurt / DC1, adds a BMC
// endpoint, and the host's settings show prod from Frankfurt.
func TestAcceptance(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	fra := e.folder(t, ws, "", "Frankfurt", org.Settings{Environment: ptr("prod")})
	dc1 := e.folder(t, ws, fra, "DC1", org.Settings{})
	h := e.host(t, ws, dc1, "  db-01 ")
	if h.Name != "db-01" || h.FolderID != dc1 {
		t.Fatalf("host %+v", h)
	}
	e.wantEvent(t, ActionHostCreate, "success")

	ep, err := e.s.CreateEndpoint(t.Context(), "u", ws, h.ID, NewEndpoint{Kind: "bmc", Address: "10.0.0.5", Driver: "idrac"})
	if err != nil || ep.Port != 443 {
		t.Fatalf("endpoint %+v %v", ep, err)
	}
	if ev := e.wantEvent(t, ActionEndpointCreate, "success"); ev.details["address"] != "10.0.0.5" || ev.details["host"] != h.ID {
		t.Fatalf("event %+v", ev.details)
	}
	_, r, err := e.s.HostSettings(t.Context(), ws, h.ID)
	if err != nil || *r.Environment.Value != "prod" || r.Environment.Source.FolderID != fra ||
		!slices.Equal(r.Environment.Source.Path, []string{"Frankfurt"}) {
		t.Fatalf("resolved %+v %v", r.Environment, err)
	}
	got, eps, err := e.s.Host(t.Context(), ws, h.ID)
	if err != nil || got.Host != h || len(eps) != 1 || eps[0] != ep {
		t.Fatalf("host %+v %+v %v", got, eps, err)
	}
}

func TestHostValidation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	e.host(t, ws, "", "web-01")
	cases := []struct {
		name string
		in   NewHost
		want error
	}{
		{"empty name", NewHost{Name: " "}, ErrInvalidName},
		{"control", NewHost{Name: "a\x00b"}, ErrInvalidName},
		{"bidi", NewHost{Name: "a\u202eb"}, ErrInvalidName},
		{"taken ignoring case", NewHost{Name: "WEB-01"}, ErrNameTaken},
		{"long notes", NewHost{Name: "n1", Notes: strings.Repeat("x", MaxNotesBytes+1)}, ErrInvalidNotes},
		{"notes control", NewHost{Name: "n2", Notes: "a\x1bb"}, ErrInvalidNotes},
		{"notes zero width", NewHost{Name: "n3", Notes: "a\u200bb"}, ErrInvalidNotes},
		{"unknown folder", NewHost{Name: "n4", FolderID: "nope"}, ErrNotFound},
	}
	for _, c := range cases {
		if _, err := e.s.CreateHost(t.Context(), "u", ws, c.in); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		e.wantEvent(t, ActionHostCreate, "failure")
	}
	if _, err := e.s.CreateHost(t.Context(), "u", ws, NewHost{Name: "ok", Notes: "line 1\r\n\tline 2"}); err != nil {
		t.Fatalf("notes with newlines: %v", err)
	}
	if _, err := e.s.CreateHost(t.Context(), "u", "no-such-workspace", NewHost{Name: "x"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown workspace: %v", err)
	}
}

func TestUpdateAndMoveHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	prod := e.folder(t, ws, "", "Prod", org.Settings{Environment: ptr("prod"), SSHPort: ptr(22)})
	lab := e.folder(t, ws, "", "Lab", org.Settings{Environment: ptr("lab"), SSHPort: ptr(22)})
	h := e.host(t, ws, prod, "a")
	e.host(t, ws, "", "b")

	if _, err := e.s.UpdateHost(t.Context(), "u", ws, h.ID, HostUpdate{Name: ptr("B")}); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("rename to taken: %v", err)
	}
	u, err := e.s.UpdateHost(t.Context(), "u", ws, h.ID, HostUpdate{Name: ptr("A"), Notes: ptr("rack 4")})
	if err != nil || u.Name != "A" || u.Notes != "rack 4" {
		t.Fatalf("update %+v %v", u, err)
	}
	if ev := e.wantEvent(t, ActionHostUpdate, "success"); ev.details["notes_bytes"] != float64(6) || ev.details["notes"] != nil {
		t.Fatalf("notes are not audited as text: %+v", ev.details)
	}

	m, err := e.s.MoveHost(t.Context(), "u", ws, h.ID, lab)
	if err != nil || m.FolderID != lab {
		t.Fatalf("move %+v %v", m, err)
	}
	ev := e.wantEvent(t, ActionHostMove, "success")
	if ev.details["old_folder"] != prod || ev.details["folder"] != lab ||
		!slices.Equal(anyStrings(ev.details["inherited_changed"]), []string{"environment"}) {
		t.Fatalf("move event %+v", ev.details)
	}
	// Overrides win over the folder, so nothing changes for them.
	if err := e.s.SetHostSettings(t.Context(), "u", ws, h.ID, org.Settings{Environment: ptr("lab")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.MoveHost(t.Context(), "u", ws, h.ID, ""); err != nil {
		t.Fatal(err)
	}
	ev = e.wantEvent(t, ActionHostMove, "success")
	if !slices.Equal(anyStrings(ev.details["inherited_changed"]), []string{"ssh_port"}) {
		t.Fatalf("move out of folders %+v", ev.details)
	}
	if _, err := e.s.MoveHost(t.Context(), "u", ws, h.ID, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("move to unknown folder: %v", err)
	}
	e.wantEvent(t, ActionHostMove, "failure")
}

func anyStrings(v any) []string {
	list, _ := v.([]any)
	out := []string{}
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

func TestHostSettings(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws, other := e.workspace(t, "A"), e.workspace(t, "B")
	h := e.host(t, ws, "", "a")
	jump := e.host(t, ws, "", "jump")
	foreign := e.host(t, other, "", "foreign")
	e.exec(t, `INSERT INTO credential_profiles (id, workspace_id, name, kind) VALUES (?, ?, 'p', 'ssh')`,
		"01890000-0000-7000-8000-000000000001", other)

	for name, st := range map[string]org.Settings{
		"own jump host":     {JumpHost: &h.ID},
		"foreign jump host": {JumpHost: &foreign.ID},
		"foreign profile":   {SSHCredentialProfile: ptr("01890000-0000-7000-8000-000000000001")},
		"bad port":          {SSHPort: ptr(0)},
	} {
		if err := e.s.SetHostSettings(t.Context(), "u", ws, h.ID, st); err == nil {
			t.Errorf("%s accepted", name)
		}
		e.wantEvent(t, ActionHostSettings, "failure")
	}
	if err := e.s.SetHostSettings(t.Context(), "u", ws, h.ID, org.Settings{JumpHost: &jump.ID, SSHUser: ptr("admin")}); err != nil {
		t.Fatal(err)
	}
	ev := e.wantEvent(t, ActionHostSettings, "success")
	if ev.details["jump_host"] != jump.ID || ev.details["ssh_user"] != nil ||
		!slices.Equal(anyStrings(ev.details["changed"]), []string{"jump_host", "ssh_user"}) {
		t.Fatalf("event %+v", ev.details)
	}
	own, r, err := e.s.HostSettings(t.Context(), ws, h.ID)
	if err != nil || *own.JumpHost != jump.ID || r.JumpHost.Source.Kind != org.SourceHost {
		t.Fatalf("settings %+v %+v %v", own, r.JumpHost, err)
	}
	if _, _, err := e.s.HostSettings(t.Context(), other, h.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other workspace: %v", err)
	}

	// Corrupt overrides are reported on read and can be replaced.
	e.exec(t, `UPDATE hosts SET setting_overrides = '{"ssh_port": 0}' WHERE id = ?`, h.ID)
	if _, _, err := e.s.HostSettings(t.Context(), ws, h.ID); !errors.Is(err, org.ErrCorruptSettings) {
		t.Fatalf("corrupt read: %v", err)
	}
	if err := e.s.SetHostSettings(t.Context(), "u", ws, h.ID, org.Settings{}); err != nil {
		t.Fatal(err)
	}
	if ev := e.wantEvent(t, ActionHostSettings, "success"); ev.details["previous"] != "corrupt" {
		t.Fatalf("repair event %+v", ev.details)
	}
}

// TestDeleteHostRefusedWhileJumpHost covers the T2.1b deferral: a host used
// as a jump host cannot be deleted until the settings change.
func TestDeleteHostRefusedWhileJumpHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	jump := e.host(t, ws, "", "jump")
	h := e.host(t, ws, "", "a")
	f := e.folder(t, ws, "", "F", org.Settings{JumpHost: &jump.ID})
	if err := e.s.SetHostSettings(t.Context(), "u", ws, h.ID, org.Settings{JumpHost: &jump.ID}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.DeleteHost(t.Context(), "u", ws, jump.ID); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete: %v", err)
	}
	ev := e.wantEvent(t, ActionHostDelete, "failure")
	if ev.details["jump_host_of_folders"] != float64(1) || ev.details["jump_host_of_hosts"] != float64(1) {
		t.Fatalf("event %+v", ev.details)
	}
	if err := e.org.SetFolderSettings(t.Context(), "u", ws, f, org.Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetHostSettings(t.Context(), "u", ws, h.ID, org.Settings{}); err != nil {
		t.Fatal(err)
	}
	ep, err := e.s.CreateEndpoint(t.Context(), "u", ws, jump.ID, NewEndpoint{Kind: "ssh", Address: "jump.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.DeleteHost(t.Context(), "u", ws, jump.ID); err != nil {
		t.Fatal(err)
	}
	if ev := e.wantEvent(t, ActionHostDelete, "success"); !slices.Equal(anyStrings(ev.details["endpoints"]), []string{ep.ID}) {
		t.Fatalf("event %+v", ev.details)
	}
	var n int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM endpoints WHERE id = ?`, ep.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("endpoint left: %d %v", n, err)
	}
	// The host is gone.
	if err := e.s.DeleteHost(t.Context(), "u", ws, jump.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestCleanAddress(t *testing.T) {
	t.Parallel()
	good := map[string]string{
		"10.0.0.5": "10.0.0.5", "192.168.1.10": "192.168.1.10", "2001:db8::1": "2001:db8::1",
		"::ffff:10.0.0.1": "10.0.0.1", "idrac-01.DC1.example.net": "idrac-01.dc1.example.net", "bmc7": "bmc7",
		"1.example": "1.example", "::a00:5": "::a00:5", "fd00::1": "fd00::1",
	}
	for in, want := range good {
		if got, err := cleanAddress(in); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "127.0.0.1", "127.8.8.8", "::1", "::ffff:127.0.0.1", "0.0.0.0", "0.1.2.3", "::", "169.254.169.254",
		"fe80::1", "fe80::1%eth0", "224.0.0.1", "ff02::1", "localhost", "LOCALHOST", "a.localhost",
		"2130706433", "0x7f000001", "0x7f.1", "127.1", "010.0.0.1", "https://10.0.0.5", "10.0.0.5:443",
		"fd00:ec2::254", "100.100.100.200", "255.255.255.255", "::127.0.0.1", "::ffff:0:127.0.0.1",
		"64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "::ffff:169.254.169.254",
		"[2001:db8::1]", "root@host", "host.", "-host", "host-", "a..b", "a b", "höst", "a_b",
		strings.Repeat("a", 64), strings.Repeat("a.", 127) + "aa",
	} {
		if got, err := cleanAddress(in); !errors.Is(err, ErrInvalidAddress) {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestEndpoints(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws, other := e.workspace(t, "A"), e.workspace(t, "B")
	h := e.host(t, ws, "", "a")
	h2 := e.host(t, ws, "", "b")
	foreign := e.host(t, other, "", "c")

	for name, c := range map[string]struct {
		in   NewEndpoint
		want error
	}{
		"kind":         {NewEndpoint{Kind: "telnet", Address: "10.0.0.1"}, ErrInvalidKind},
		"port":         {NewEndpoint{Kind: "ssh", Address: "10.0.0.1", Port: 70000}, ErrInvalidPort},
		"ssh driver":   {NewEndpoint{Kind: "ssh", Address: "10.0.0.1", Driver: "idrac"}, ErrInvalidDriver},
		"bmc driver":   {NewEndpoint{Kind: "bmc", Address: "10.0.0.1", Driver: "ipmi"}, ErrInvalidDriver},
		"loopback":     {NewEndpoint{Kind: "https", Address: "127.0.0.1"}, ErrInvalidAddress},
		"foreign host": {NewEndpoint{Kind: "ssh", Address: "10.0.0.1"}, ErrNotFound},
	} {
		host := h.ID
		if name == "foreign host" {
			host = foreign.ID
		}
		if _, err := e.s.CreateEndpoint(t.Context(), "u", ws, host, c.in); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		e.wantEvent(t, ActionEndpointCreate, "failure")
	}

	ep, err := e.s.CreateEndpoint(t.Context(), "u", ws, h.ID, NewEndpoint{Kind: "ssh", Address: "10.0.0.1"})
	if err != nil || ep.Port != 22 {
		t.Fatalf("create %+v %v", ep, err)
	}
	// Pinning happens elsewhere (T3.1, T4.1); simulate a pin.
	e.exec(t, `UPDATE endpoints SET tls_fingerprint = 'SHA256:abc' WHERE id = ?`, ep.ID)

	// An endpoint is reached only through its own host and workspace.
	for name, path := range map[string][2]string{"other host": {ws, h2.ID}, "other workspace": {other, h.ID}} {
		if _, err := e.s.UpdateEndpoint(t.Context(), "u", path[0], path[1], ep.ID, EndpointUpdate{Port: ptr(2222)}); !errors.Is(err, ErrNotFound) {
			t.Errorf("update via %s: %v", name, err)
		}
		if err := e.s.DeleteEndpoint(t.Context(), "u", path[0], path[1], ep.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("delete via %s: %v", name, err)
		}
	}
	if _, err := e.s.Endpoints(t.Context(), other, h.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("list via other workspace: %v", err)
	}

	// Same address keeps the pin; the driver is fixed to the kind.
	u, err := e.s.UpdateEndpoint(t.Context(), "u", ws, h.ID, ep.ID, EndpointUpdate{Address: ptr("10.0.0.1"), Port: ptr(22)})
	if err != nil || u.TLSFingerprint != "SHA256:abc" {
		t.Fatalf("no-op update %+v %v", u, err)
	}
	if _, err := e.s.UpdateEndpoint(t.Context(), "u", ws, h.ID, ep.ID, EndpointUpdate{Driver: ptr("ilo")}); !errors.Is(err, ErrInvalidDriver) {
		t.Fatalf("driver on ssh: %v", err)
	}
	// A new address clears the pin and the old device's Redfish state.
	e.exec(t, `INSERT INTO redfish_cache (endpoint_id, power, updated_at) VALUES (?, 'On', '2026-01-01T00:00:00Z')`, ep.ID)
	u, err = e.s.UpdateEndpoint(t.Context(), "u", ws, h.ID, ep.ID, EndpointUpdate{Address: ptr("10.0.0.2")})
	if err != nil || u.TLSFingerprint != "" {
		t.Fatalf("move %+v %v", u, err)
	}
	if ev := e.wantEvent(t, ActionEndpointUpdate, "success"); ev.details["fingerprint_cleared"] != true ||
		ev.details["old_address"] != "10.0.0.1" || ev.details["old_port"] != float64(22) {
		t.Fatalf("event %+v", ev.details)
	}
	var cached int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM redfish_cache WHERE endpoint_id = ?`, ep.ID).Scan(&cached); err != nil || cached != 0 {
		t.Fatalf("redfish cache kept: %d %v", cached, err)
	}
	list, err := e.s.Endpoints(t.Context(), ws, h.ID)
	if err != nil || len(list) != 1 || list[0].TLSFingerprint != "" || list[0].Address != "10.0.0.2" {
		t.Fatalf("list %+v %v", list, err)
	}

	for i := 1; i < MaxEndpoints; i++ {
		if _, err := e.s.CreateEndpoint(t.Context(), "u", ws, h.ID, NewEndpoint{Kind: "https", Address: "10.0.1.1"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.s.CreateEndpoint(t.Context(), "u", ws, h.ID, NewEndpoint{Kind: "https", Address: "10.0.1.1"}); !errors.Is(err, ErrTooManyEndpoints) {
		t.Fatalf("over the bound: %v", err)
	}
	if err := e.s.DeleteEndpoint(t.Context(), "u", ws, h.ID, ep.ID); err != nil {
		t.Fatal(err)
	}
	e.wantEvent(t, ActionEndpointDelete, "success")
}

// TestCrossWorkspace: every host method answers ErrNotFound for a host or
// folder of another workspace and changes nothing there (T12).
func TestCrossWorkspace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	a, b := e.workspace(t, "A"), e.workspace(t, "B")
	fb := e.folder(t, b, "", "in B", org.Settings{})
	hb := e.host(t, b, fb, "in-b")
	ha := e.host(t, a, "", "in-a")

	checks := map[string]error{}
	_, checks["create in B's folder"] = e.s.CreateHost(ctx, "u", a, NewHost{Name: "x", FolderID: fb})
	_, checks["update"] = e.s.UpdateHost(ctx, "u", a, hb.ID, HostUpdate{Name: ptr("y")})
	_, checks["move B's host"] = e.s.MoveHost(ctx, "u", a, hb.ID, "")
	_, checks["move into B's folder"] = e.s.MoveHost(ctx, "u", a, ha.ID, fb)
	checks["delete"] = e.s.DeleteHost(ctx, "u", a, hb.ID)
	checks["settings"] = e.s.SetHostSettings(ctx, "u", a, hb.ID, org.Settings{})
	_, _, checks["read"] = e.s.Host(ctx, a, hb.ID)
	_, checks["endpoint"] = e.s.CreateEndpoint(ctx, "u", a, hb.ID, NewEndpoint{Kind: "ssh", Address: "10.0.0.1"})
	for name, err := range checks {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", name, err)
		}
	}
	if p, _ := e.s.Hosts(ctx, e.all(t, a), HostQuery{FolderID: fb}); len(p.Hosts) != 0 {
		t.Fatalf("A lists B's folder: %+v", p)
	}
	if p, _ := e.s.Hosts(ctx, e.all(t, a), HostQuery{}); len(p.Hosts) != 1 || p.Hosts[0].ID != ha.ID {
		t.Fatalf("A lists %+v", p)
	}
	if got, _, err := e.s.Host(ctx, b, hb.ID); err != nil || got.Host != hb {
		t.Fatalf("B's host changed: %+v %v", got, err)
	}
	// A failed refusal is recorded in the workspace of the request.
	if ev := e.lastEvent(t); ev.workspace != a {
		t.Fatalf("event workspace %q", ev.workspace)
	}
}

// TestAuditIDs: a client-chosen ID with control or format characters is
// recorded as "invalid", never as given.
func TestAuditIDs(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"01890000-0000-7000-8000-000000000001": "01890000-0000-7000-8000-000000000001",
		"a\nb":                                 "invalid", "a\u202eb": "invalid", "a\u200bb": "invalid", strings.Repeat("a", 65): "invalid",
	} {
		if got := auditID(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	e := newEnv(t)
	ws := e.workspace(t, "A")
	if _, err := e.s.UpdateHost(t.Context(), "u", ws, "x\ny", HostUpdate{}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	var target string
	if err := e.db.QueryRowContext(t.Context(), `SELECT target FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&target); err != nil || target != "host:invalid" {
		t.Fatalf("target %q %v", target, err)
	}
}

// all returns what a workspace-wide viewer of ws may list: every host.
func (e env) all(t testing.TB, ws string) rbac.VisibleSet {
	t.Helper()
	ctx := t.Context()
	for _, q := range []string{
		`INSERT OR IGNORE INTO users (id, username) VALUES ('lister', 'lister')`,
		`INSERT OR IGNORE INTO memberships (user_id, workspace_id, role) VALUES ('lister', ?, 'viewer')`,
	} {
		var args []any
		if strings.Contains(q, "?") {
			args = []any{ws}
		}
		if _, err := e.db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	vis, err := rbac.New(e.db.DB, audit.New(e.db.DB)).Visible(ctx, "lister", ws)
	if err != nil || !vis.All() {
		t.Fatalf("visible set of %s: %v", ws, err)
	}
	return vis
}
