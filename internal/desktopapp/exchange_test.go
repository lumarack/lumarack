package desktopapp

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/desktop"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

// The T8.D4 cross-mode test: a server-mode and a desktop-mode instance,
// each driven only through its own HTTP handler, as the browser and the
// WebView drive them.

const serverHost = "localhost:8080"

// client is one instance's handler with the caller's session.
type client struct {
	h      http.Handler
	base   string // scheme://host
	cookie string // the session cookie (server mode); empty on desktop
	csrf   string
}

func (c client) do(t *testing.T, method, path, ctype, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, c.base+path, r)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if method != http.MethodGet {
		req.Header.Set("Origin", c.base)
		req.Header.Set("Content-Type", ctype)
		req.Header.Set(api.CSRFHeader, c.csrf)
	}
	if c.cookie != "" {
		req.AddCookie(&http.Cookie{Name: api.SessionCookie, Value: c.cookie}) // #nosec G124 -- request side, in a test
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	return rec
}

// withCSRF reads the session's CSRF token from GET /api/session.
func (c client) withCSRF(t *testing.T) client {
	t.Helper()
	rec := c.do(t, http.MethodGet, "/api/session", "", "")
	var s struct {
		CSRF string `json:"csrfToken"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil || s.CSRF == "" {
		t.Fatalf("session %d %s", rec.Code, rec.Body)
	}
	c.csrf = s.CSRF
	return c
}

func (c client) export(t *testing.T, ws, format string) string {
	t.Helper()
	rec := c.do(t, http.MethodGet, "/api/workspaces/"+ws+"/export?format="+format, "", "")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatalf("export %s from %s: %d %s", format, c.base, rec.Code, rec.Body)
	}
	return rec.Body.String()
}

// importFile previews file, then applies it with the preview's plan_hash,
// as the import dialog does; any error or warning fails the test.
func (c client) importFile(t *testing.T, ws, format, file string) {
	t.Helper()
	q := "?format=" + format + "&on_conflict=fail"
	rec := c.do(t, http.MethodPost, "/api/workspaces/"+ws+"/import/preview"+q, "application/octet-stream", file)
	var pv struct {
		PlanHash     string `json:"plan_hash"`
		HostsCreated int    `json:"hosts_created"`
		ErrorCount   int    `json:"error_count"`
		WarningCount int    `json:"warning_count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pv); err != nil || rec.Code != http.StatusOK || pv.ErrorCount != 0 ||
		pv.WarningCount != 0 || pv.HostsCreated == 0 {
		t.Fatalf("preview %s into %s: %d %s", format, c.base, rec.Code, rec.Body)
	}
	rec = c.do(t, http.MethodPost, "/api/workspaces/"+ws+"/import"+q+"&plan="+pv.PlanHash, "application/octet-stream", file)
	if rec.Code != http.StatusOK {
		t.Fatalf("import %s into %s: %d %s", format, c.base, rec.Code, rec.Body)
	}
}

// serverInstance is a server-mode instance with a seeded workspace.
type serverInstance struct {
	client
	db   *store.DB
	org  *org.Service
	inv  *inventory.Service
	rbac *rbac.Service
	user string
}

// Markers of what no export may carry.
const (
	secretMarker  = "TOPSECRETBYTES"
	profileName   = "root-profile-name"
	profileUser   = "profileuser"
	pinMarker     = "SHA256:pinnedfingerprintvalue"
	exchangeProfl = "0190a0a0-1111-7000-8000-000000000001"
)

func newServerInstance(t *testing.T) *serverInstance {
	t.Helper()
	ctx := t.Context()
	db, err := store.Open(ctx, storetest.Seeded(t, filepath.Join(t.TempDir(), "server.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	log := audit.New(db.DB)
	vlt := vault.New(db.DB)
	users := auth.New(db.DB, vlt.SetupWithPassphrase, log)
	authz := rbac.New(db.DB, log)
	orgs := org.New(db.DB, log, authz)
	inv := inventory.New(db.DB, log, authz)
	srv := api.NewServer(api.Config{
		Addr: "127.0.0.1:8080", AllowedHosts: []string{serverHost},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), UI: fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}},
		Auth: users, Vault: api.VaultService(vlt), RBAC: authz, Org: orgs, Inventory: inv, Audit: log,
		ImportExport: ie.New(ie.Config{Org: orgs, Inventory: inv, Audit: log, Authz: authz}),
	})
	pw := []byte("a long enough server password")
	u, err := users.CreateUser(ctx, auth.NewUser{Username: "ops", Password: pw, InstanceAdmin: true})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := users.Login(ctx, "ops", pw, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	s := &serverInstance{client: client{h: srv.Handler(), base: "http://" + serverHost, cookie: token},
		db: db, org: orgs, inv: inv, rbac: authz, user: u.ID}
	s.client = s.withCSRF(t)
	return s
}

func (s *serverInstance) workspace(t *testing.T, name string) string {
	t.Helper()
	w, err := s.org.CreateWorkspace(t.Context(), s.user, name, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.rbac.SetMembership(t.Context(), s.user, s.user, w.ID, rbac.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	return w.ID
}

func (s *serverInstance) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := s.db.ExecContext(t.Context(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func ptr[T any](v T) *T { return &v }

// seed fills a workspace with nested folders and their settings, a jump
// host chain, notes and tags that need CSV neutralising, every endpoint
// kind, plus what must never travel: a credential profile with a secret,
// assigned to a folder and a host, a TLS pin and an SSH host key.
func (s *serverInstance) seed(t *testing.T) string {
	t.Helper()
	ctx := t.Context()
	ws := s.workspace(t, "Prod")
	s.exec(t, `INSERT INTO secrets (id, ciphertext, nonce, created_at) VALUES ('0190a0a0-2222-7000-8000-000000000002', CAST('`+secretMarker+`' AS BLOB), CAST('nonce-bytes1' AS BLOB), '2026-01-01T00:00:00Z')`)
	s.exec(t, `INSERT INTO credential_profiles (id, workspace_id, name, kind, username, secret_ref)
		VALUES (?, ?, ?, 'ssh', ?, '0190a0a0-2222-7000-8000-000000000002')`, exchangeProfl, ws, profileName, profileUser)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	bastion, err := s.inv.CreateHost(ctx, s.user, ws, inventory.NewHost{Name: "bastion"})
	must(err)
	_, err = s.inv.CreateEndpoint(ctx, s.user, ws, bastion.ID, inventory.NewEndpoint{Kind: "ssh", Address: "10.0.0.9"})
	must(err)
	top, err := s.org.CreateFolder(ctx, s.user, ws, org.NewFolder{Name: "=Frankfurt"})
	must(err)
	must(s.org.SetFolderSettings(ctx, s.user, ws, top.ID, org.Settings{Environment: ptr("prod"), SSHUser: ptr("ops"),
		JumpHost: &bastion.ID, DefaultTags: &[]string{"site:fra"}, SSHCredentialProfile: ptr(exchangeProfl)}))
	sub, err := s.org.CreateFolder(ctx, s.user, ws, org.NewFolder{ParentID: top.ID, Name: "DC1/a"})
	must(err)
	_, err = s.org.CreateFolder(ctx, s.user, ws, org.NewFolder{Name: "Empty"})
	must(err)
	db, err := s.inv.CreateHost(ctx, s.user, ws, inventory.NewHost{FolderID: sub.ID, Name: "db-01",
		Notes: "+cmd|' /C calc'!A0\nÜmlaut line"})
	must(err)
	var eps []inventory.Endpoint
	for _, ep := range []inventory.NewEndpoint{{Kind: "ssh", Address: "10.0.1.1", Port: 2222},
		{Kind: "bmc", Address: "10.0.1.2", Driver: "idrac"}, {Kind: "https", Address: "db-01.example.net"}} {
		x, err := s.inv.CreateEndpoint(ctx, s.user, ws, db.ID, ep)
		must(err)
		eps = append(eps, x)
	}
	_, err = s.inv.SetHostTags(ctx, s.user, ws, db.ID, []string{"role:db", "tier:@1"})
	must(err)
	must(s.inv.SetHostSettings(ctx, s.user, ws, db.ID, org.Settings{JumpHost: &bastion.ID, SSHPort: ptr(2200)}))
	web, err := s.inv.CreateHost(ctx, s.user, ws, inventory.NewHost{FolderID: top.ID, Name: "-web-01"})
	must(err)
	must(s.inv.SetHostSettings(ctx, s.user, ws, web.ID, org.Settings{JumpHost: &db.ID, Environment: ptr("staging"),
		SSHCredentialProfile: ptr(exchangeProfl)}))
	s.exec(t, `UPDATE endpoints SET tls_fingerprint = ? WHERE id = ?`, pinMarker, eps[1].ID)
	s.exec(t, `INSERT INTO tls_pins (endpoint_id, pinned_fingerprint, pinned_cert, pinned_profile, pinned_tls, pinned_at, pinned_by) VALUES (?, ?, X'0102', 'modern', 'TLS 1.3', '2026-01-01T00:00:00Z', ?)`, eps[2].ID, pinMarker+"tls", s.user)
	s.exec(t, `INSERT INTO ssh_host_keys (endpoint_id, pending_type, pending_key, pending_fingerprint, observed_at, observed_by)
		VALUES (?, 'ssh-ed25519', X'0102', ?, '2026-01-01T00:00:00Z', ?)`, eps[0].ID, pinMarker+"ssh", s.user)
	return ws
}

// desktopInstance is a desktop-mode instance after desktop setup, with
// the local workspace setup created.
type desktopInstance struct {
	client
	app *App
	dir string
	ws  string
}

func newDesktopInstance(t *testing.T) *desktopInstance {
	t.Helper()
	dir, err := desktop.PrepareDataDir(filepath.Join(t.TempDir(), "Lumarack"))
	if err != nil {
		t.Fatal(err)
	}
	app := open(t, dir, &memKeychain{items: map[string][]byte{}}, io.Discard)
	d := &desktopInstance{client: client{h: app.Handler(), base: "http://" + api.DesktopHost}, app: app, dir: dir}
	if rec := d.do(t, http.MethodPost, "/api/desktop/setup", "application/json",
		`{"passphrase":"correct horse battery staple","keychain":false}`); rec.Code != http.StatusCreated {
		t.Fatalf("desktop setup: %d %s", rec.Code, rec.Body)
	}
	d.client = d.withCSRF(t)
	// Setup gave the local user one workspace, as its admin (Decision 1).
	rec := d.do(t, http.MethodGet, "/api/workspaces", "", "")
	var list struct {
		Workspaces []struct{ ID, Name, Role string }
	}
	err = json.Unmarshal(rec.Body.Bytes(), &list)
	spaces := list.Workspaces
	if err != nil || len(spaces) != 1 ||
		spaces[0].Name != desktop.LocalWorkspaceName || spaces[0].Role != "admin" {
		t.Fatalf("desktop workspaces: %d %s", rec.Code, rec.Body)
	}
	d.ws = spaces[0].ID
	return d
}

var anyID = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)

// holdsNothingSecret fails if an export carries a secret, a profile, a pin
// or host key, or any ID (G1, T15).
func holdsNothingSecret(t *testing.T, what, file string) {
	t.Helper()
	for _, bad := range []string{secretMarker, "nonce-bytes", profileName, profileUser, exchangeProfl, pinMarker,
		"profile", "fingerprint"} {
		if strings.Contains(file, bad) {
			t.Errorf("%s holds %q", what, bad)
		}
	}
	if id := anyID.FindString(file); id != "" {
		t.Errorf("%s holds an ID %s", what, id)
	}
}

// sameInventory compares two exports without the lines that name the
// workspace and the time.
func sameInventory(t *testing.T, what, a, b string) {
	t.Helper()
	strip := func(s string) string {
		var out []string
		for _, l := range strings.Split(s, "\n") {
			if !strings.Contains(l, `"exported_at"`) && !strings.Contains(l, `"workspace"`) {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}
	for _, host := range []string{"bastion", "db-01", "web-01"} {
		if !strings.Contains(strip(a), host) {
			t.Fatalf("%s: the compared text lacks %s: %s", what, host, a)
		}
	}
	if strip(a) != strip(b) {
		t.Fatalf("%s: the inventories differ:\n%s\n---\n%s", what, a, b)
	}
}

// countPinsAndProfiles reports how many endpoints of the database at path
// have a pin or host key, and how many hosts and folders name a profile.
func countPinsAndProfiles(t *testing.T, db *store.DB, ws string) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(t.Context(), `SELECT
		(SELECT count(*) FROM tls_pins p JOIN endpoints e ON e.id = p.endpoint_id JOIN hosts h ON h.id = e.host_id WHERE h.workspace_id = ?1)
		+ (SELECT count(*) FROM ssh_host_keys k JOIN endpoints e ON e.id = k.endpoint_id JOIN hosts h ON h.id = e.host_id WHERE h.workspace_id = ?1)
		+ (SELECT count(*) FROM endpoints e JOIN hosts h ON h.id = e.host_id WHERE h.workspace_id = ?1 AND e.tls_fingerprint <> '')
		+ (SELECT count(*) FROM hosts WHERE workspace_id = ?1 AND setting_overrides LIKE '%profile%')
		+ (SELECT count(*) FROM folders WHERE workspace_id = ?1 AND settings LIKE '%profile%')
		+ (SELECT count(*) FROM credential_profiles WHERE workspace_id = ?1)`, ws).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestCrossModeExchange is the v1.1 exit criterion (T8.D4): the same
// inventory file moves from a server to a desktop and back, in JSON and
// CSV, and every copy holds the same inventory and nothing secret. It
// runs Argon2id at the default cost once per desktop.
func TestCrossModeExchange(t *testing.T) {
	if testing.Short() {
		t.Skip("runs Argon2id at the default cost")
	}
	t.Parallel()
	srv := newServerInstance(t)
	prod := srv.seed(t)
	// Positive control: the source does hold what must not travel
	// (a profile, its folder and host assignments, a pin, a host key and
	// a fingerprint).
	if n := countPinsAndProfiles(t, srv.db, prod); n != 6 {
		t.Fatalf("the seed holds %d pins, host keys and profiles, want 6", n)
	}

	for _, format := range []string{"json", "csv"} {
		t.Run(format, func(t *testing.T) {
			// Server to desktop.
			fromServer := srv.export(t, prod, format)
			holdsNothingSecret(t, "server export", fromServer)
			if !strings.Contains(fromServer, "db-01") || (format == "csv" && !strings.Contains(fromServer, `"'=Frankfurt`)) {
				t.Fatalf("server export:\n%s", fromServer)
			}
			d := newDesktopInstance(t)
			d.importFile(t, d.ws, format, fromServer)
			onDesktop := d.export(t, d.ws, format)
			holdsNothingSecret(t, "desktop export", onDesktop)
			sameInventory(t, "server to desktop", fromServer, onDesktop)

			// The desktop adds a host of its own; desktop to server.
			rec := d.do(t, http.MethodPost, "/api/workspaces/"+d.ws+"/hosts", "application/json",
				`{"name":"@desk-01","notes":"=SUM(A1)"}`)
			var host struct{ ID string }
			if err := json.Unmarshal(rec.Body.Bytes(), &host); err != nil || rec.Code != http.StatusCreated {
				t.Fatalf("desktop host: %d %s", rec.Code, rec.Body)
			}
			if rec := d.do(t, http.MethodPost, "/api/workspaces/"+d.ws+"/hosts/"+host.ID+"/endpoints", "application/json",
				`{"kind":"bmc","address":"10.0.2.1","driver":"ilo"}`); rec.Code != http.StatusCreated {
				t.Fatalf("desktop endpoint: %d %s", rec.Code, rec.Body)
			}
			fromDesktop := d.export(t, d.ws, format)
			holdsNothingSecret(t, "desktop export", fromDesktop)
			if !strings.Contains(fromDesktop, "desk-01") ||
				(format == "csv" && (!strings.Contains(fromDesktop, `"'@desk-01"`) || !strings.Contains(fromDesktop, `"'=SUM(A1)"`))) {
				t.Fatalf("desktop export:\n%s", fromDesktop)
			}
			back := srv.workspace(t, "From desktop "+format)
			srv.importFile(t, back, format, fromDesktop)
			sameInventory(t, "desktop to server", fromDesktop, srv.export(t, back, format))

			// Nothing that must not travel arrived on either side.
			if n := countPinsAndProfiles(t, srv.db, back); n != 0 {
				t.Errorf("%d pins, host keys or profiles in the server's imported workspace", n)
			}
			d.app.Close()
			db, err := store.Open(t.Context(), filepath.Join(d.dir, desktop.DBFileName))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			if n := countPinsAndProfiles(t, db, d.ws); n != 0 {
				t.Errorf("%d pins, host keys or profiles on the desktop", n)
			}
			// The import is in the desktop's own audit chain.
			var imports int
			if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE action = ? AND result = 'success'`,
				ie.ActionImport).Scan(&imports); err != nil || imports != 1 {
				t.Errorf("%d inventory.import events on the desktop, %v", imports, err)
			}
			if b, err := readAll(db); err != nil || bytes.Contains(b, []byte(secretMarker)) {
				t.Errorf("the desktop database holds the server's secret (%v)", err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			// No byte of the desktop's data directory names what must not travel.
			entries, _ := os.ReadDir(d.dir)
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				b, _ := os.ReadFile(filepath.Join(d.dir, e.Name())) // #nosec G304 -- test temp dir
				for _, bad := range []string{secretMarker, profileName, profileUser, pinMarker, exchangeProfl} {
					if bytes.Contains(b, []byte(bad)) {
						t.Errorf("%s holds %q", e.Name(), bad)
					}
				}
			}
		})
	}
}

// readAll returns every secret's ciphertext in db, which must not hold
// the server's.
func readAll(db *store.DB) ([]byte, error) {
	rows, err := db.Query(`SELECT ciphertext FROM secrets`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []byte
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	return out, rows.Err()
}
