package api

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

// credentialHarness is the org harness with the credential service on an
// unsealed vault; root is also an admin of workspace A.
type credentialHarness struct {
	orgHarness
	vault *vault.Service
}

func newCredentialHarness(t *testing.T) credentialHarness {
	t.Helper()
	return newCredentialHarnessWith(t, nil)
}

// newCredentialHarnessWith is newCredentialHarness with more configuration.
func newCredentialHarnessWith(t *testing.T, more func(*Config, *store.DB, *audit.Log, *rbac.Service, *vault.Service)) credentialHarness {
	t.Helper()
	var v *vault.Service
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		v = vault.New(db.DB)
		if err := v.Initialize(t.Context(), vault.InitOptions{Key: bytes.Repeat([]byte{9}, 32)}); err != nil {
			t.Fatal(err)
		}
		cfg.Credentials = credential.NewForTests(db.DB, log, v, authz)
		cfg.Inventory = inventory.New(db.DB, log, authz)
		if more != nil {
			more(cfg, db, log, authz, v)
		}
	})
	if err := rbac.New(oh.db.DB, audit.New(oh.db.DB)).SetMembership(t.Context(), "u-root", "u-root", oh.a.ID, rbac.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	return credentialHarness{orgHarness: oh, vault: v}
}

// confirm counts the session as having just confirmed who it is.
func (ch credentialHarness) confirm(cookie string) { ch.srv.confirmed.grant(sessionRef(cookie)) }

func (ch credentialHarness) mkProfile(t *testing.T, cookie, ws, body string) profileJSON {
	t.Helper()
	rec := ch.do(t, req{method: "POST", path: "/api/workspaces/" + ws + "/credential-profiles", cookie: cookie, body: body})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create profile: %d %s", rec.Code, rec.Body)
	}
	return decodeInto[profileJSON](t, rec.Body.Bytes())
}

const bmcPassword = "calvin-Secret-77"

// TestCredentialAcceptance: an admin creates "DC1 iDRAC root"; an operator
// sees its name and username but never a secret; it can be a folder's BMC
// profile but not its SSH profile; it cannot be deleted while used; with
// the vault sealed, creating a profile answers 503.
func TestCredentialAcceptance(t *testing.T) {
	t.Parallel()
	ch := newCredentialHarness(t)
	ws := "/api/workspaces/" + ch.a.ID
	p := ch.mkProfile(t, ch.root, ch.a.ID, `{"name":"DC1 iDRAC root","kind":"bmc","username":"root","secret":"`+bmcPassword+`"}`)
	if p.Kind != "bmc" || p.SecretType != "password" || p.Username != "root" || p.CreatedAt == nil || p.RotatedAt != nil {
		t.Fatalf("profile %+v", p)
	}

	for _, tok := range []string{ch.ops, ch.viewer, ch.root} {
		rec := ch.do(t, req{method: "GET", path: ws + "/credential-profiles", cookie: tok})
		if rec.Code != http.StatusOK {
			t.Fatalf("list: %d %s", rec.Code, rec.Body)
		}
		body := rec.Body.String()
		if strings.Contains(body, bmcPassword) || strings.Contains(body, `"secret"`) || strings.Contains(body, "secret_ref") {
			t.Fatalf("list shows a secret: %s", body)
		}
		list := decodeInto[struct {
			Profiles []profileJSON `json:"profiles"`
		}](t, rec.Body.Bytes())
		if len(list.Profiles) != 1 || list.Profiles[0].Name != "DC1 iDRAC root" || list.Profiles[0].Username != "root" {
			t.Fatalf("list %s", body)
		}
	}

	f := ch.mkFolder(t, ch.a.ID, `{"name":"DC1"}`)
	settings := ws + "/folders/" + f.ID + "/settings"
	if rec := ch.do(t, req{method: "PUT", path: settings, cookie: ch.root, body: `{"ssh_credential_profile":"` + p.ID + `"}`}); rec.Code != http.StatusBadRequest {
		t.Fatalf("BMC profile as SSH profile: %d %s", rec.Code, rec.Body)
	}
	if rec := ch.do(t, req{method: "PUT", path: settings, cookie: ch.root, body: `{"bmc_credential_profile":"` + p.ID + `"}`}); rec.Code != http.StatusOK {
		t.Fatalf("BMC profile: %d %s", rec.Code, rec.Body)
	}
	if rec := ch.do(t, req{method: "DELETE", path: ws + "/credential-profiles/" + p.ID, cookie: ch.root}); rec.Code != http.StatusConflict {
		t.Fatalf("delete in use: %d %s", rec.Code, rec.Body)
	}

	if rec := ch.do(t, req{method: "PUT", path: settings, cookie: ch.root, body: `{}`}); rec.Code != http.StatusOK {
		t.Fatalf("clear settings: %d %s", rec.Code, rec.Body)
	}
	ch.vault.Seal()
	rec := ch.do(t, req{method: "POST", path: ws + "/credential-profiles", cookie: ch.root,
		body: `{"name":"DC2","kind":"bmc","username":"root","secret":"x-password"}`})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("create sealed: %d %s", rec.Code, rec.Body)
	}
	for _, r := range []req{
		{method: "PATCH", path: ws + "/credential-profiles/" + p.ID, body: `{"secret":"x-password"}`},
		{method: "DELETE", path: ws + "/credential-profiles/" + p.ID},
	} {
		r.cookie = ch.root
		if rec := ch.do(t, r); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s sealed: %d %s", r.method, rec.Code, rec.Body)
		}
	}
	if rec := ch.do(t, req{method: "GET", path: ws + "/credential-profiles", cookie: ch.ops}); rec.Code != http.StatusOK {
		t.Fatalf("list sealed: %d", rec.Code)
	}
	if strings.Contains(ch.logs.String(), bmcPassword) || strings.Contains(ch.logs.String(), "x-password") {
		t.Fatalf("server log has a secret: %s", ch.logs)
	}
}

func TestCredentialRoutes(t *testing.T) {
	t.Parallel()
	ch := newCredentialHarness(t)
	ws := "/api/workspaces/" + ch.a.ID
	p := ch.mkProfile(t, ch.root, ch.a.ID, `{"name":"web","kind":"ssh","username":"deploy","secret":"pass-1234"}`)
	other := ch.mkProfile(t, ch.otherTeam, ch.b.ID, `{"name":"web","kind":"ssh","username":"deploy","secret":"pass-1234"}`)

	// Operators and viewers read but do not manage profiles.
	writes := []req{
		{method: "POST", path: ws + "/credential-profiles", body: `{"name":"x","kind":"ssh","username":"a","secret":"pass-1234"}`},
		{method: "PATCH", path: ws + "/credential-profiles/" + p.ID, body: `{"name":"x"}`},
		{method: "DELETE", path: ws + "/credential-profiles/" + p.ID},
	}
	for _, tok := range []string{ch.ops, ch.viewer} {
		for _, r := range writes {
			r.cookie = tok
			if rec := ch.do(t, r); rec.Code != http.StatusForbidden {
				t.Errorf("%s %s: %d", r.method, r.path, rec.Code)
			}
		}
	}
	// A non-member gets 404 on every route; B's admin cannot reach A's
	// profile through B's path either.
	all := append([]req{{method: "GET", path: ws + "/credential-profiles"}}, writes...)
	for _, r := range all {
		r.cookie = ch.otherTeam
		if rec := ch.do(t, r); rec.Code != http.StatusNotFound {
			t.Errorf("non-member %s %s: %d", r.method, r.path, rec.Code)
		}
	}
	bws := "/api/workspaces/" + ch.b.ID + "/credential-profiles/"
	for _, r := range []req{{method: "PATCH", path: bws + p.ID, body: `{"name":"x"}`}, {method: "DELETE", path: bws + p.ID}} {
		r.cookie = ch.otherTeam
		if rec := ch.do(t, r); rec.Code != http.StatusNotFound {
			t.Errorf("B's path to A's profile %s: %d", r.method, rec.Code)
		}
	}

	rec := ch.do(t, req{method: "PATCH", path: ws + "/credential-profiles/" + p.ID, cookie: ch.root,
		body: `{"name":"web prod","username":"root","secret":"pass-5678"}`})
	up := decodeInto[profileJSON](t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || up.Name != "web prod" || up.Username != "root" || up.RotatedAt == nil {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}

	tests := []struct {
		name string
		r    req
		want int
	}{
		{"empty patch", req{method: "PATCH", path: ws + "/credential-profiles/" + p.ID, body: `{}`}, http.StatusBadRequest},
		{"kind is fixed", req{method: "PATCH", path: ws + "/credential-profiles/" + p.ID, body: `{"kind":"bmc"}`}, http.StatusBadRequest},
		{"unknown field", req{method: "POST", path: ws + "/credential-profiles", body: `{"name":"x","kind":"ssh","username":"a","secret":"pass-1234","extra":1}`}, http.StatusBadRequest},
		{"bad key", req{method: "POST", path: ws + "/credential-profiles", body: `{"name":"x","kind":"ssh","secretType":"private_key","username":"a","secret":"not-a-key-12345"}`}, http.StatusBadRequest},
		{"bad kind", req{method: "POST", path: ws + "/credential-profiles", body: `{"name":"x","kind":"bmc","secretType":"private_key","username":"a","secret":"pass-1234"}`}, http.StatusBadRequest},
		{"name taken", req{method: "POST", path: ws + "/credential-profiles", body: `{"name":"WEB PROD","kind":"ssh","username":"a","secret":"pass-1234"}`}, http.StatusConflict},
		{"too large", req{method: "POST", path: ws + "/credential-profiles", body: `{"name":"x","kind":"ssh","username":"a","secret":"` + strings.Repeat("a", maxCredentialBody) + `"}`}, http.StatusRequestEntityTooLarge},
		{"other workspace's profile", req{method: "DELETE", path: ws + "/credential-profiles/" + other.ID}, http.StatusNotFound},
		{"ID too long", req{method: "DELETE", path: ws + "/credential-profiles/" + strings.Repeat("a", 65)}, http.StatusNotFound},
	}
	for _, tc := range tests {
		tc.r.cookie = ch.root
		rec := ch.do(t, tc.r)
		if rec.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, rec.Code, rec.Body, tc.want)
		}
		if strings.Contains(rec.Body.String(), "not-a-key-12345") {
			t.Errorf("%s: response quotes the secret: %s", tc.name, rec.Body)
		}
	}

	if rec := ch.do(t, req{method: "DELETE", path: ws + "/credential-profiles/" + p.ID, cookie: ch.root}); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if rec := ch.do(t, req{method: "DELETE", path: ws + "/credential-profiles/" + p.ID, cookie: ch.root}); rec.Code != http.StatusNotFound {
		t.Fatalf("delete again: %d", rec.Code)
	}
}

func (ch credentialHarness) lastEvent(t *testing.T, action string) string {
	t.Helper()
	var ev string
	if err := ch.db.QueryRowContext(t.Context(), `SELECT result || ' ' || coalesce(user_id, '-') || ' ' || target || ' ' || details
		FROM audit_events WHERE action = ? ORDER BY seq DESC LIMIT 1`, action).Scan(&ev); err != nil {
		t.Fatalf("no %s event: %v", action, err)
	}
	return ev
}

// TestCredentialReveal: an admin's reveal returns the password, uncached,
// and writes credential.reveal; an operator's answers 403 and is audited;
// other workspaces get 404; a sealed vault answers 503.
func TestCredentialReveal(t *testing.T) {
	t.Parallel()
	ch := newCredentialHarness(t)
	p := ch.mkProfile(t, ch.root, ch.a.ID, `{"name":"DC1 iDRAC root","kind":"bmc","username":"root","secret":"`+bmcPassword+`"}`)
	other := ch.mkProfile(t, ch.otherTeam, ch.b.ID, `{"name":"x","kind":"bmc","username":"root","secret":"other-pass"}`)
	reveal := "/api/workspaces/" + ch.a.ID + "/credential-profiles/" + p.ID + "/reveal"

	ch.confirm(ch.root)
	ch.confirm(ch.otherTeam)
	rec := ch.do(t, req{method: "POST", path: reveal, cookie: ch.root, body: `{}`})
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("reveal: %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	if got := decodeInto[map[string]string](t, rec.Body.Bytes()); got["secret"] != bmcPassword || len(got) != 1 {
		t.Fatalf("reveal body %s", rec.Body)
	}
	if ev := ch.lastEvent(t, credential.ActionReveal); !strings.HasPrefix(ev, "success u-root ") || strings.Contains(ev, bmcPassword) {
		t.Fatalf("event %s", ev)
	}

	// Every refused attempt is its own event naming the profile.
	for i := range 2 {
		for _, tok := range []string{ch.ops, ch.viewer} {
			if rec := ch.do(t, req{method: "POST", path: reveal, cookie: tok, body: `{}`}); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), bmcPassword) {
				t.Fatalf("non-admin reveal: %d %s", rec.Code, rec.Body)
			}
			if ev := ch.lastEvent(t, credential.ActionReveal); !strings.HasPrefix(ev, "failure u-") || !strings.Contains(ev, " credential:"+p.ID+" ") ||
				!strings.Contains(ev, "permission denied") {
				t.Fatalf("denial event %d %s", i, ev)
			}
		}
	}
	var denials int
	if err := ch.db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE action = ? AND result = 'failure'`,
		credential.ActionReveal).Scan(&denials); err != nil || denials != 4 {
		t.Fatalf("denial events = %d, %v", denials, err)
	}
	for _, r := range []req{
		{method: "POST", path: reveal, cookie: ch.otherTeam, body: `{}`},
		{method: "POST", path: "/api/workspaces/" + ch.b.ID + "/credential-profiles/" + p.ID + "/reveal", cookie: ch.otherTeam, body: `{}`},
		{method: "POST", path: "/api/workspaces/" + ch.a.ID + "/credential-profiles/" + other.ID + "/reveal", cookie: ch.root, body: `{}`},
	} {
		if rec := ch.do(t, r); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d %s", r.path, rec.Code, rec.Body)
		}
	}
	if rec := ch.do(t, req{method: "GET", path: reveal, cookie: ch.root, body: `{}`}); rec.Code == http.StatusOK {
		t.Errorf("GET reveal: %d", rec.Code)
	}

	// A secret moved from another profile cannot be read (T8).
	q := ch.mkProfile(t, ch.root, ch.a.ID, `{"name":"q","kind":"bmc","username":"root","secret":"q-pass-1234"}`)
	var qRef string
	if err := ch.db.QueryRowContext(t.Context(), `SELECT secret_ref FROM credential_profiles WHERE id = ?`, q.ID).Scan(&qRef); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []struct {
		ref any
		id  string
	}{{nil, q.ID}, {nil, p.ID}, {qRef, p.ID}} {
		if _, err := ch.db.ExecContext(t.Context(), `UPDATE credential_profiles SET secret_ref = ? WHERE id = ?`, stmt.ref, stmt.id); err != nil {
			t.Fatal(err)
		}
	}
	if rec := ch.do(t, req{method: "POST", path: reveal, cookie: ch.root, body: `{}`}); rec.Code != http.StatusConflict ||
		strings.Contains(rec.Body.String(), "q-pass") {
		t.Fatalf("moved secret: %d %s", rec.Code, rec.Body)
	}

	ch.vault.Seal()
	if rec := ch.do(t, req{method: "POST", path: reveal, cookie: ch.root, body: `{}`}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("sealed reveal: %d %s", rec.Code, rec.Body)
	}
	if ev := ch.lastEvent(t, credential.ActionReveal); !strings.HasPrefix(ev, "failure u-root ") || !strings.Contains(ev, "vault is sealed") {
		t.Fatalf("sealed event %s", ev)
	}
	// Authorization comes before the vault: a non-admin learns nothing.
	if rec := ch.do(t, req{method: "POST", path: reveal, cookie: ch.ops, body: `{}`}); rec.Code != http.StatusForbidden {
		t.Fatalf("sealed operator reveal: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(ch.logs.String(), bmcPassword) || strings.Contains(ch.logs.String(), "q-pass") {
		t.Fatalf("server log has a secret: %s", ch.logs)
	}
}

// TestCredentialUsageAndSettingsNames: resolved settings name their
// profiles, null for a missing one; usage lists where a profile is set.
func TestCredentialUsageAndSettingsNames(t *testing.T) {
	t.Parallel()
	ch := newCredentialHarness(t)
	ws := "/api/workspaces/" + ch.a.ID
	p := ch.mkProfile(t, ch.root, ch.a.ID, `{"name":"DC1 iDRAC root","kind":"bmc","username":"root","secret":"`+bmcPassword+`"}`)
	f := ch.mkFolder(t, ch.a.ID, `{"name":"DC1"}`)
	if rec := ch.do(t, req{method: "PUT", path: ws + "/folders/" + f.ID + "/settings", cookie: ch.root,
		body: `{"bmc_credential_profile":"` + p.ID + `"}`}); rec.Code != http.StatusOK {
		t.Fatalf("set folder settings: %d %s", rec.Code, rec.Body)
	}
	h := ch.mkHost(t, ch.a.ID, `{"name":"db-01","folderId":"`+f.ID+`"}`)

	type resolved struct {
		Resolved map[string]struct {
			Value  *string `json:"value"`
			Source string  `json:"source"`
			Name   *string `json:"name"`
		} `json:"resolved"`
	}
	for _, path := range []string{ws + "/folders/" + f.ID + "/settings", ws + "/hosts/" + h.ID + "/settings"} {
		rec := ch.do(t, req{method: "GET", path: path, cookie: ch.viewer})
		got := decodeInto[resolved](t, rec.Body.Bytes())
		bmc, ssh := got.Resolved["bmc_credential_profile"], got.Resolved["ssh_credential_profile"]
		if rec.Code != http.StatusOK || bmc.Name == nil || *bmc.Name != "DC1 iDRAC root" || *bmc.Value != p.ID ||
			ssh.Name != nil || !strings.Contains(rec.Body.String(), `"name":null`) {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
	}

	rec := ch.do(t, req{method: "GET", path: ws + "/credential-profiles/" + p.ID + "/usage", cookie: ch.viewer})
	type item struct{ ID, Name string }
	u := decodeInto[struct {
		Folders     []item `json:"folders"`
		Hosts       []item `json:"hosts"`
		FolderTotal int    `json:"folderTotal"`
		HostTotal   int    `json:"hostTotal"`
	}](t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || u.FolderTotal != 1 || len(u.Folders) != 1 || u.Folders[0] != (item{f.ID, "DC1"}) ||
		u.HostTotal != 0 || u.Hosts == nil {
		t.Fatalf("usage: %d %s", rec.Code, rec.Body)
	}
	for _, r := range []req{
		{path: ws + "/credential-profiles/" + p.ID + "/usage", cookie: ch.otherTeam},
		{path: "/api/workspaces/" + ch.b.ID + "/credential-profiles/" + p.ID + "/usage", cookie: ch.otherTeam},
	} {
		r.method = "GET"
		if rec := ch.do(t, r); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", r.path, rec.Code)
		}
	}

	// A profile that is gone names null rather than failing the read.
	if _, err := ch.db.ExecContext(t.Context(), `DELETE FROM credential_profiles WHERE id = ?`, p.ID); err != nil {
		t.Fatal(err)
	}
	rec = ch.do(t, req{method: "GET", path: ws + "/hosts/" + h.ID + "/settings", cookie: ch.viewer})
	if got := decodeInto[resolved](t, rec.Body.Bytes()); rec.Code != http.StatusOK || got.Resolved["bmc_credential_profile"].Name != nil {
		t.Fatalf("missing profile: %d %s", rec.Code, rec.Body)
	}
}

// TestProfileAssignmentAcceptance (T45): an operator setting or clearing a
// folder's BMC profile, or moving a host or folder so that it resolves
// another profile, gets 403 with a failure event; an admin can do all of
// it, and an operator's move between folders with the same profile works.
func TestProfileAssignmentAcceptance(t *testing.T) {
	t.Parallel()
	ch := newCredentialHarness(t)
	ws := "/api/workspaces/" + ch.a.ID
	x := ch.mkProfile(t, ch.root, ch.a.ID, `{"name":"X","kind":"bmc","username":"root","secret":"x-pass"}`)
	y := ch.mkProfile(t, ch.root, ch.a.ID, `{"name":"Y","kind":"bmc","username":"root","secret":"y-pass"}`)
	fx1, fx2 := ch.mkFolder(t, ch.a.ID, `{"name":"X1"}`), ch.mkFolder(t, ch.a.ID, `{"name":"X2"}`)
	fy := ch.mkFolder(t, ch.a.ID, `{"name":"Y"}`)
	settings := func(f string) string { return ws + "/folders/" + f + "/settings" }
	setX, setY := `{"bmc_credential_profile":"`+x.ID+`"}`, `{"bmc_credential_profile":"`+y.ID+`"}`

	refused := func(name, method, path, body, action string) {
		t.Helper()
		rec := ch.do(t, req{method: method, path: path, cookie: ch.ops, body: body})
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Only workspace admins") {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
		if ev := ch.lastEvent(t, action); !strings.HasPrefix(ev, "failure u-ops ") ||
			!strings.Contains(ev, `"profile_keys":["bmc_credential_profile"]`) {
			t.Fatalf("%s event %s", name, ev)
		}
	}
	ok := func(name, cookie, method, path, body string) {
		t.Helper()
		if rec := ch.do(t, req{method: method, path: path, cookie: cookie, body: body}); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}

	refused("operator sets", "PUT", settings(fx1.ID), setX, "folder.settings")
	ok("admin sets X1", ch.root, "PUT", settings(fx1.ID), setX)
	ok("admin sets X2", ch.root, "PUT", settings(fx2.ID), setX)
	ok("admin sets Y", ch.root, "PUT", settings(fy.ID), setY)
	refused("operator clears", "PUT", settings(fx1.ID), `{}`, "folder.settings")
	ok("operator changes another setting", ch.ops, "PUT", settings(fx1.ID), `{"bmc_credential_profile":"`+x.ID+`","environment":"lab"}`)

	h := ch.mkHost(t, ch.a.ID, `{"name":"db-01","folderId":"`+fx1.ID+`"}`)
	move := ws + "/hosts/" + h.ID + "/move"
	ok("operator moves host, same profile", ch.ops, "POST", move, `{"folderId":"`+fx2.ID+`"}`)
	refused("operator moves host", "POST", move, `{"folderId":"`+fy.ID+`"}`, "host.move")
	ok("admin moves host", ch.root, "POST", move, `{"folderId":"`+fy.ID+`"}`)

	sub := ch.mkFolder(t, ch.a.ID, `{"name":"Sub","parentId":"`+fx1.ID+`"}`)
	ch.mkHost(t, ch.a.ID, `{"name":"db-02","folderId":"`+sub.ID+`"}`)
	moveSub := ws + "/folders/" + sub.ID + "/move"
	ok("operator moves folder, same profile", ch.ops, "POST", moveSub, `{"parentId":"`+fx2.ID+`"}`)
	refused("operator moves folder", "POST", moveSub, `{"parentId":"`+fy.ID+`"}`, "folder.move")
	ok("admin moves folder", ch.root, "POST", moveSub, `{"parentId":"`+fy.ID+`"}`)
}
