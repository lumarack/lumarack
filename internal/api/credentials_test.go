package api

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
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
	var v *vault.Service
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, _ *rbac.Service) {
		v = vault.New(db.DB)
		if err := v.Initialize(t.Context(), vault.InitOptions{Key: bytes.Repeat([]byte{9}, 32)}); err != nil {
			t.Fatal(err)
		}
		cfg.Credentials = credential.New(db.DB, log, v)
	})
	if err := rbac.New(oh.db.DB, audit.New(oh.db.DB)).SetMembership(t.Context(), "u-root", "u-root", oh.a.ID, rbac.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	return credentialHarness{orgHarness: oh, vault: v}
}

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
	if rec := ch.do(t, req{method: "PUT", path: settings, cookie: ch.ops, body: `{"ssh_credential_profile":"` + p.ID + `"}`}); rec.Code != http.StatusBadRequest {
		t.Fatalf("BMC profile as SSH profile: %d %s", rec.Code, rec.Body)
	}
	if rec := ch.do(t, req{method: "PUT", path: settings, cookie: ch.ops, body: `{"bmc_credential_profile":"` + p.ID + `"}`}); rec.Code != http.StatusOK {
		t.Fatalf("BMC profile: %d %s", rec.Code, rec.Body)
	}
	if rec := ch.do(t, req{method: "DELETE", path: ws + "/credential-profiles/" + p.ID, cookie: ch.root}); rec.Code != http.StatusConflict {
		t.Fatalf("delete in use: %d %s", rec.Code, rec.Body)
	}

	if rec := ch.do(t, req{method: "PUT", path: settings, cookie: ch.ops, body: `{}`}); rec.Code != http.StatusOK {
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
