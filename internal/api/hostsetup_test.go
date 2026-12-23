package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/id"
)

// createdJSON is the answer to a host created with its setup.
type createdJSON struct {
	hostJSON
	Endpoints []endpointJSON `json:"endpoints"`
	Tags      []string       `json:"tags"`
}

func (oh orgHarness) mkProfileRow(t *testing.T, ws, kind string) string {
	t.Helper()
	p := id.New()
	if _, err := oh.db.ExecContext(t.Context(), `INSERT INTO credential_profiles (id, workspace_id, name, kind)
		VALUES (?, ?, ?, ?)`, p, ws, "profile "+p, kind); err != nil {
		t.Fatal(err)
	}
	return p
}

func (oh orgHarness) hostCount(t *testing.T, ws string) int {
	t.Helper()
	var n int
	if err := oh.db.QueryRowContext(t.Context(), `SELECT count(*) FROM hosts WHERE workspace_id = ?`, ws).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestCreateHostWithSetup (U1): POST /hosts with endpoints, tags and
// settings creates them all; a refused part creates nothing and names the
// part; an operator naming a profile is refused (T45), never stripped.
func TestCreateHostWithSetup(t *testing.T) {
	t.Parallel()
	oh := newInventoryHarness(t)
	ws := "/api/workspaces/" + oh.a.ID
	f := oh.mkFolder(t, oh.a.ID, `{"name":"Frankfurt"}`)

	rec := oh.do(t, req{method: "POST", path: ws + "/hosts", cookie: oh.ops, body: `{"name":"web-01","folderId":"` + f.ID +
		`","endpoints":[{"kind":"ssh","address":"10.0.0.5"},{"kind":"bmc","address":"10.0.1.5","driver":"idrac"}],` +
		`"tags":["role:web"],"settings":{"ssh_user":"root","terminal_font_size":18}}`})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	got := decodeInto[createdJSON](t, rec.Body.Bytes())
	if got.Name != "web-01" || len(got.Endpoints) != 2 || got.Endpoints[0].Port != 22 || len(got.Tags) != 1 {
		t.Fatalf("created %s", rec.Body)
	}
	rec = oh.do(t, req{method: "GET", path: ws + "/hosts/" + got.ID + "/settings", cookie: oh.viewer})
	var s struct {
		Settings map[string]any          `json:"settings"`
		Resolved map[string]resolvedJSON `json:"resolved"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if s.Settings["ssh_user"] != "root" || s.Resolved["terminal_font_size"].Value != float64(18) ||
		s.Resolved["terminal_font_size"].Source != "host" {
		t.Fatalf("settings %s", rec.Body)
	}

	before := oh.hostCount(t, oh.a.ID)
	ssh := oh.mkProfileRow(t, oh.a.ID, "ssh")
	for _, tc := range []struct {
		name, body string
		code       int
		part       string
	}{
		{"bad address", `{"name":"x","endpoints":[{"kind":"ssh","address":"10.0.0.6"},{"kind":"ssh","address":"127.0.0.1"}]}`,
			http.StatusBadRequest, "endpoints[1]"},
		{"bad font size", `{"name":"x","settings":{"terminal_font_size":64}}`, http.StatusBadRequest, "settings"},
		{"bad tag", `{"name":"x","tags":["x"]}`, http.StatusBadRequest, "tags"},
		{"operator names a profile", `{"name":"x","endpoints":[{"kind":"ssh","address":"10.0.0.6"}],` +
			`"settings":{"ssh_credential_profile":"` + ssh + `"}}`, http.StatusForbidden, "settings"},
		{"unknown settings key", `{"name":"x","settings":{"color":"red"}}`, http.StatusBadRequest, ""},
		{"unknown endpoint key", `{"name":"x","endpoints":[{"kind":"ssh","address":"10.0.0.6","user":"root"}]}`,
			http.StatusBadRequest, ""},
		{"name taken", `{"name":"WEB-01","tags":[]}`, http.StatusConflict, ""},
	} {
		rec := oh.do(t, req{method: "POST", path: ws + "/hosts", cookie: oh.ops, body: tc.body})
		if rec.Code != tc.code {
			t.Errorf("%s: %d %s", tc.name, rec.Code, rec.Body)
			continue
		}
		e := decodeInto[map[string]string](t, rec.Body.Bytes())
		if e["part"] != tc.part {
			t.Errorf("%s: part %q in %s", tc.name, e["part"], rec.Body)
		}
		if tc.part == "endpoints[1]" && !strings.HasPrefix(e["error"], "Endpoint 2: ") {
			t.Errorf("%s: %s", tc.name, rec.Body)
		}
		if tc.code == http.StatusForbidden && !strings.Contains(e["error"], msgProfileAssignment) {
			t.Errorf("%s: %s", tc.name, rec.Body)
		}
	}
	if n := oh.hostCount(t, oh.a.ID); n != before {
		t.Fatalf("refused creates left hosts: %d, want %d", n, before)
	}
	var keys string
	if err := oh.db.QueryRowContext(t.Context(), `SELECT json_extract(details, '$.profile_keys') FROM audit_events
		WHERE action = 'host.create' AND result = 'failure' AND user_id = 'u-ops'
		AND json_extract(details, '$.profile_keys') IS NOT NULL`).Scan(&keys); err != nil || keys != `["ssh_credential_profile"]` {
		t.Fatalf("profile refusal event: %q %v", keys, err)
	}

	// Too large a body is refused before the service.
	rec = oh.do(t, req{method: "POST", path: ws + "/hosts", cookie: oh.ops,
		body: `{"name":"x","notes":"` + strings.Repeat("a", maxCreateHostLoginBytes) + `"}`})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize: %d", rec.Code)
	}
	// An operator naming another workspace's profile gets the T45 refusal, not a lookup answer.
	other := oh.mkProfileRow(t, oh.b.ID, "ssh")
	rec = oh.do(t, req{method: "POST", path: ws + "/hosts", cookie: oh.ops,
		body: `{"name":"x","settings":{"ssh_credential_profile":"` + other + `"}}`})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("operator, foreign profile: %d %s", rec.Code, rec.Body)
	}

	// A workspace admin may name profiles.
	bssh := oh.mkProfileRow(t, oh.b.ID, "ssh")
	rec = oh.do(t, req{method: "POST", path: "/api/workspaces/" + oh.b.ID + "/hosts", cookie: oh.otherTeam,
		body: `{"name":"x","settings":{"ssh_credential_profile":"` + bssh + `"}}`})
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin create: %d %s", rec.Code, rec.Body)
	}
	// Another workspace's profile is unknown here.
	rec = oh.do(t, req{method: "POST", path: "/api/workspaces/" + oh.b.ID + "/hosts", cookie: oh.otherTeam,
		body: `{"name":"y","settings":{"ssh_credential_profile":"` + ssh + `"}}`})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("foreign profile: %d %s", rec.Code, rec.Body)
	}
	// A viewer cannot create at all.
	rec = oh.do(t, req{method: "POST", path: ws + "/hosts", cookie: oh.viewer, body: `{"name":"v","endpoints":[]}`})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: %d %s", rec.Code, rec.Body)
	}
}
