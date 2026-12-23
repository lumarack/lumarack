package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

type settingsResponse struct {
	Settings map[string]any          `json:"settings"`
	Resolved map[string]resolvedJSON `json:"resolved"`
}

// TestFolderSettingsInherit is the acceptance check: "Frankfurt / DC1 /
// Rack A12" shows environment prod from Frankfurt when only the root sets
// it.
func TestFolderSettingsInherit(t *testing.T) {
	t.Parallel()
	oh := newOrgHarness(t)
	base := "/api/workspaces/" + oh.a.ID + "/folders/"
	fra := oh.mkFolder(t, oh.a.ID, `{"name":"Frankfurt"}`)
	dc1 := oh.mkFolder(t, oh.a.ID, `{"name":"DC1","parentId":"`+fra.ID+`"}`)
	rack := oh.mkFolder(t, oh.a.ID, `{"name":"Rack A12","parentId":"`+dc1.ID+`"}`)

	rec := oh.do(t, req{method: "PUT", path: base + fra.ID + "/settings", cookie: oh.ops, body: `{"environment":"prod"}`})
	if rec.Code != http.StatusOK {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}
	rec = oh.do(t, req{method: "GET", path: base + rack.ID + "/settings", cookie: oh.viewer})
	if rec.Code != http.StatusOK {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	got := decodeInto[settingsResponse](t, rec.Body.Bytes())
	env := got.Resolved["environment"]
	if len(got.Settings) != 0 || env.Value != "prod" || env.Source != "folder" || env.FolderID != fra.ID ||
		!slices.Equal(env.Path, []string{"Frankfurt"}) {
		t.Fatalf("response %s", rec.Body)
	}
	if port := got.Resolved["ssh_port"]; port.Value != nil || port.Source != "default" || len(got.Resolved) != 10 {
		t.Fatalf("unset setting: %s", rec.Body)
	}
}

func TestFolderSettingsRequests(t *testing.T) {
	t.Parallel()
	oh := newOrgHarness(t)
	f := oh.mkFolder(t, oh.a.ID, `{"name":"F"}`)
	path := "/api/workspaces/" + oh.a.ID + "/folders/" + f.ID + "/settings"
	for body, want := range map[string]int{
		`{"ssh_port":22,"ssh_user":"root","default_tags":["role:db"]}`: http.StatusOK,
		`{}`:                           http.StatusOK,
		`{"colour":"red"}`:             http.StatusBadRequest,
		`{"environment":"dev"}`:        http.StatusBadRequest,
		`{"ssh_port":"22"}`:            http.StatusBadRequest,
		`{"jump_host":"` + f.ID + `"}`: http.StatusBadRequest, // a folder, not a host
		`[]`:                           http.StatusBadRequest,
		`{"default_tags":["a:` + strings.Repeat("x", 9000) + `"]}`: http.StatusRequestEntityTooLarge,
	} {
		if rec := oh.do(t, req{method: "PUT", path: path, cookie: oh.ops, body: body}); rec.Code != want {
			t.Errorf("put %.40s: %d %s, want %d", body, rec.Code, rec.Body, want)
		}
	}
	rec := oh.do(t, req{method: "PUT", path: path, cookie: oh.ops, body: `{"environment":"dev"}`})
	if !strings.Contains(rec.Body.String(), "environment") {
		t.Errorf("refusal names no key: %s", rec.Body)
	}
	if rec := oh.do(t, req{method: "PUT", path: path, cookie: oh.viewer, body: `{}`}); rec.Code != http.StatusForbidden {
		t.Errorf("viewer put: %d", rec.Code)
	}
	var n int
	if err := oh.db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE action = 'folder.settings'
		AND user_id = 'u-ops' AND workspace_id = ? AND target = ?`, oh.a.ID, "folder:"+f.ID).Scan(&n); err != nil || n < 4 {
		t.Fatalf("folder.settings events: %d %v", n, err)
	}
}

// TestFolderSettingsAreWorkspaceScoped (T12): A's folder settings are not
// reachable by B's admin, by an instance admin without membership, or
// through B's path.
func TestFolderSettingsAreWorkspaceScoped(t *testing.T) {
	t.Parallel()
	oh := newOrgHarness(t)
	fa := oh.mkFolder(t, oh.a.ID, `{"name":"in A"}`)
	for _, method := range []string{"GET", "PUT"} {
		for name, tc := range map[string]struct{ ws, tok string }{
			"other workspace's admin": {oh.a.ID, oh.otherTeam},
			"instance admin":          {oh.a.ID, oh.root},
			"A's folder under B":      {oh.b.ID, oh.otherTeam},
		} {
			rec := oh.do(t, req{method: method, path: "/api/workspaces/" + tc.ws + "/folders/" + fa.ID + "/settings",
				cookie: tc.tok, body: `{"environment":"lab"}`})
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s as %s: %d %s", method, name, rec.Code, rec.Body)
			}
		}
	}
	_, r, err := oh.org.FolderSettings(t.Context(), oh.a.ID, fa.ID)
	if err != nil || r.Environment.Value != nil {
		t.Fatalf("A's settings changed: %+v %v", r.Environment, err)
	}
}
