package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
)

// TestScopedReadAnswers (T10.1b1): a folder-scoped member's answers carry
// the values inherited from folders above their grants but not those
// folders, never a jump host they may not view, never a smart folder's
// definition, and the tree's ancestors by name only. A workspace member's
// answers are unchanged.
func TestScopedReadAnswers(t *testing.T) {
	t.Parallel()
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		cfg.Users, cfg.Members = auth.New(db.DB, nil, log), authz
		cfg.Inventory = inventory.New(db.DB, log, authz)
	})
	ctx := t.Context()
	a := oh.a.ID
	// R (environment prod, jump host J) > FA (granted) holds H and K; J is
	// in FB, hidden; K's own jump host is H, which the member sees.
	for _, q := range []string{
		`INSERT INTO users (id, username) VALUES ('u-scoped', 'scoped')`,
		`INSERT INTO folders (id, workspace_id, name, settings) VALUES ('f-r', '` + a + `', 'R', '{"environment":"prod","jump_host":"01900000-0000-7000-8000-00000000000a"}')`,
		`INSERT INTO folders (id, workspace_id, parent_id, name) VALUES ('f-a', '` + a + `', 'f-r', 'FA')`,
		`INSERT INTO folders (id, workspace_id, name) VALUES ('f-b', '` + a + `', 'FB')`,
		`INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES ('01900000-0000-7000-8000-00000000000a', '` + a + `', 'f-b', 'jump')`,
		`INSERT INTO hosts (id, workspace_id, folder_id, name, setting_overrides) VALUES ('01900000-0000-7000-8000-00000000000b', '` + a + `', 'f-a', 'hh', '{"jump_host":"01900000-0000-7000-8000-00000000000a"}')`,
		`INSERT INTO hosts (id, workspace_id, folder_id, name, setting_overrides) VALUES ('h-k', '` + a + `', 'f-a', 'hk', '{"jump_host":"01900000-0000-7000-8000-00000000000b"}')`,
		`INSERT INTO endpoints (id, host_id, kind, address, port) VALUES ('e-jump', '01900000-0000-7000-8000-00000000000a', 'ssh', 'hidden-folder.example', 22)`,
		`INSERT INTO endpoints (id, host_id, kind, address, port) VALUES ('e-k', 'h-k', 'ssh', 'seen.example', 22)`,
		`INSERT INTO hosts (id, workspace_id, name) VALUES ('h-other', '` + oh.b.ID + `', 'other')`,
		`INSERT INTO endpoints (id, host_id, kind, address, port) VALUES ('e-other', 'h-other', 'ssh', 'other-workspace.example', 22)`,
		`INSERT INTO smart_folders (id, workspace_id, name, filter) VALUES ('s-1', '` + a + `', 'Prod', '{"field":"environment","op":"eq","value":"prod"}')`,
	} {
		if _, err := oh.db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	oh.setScoped(t, a, true)
	scoped, _ := oh.auth.newSession("scoped", false)
	get := func(cookie, path string, out any) int {
		t.Helper()
		rec := oh.do(t, req{method: http.MethodGet, path: "/api/workspaces/" + a + path, cookie: cookie})
		if rec.Code == http.StatusOK && out != nil {
			if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
		}
		return rec.Code
	}

	type settingsAnswer struct {
		Settings map[string]any          `json:"settings"`
		Resolved map[string]resolvedJSON `json:"resolved"`
		Hidden   []string                `json:"hidden"`
	}
	var st settingsAnswer
	if c := get(scoped, "/hosts/01900000-0000-7000-8000-00000000000b/settings", &st); c != http.StatusOK {
		t.Fatalf("host settings: %d %s", c, oh.logs)
	}
	env := st.Resolved["environment"]
	if env.Value != "prod" || env.Source != "folder" || !env.SourceHidden || env.FolderID != "" || env.Path != nil {
		t.Errorf("inherited environment: %+v", env)
	}
	jump := st.Resolved["jump_host"]
	if jump.Value != nil || !jump.ValueHidden || jump.Source != "host" {
		t.Errorf("hidden jump host: %+v", jump)
	}
	if _, ok := st.Settings["jump_host"]; ok || strings.Join(st.Hidden, ",") != "jump_host" {
		t.Errorf("own settings: %+v, hidden %v", st.Settings, st.Hidden)
	}
	// A jump host the member sees is shown.
	st = settingsAnswer{}
	if c := get(scoped, "/hosts/h-k/settings", &st); c != http.StatusOK {
		t.Fatalf("host settings: %d", c)
	}
	if jump := st.Resolved["jump_host"]; jump.Value != "01900000-0000-7000-8000-00000000000b" || jump.ValueHidden || st.Settings["jump_host"] != "01900000-0000-7000-8000-00000000000b" || st.Hidden != nil {
		t.Errorf("visible jump host: %+v, %+v", jump, st)
	}
	// Folder settings of the granted folder: R is a parent folder.
	st = settingsAnswer{}
	if c := get(scoped, "/folders/f-a/settings", &st); c != http.StatusOK {
		t.Fatalf("folder settings: %d", c)
	}
	if env := st.Resolved["environment"]; !env.SourceHidden || env.FolderID != "" {
		t.Errorf("folder settings environment: %+v", env)
	}
	if jump := st.Resolved["jump_host"]; jump.Value != nil || !jump.ValueHidden || !jump.SourceHidden {
		t.Errorf("folder settings jump host: %+v", jump)
	}
	// The ancestor and the hidden folder are not readable.
	for _, path := range []string{"/folders/f-r/settings", "/folders/f-b/settings", "/hosts/01900000-0000-7000-8000-00000000000a", "/hosts/01900000-0000-7000-8000-00000000000a/settings", "/hosts/01900000-0000-7000-8000-00000000000a/endpoints"} {
		if c := get(scoped, path, nil); c != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", path, c)
		}
	}

	// The host detail and the list carry the hidden source too.
	var detail struct {
		Host hostJSON `json:"host"`
	}
	if c := get(scoped, "/hosts/01900000-0000-7000-8000-00000000000b", &detail); c != http.StatusOK {
		t.Fatalf("host: %d", c)
	}
	if e := detail.Host.Environment; e == nil || e.Value != "prod" || !e.SourceHidden || e.FolderID != "" {
		t.Errorf("host environment: %+v", e)
	}
	var list struct {
		Hosts []hostJSON `json:"hosts"`
	}
	if c := get(scoped, "/hosts", &list); c != http.StatusOK || len(list.Hosts) != 2 {
		t.Fatalf("hosts: %d %+v", c, list)
	}
	for _, h := range list.Hosts {
		if h.Environment == nil || !h.Environment.SourceHidden || h.Environment.FolderID != "" {
			t.Errorf("listed %s environment: %+v", h.Name, h.Environment)
		}
	}

	// Smart folders: names, never definitions; their hosts, visible only.
	var smart struct {
		SmartFolders []struct {
			Name         string          `json:"name"`
			Filter       json.RawMessage `json:"filter"`
			FilterHidden bool            `json:"filterHidden"`
		} `json:"smartFolders"`
	}
	if c := get(scoped, "/smart-folders", &smart); c != http.StatusOK || len(smart.SmartFolders) != 1 ||
		smart.SmartFolders[0].Name != "Prod" || string(smart.SmartFolders[0].Filter) != "null" || !smart.SmartFolders[0].FilterHidden {
		t.Errorf("smart folders: %d %+v", c, smart)
	}
	list.Hosts = nil
	if c := get(scoped, "/smart-folders/s-1/hosts", &list); c != http.StatusOK || len(list.Hosts) != 2 {
		t.Errorf("smart folder hosts: %d %+v", c, list)
	}

	// Listed endpoints: the member's own hosts' only.
	for _, c := range []req{
		{method: http.MethodGet, path: "/hosts"},
		{method: http.MethodPost, path: "/hosts/filter", body: `{"filter":{"field":"environment","op":"eq","value":"prod"}}`},
		{method: http.MethodGet, path: "/smart-folders/s-1/hosts"},
	} {
		c.path, c.cookie = "/api/workspaces/"+a+c.path, scoped
		rec := oh.do(t, c)
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.Contains(body, "seen.example") ||
			strings.Contains(body, "hidden-folder.example") || strings.Contains(body, "other-workspace.example") {
			t.Errorf("%s: %d %s", c.path, rec.Code, body)
		}
	}

	// The tree: R by name only, FB absent.
	var tree struct {
		Folders []folderJSON `json:"folders"`
	}
	if c := get(scoped, "/folders", &tree); c != http.StatusOK || len(tree.Folders) != 2 {
		t.Fatalf("folders: %d %+v", c, tree)
	}
	for _, f := range tree.Folders {
		if (f.ID == "f-r") != f.AncestorOnly || f.ID == "f-b" {
			t.Errorf("folder %+v", f)
		}
	}

	// An ancestor-only folder lists no hosts, as a missing one does.
	list.Hosts = nil
	if c := get(scoped, "/hosts?folder=f-r", &list); c != http.StatusOK || len(list.Hosts) != 0 {
		t.Errorf("hosts in the ancestor: %d %+v", c, list)
	}

	// A scoped base viewer sees everything unredacted, but never a smart
	// folder's definition.
	authz := rbac.New(oh.db.DB, audit.New(oh.db.DB))
	if err := authz.SetScopedMembership(ctx, "u-root", "u-scoped", a, rbac.RoleViewer); err != nil {
		t.Fatal(err)
	}
	st = settingsAnswer{}
	if c := get(scoped, "/hosts/01900000-0000-7000-8000-00000000000b/settings", &st); c != http.StatusOK {
		t.Fatalf("base viewer host settings: %d", c)
	}
	if env, jump := st.Resolved["environment"], st.Resolved["jump_host"]; env.SourceHidden || env.FolderID != "f-r" ||
		jump.ValueHidden || st.Hidden != nil {
		t.Errorf("base viewer settings: %+v", st)
	}
	rec := oh.do(t, req{method: http.MethodGet, path: "/api/workspaces/" + a + "/smart-folders", cookie: scoped})
	if strings.Contains(rec.Body.String(), `"op"`) || !strings.Contains(rec.Body.String(), `"filterHidden":true`) {
		t.Errorf("base viewer smart folders: %s", rec.Body)
	}
	rec = oh.do(t, req{method: http.MethodGet, path: "/api/workspaces/" + a + "/folders", cookie: scoped})
	if strings.Contains(rec.Body.String(), "ancestorOnly") || !strings.Contains(rec.Body.String(), "FB") {
		t.Errorf("base viewer folders: %s", rec.Body)
	}

	// A workspace viewer's answers are unchanged.
	st = settingsAnswer{}
	if c := get(oh.viewer, "/hosts/01900000-0000-7000-8000-00000000000b/settings", &st); c != http.StatusOK {
		t.Fatalf("viewer host settings: %d", c)
	}
	if env := st.Resolved["environment"]; env.SourceHidden || env.FolderID != "f-r" {
		t.Errorf("viewer environment: %+v", env)
	}
	if jump := st.Resolved["jump_host"]; jump.Value != "01900000-0000-7000-8000-00000000000a" || jump.ValueHidden || st.Hidden != nil {
		t.Errorf("viewer jump host: %+v", jump)
	}
	rec = oh.do(t, req{method: http.MethodGet, path: "/api/workspaces/" + a + "/smart-folders", cookie: oh.viewer})
	if !strings.Contains(rec.Body.String(), `"op":"eq"`) || strings.Contains(rec.Body.String(), "filterHidden") {
		t.Errorf("viewer smart folders: %s", rec.Body)
	}
	rec = oh.do(t, req{method: http.MethodGet, path: "/api/workspaces/" + a + "/folders", cookie: oh.viewer})
	if strings.Contains(rec.Body.String(), "ancestorOnly") || !strings.Contains(rec.Body.String(), "FB") {
		t.Errorf("viewer folders: %s", rec.Body)
	}
}
