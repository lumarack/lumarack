package api

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
)

// TestScopedWriteAnswers (T10.1b1b): a folder-scoped operator writes inside
// their grant; creates and moves naming a hidden folder, and settings
// naming a hidden jump host, answer exactly as a missing one; the top
// level is refused; and the answers to their writes are redacted as their
// reads are.
var uuidShape = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

func TestScopedWriteAnswers(t *testing.T) {
	t.Parallel()
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		cfg.Users, cfg.Members = auth.New(db.DB, nil, log), authz
		cfg.Inventory = inventory.New(db.DB, log, authz)
	})
	ctx := t.Context()
	a := oh.a.ID
	const jump, host, gone = "01900000-0000-7000-8000-00000000000a", "01900000-0000-7000-8000-00000000000b",
		"01900000-0000-7000-8000-0000000000ff"
	// R (environment prod, jump host J) > FA (granted) holds H, whose own
	// jump host is J; J is in FB, hidden.
	for _, q := range []string{
		`INSERT INTO users (id, username) VALUES ('u-scoped', 'scoped')`,
		`INSERT INTO folders (id, workspace_id, name, settings) VALUES ('f-r', '` + a + `', 'R', '{"environment":"prod","jump_host":"` + jump + `"}')`,
		`INSERT INTO folders (id, workspace_id, parent_id, name) VALUES ('f-a', '` + a + `', 'f-r', 'FA')`,
		`INSERT INTO folders (id, workspace_id, name) VALUES ('f-b', '` + a + `', 'FB')`,
		`INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES ('` + jump + `', '` + a + `', 'f-b', 'jump')`,
		`INSERT INTO hosts (id, workspace_id, folder_id, name, setting_overrides) VALUES ('` + host + `', '` + a + `', 'f-a', 'hh', '{"jump_host":"` + jump + `"}')`,
	} {
		if _, err := oh.db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	oh.setScoped(t, a, true)
	scoped, _ := oh.auth.newSession("scoped", false)
	do := func(method, path, body string) (int, string) {
		t.Helper()
		rec := oh.do(t, req{method: method, path: "/api/workspaces/" + a + path, cookie: scoped, body: body})
		return rec.Code, rec.Body.String()
	}
	// Nothing above or beside the grant is in a write's answer, but for
	// the ancestors' names, which the member's tree shows.
	noLeak := func(name, body string) {
		t.Helper()
		// Random UUID IDs can contain "f-b" by chance; hidden test IDs never look like UUIDs.
		body = uuidShape.ReplaceAllString(body, "")
		for _, hidden := range []string{jump, "f-r", "f-b", "FB"} {
			if strings.Contains(body, hidden) {
				t.Errorf("%s answers %q: %s", name, hidden, body)
			}
		}
	}

	for _, tc := range []struct {
		name, method, path, body string
		want                     int
	}{
		{"create a host in the grant", "POST", "/hosts", `{"name":"n1","folderId":"f-a"}`, http.StatusCreated},
		{"create a host with its setup in the grant", "POST", "/hosts", `{"name":"n2","folderId":"f-a","tags":["k:v"]}`, http.StatusCreated},
		{"create a host outside any folder", "POST", "/hosts", `{"name":"n3"}`, http.StatusForbidden},
		{"create a folder in the grant", "POST", "/folders", `{"name":"sub","parentId":"f-a"}`, http.StatusCreated},
		{"create a top-level folder", "POST", "/folders", `{"name":"top"}`, http.StatusForbidden},
		{"rename a granted host", "PATCH", "/hosts/" + host, `{"name":"renamed"}`, http.StatusOK},
		{"move a host to the top level", "POST", "/hosts/" + host + "/move", `{"folderId":null}`, http.StatusForbidden},
		{"move the granted folder out of its parent", "POST", "/folders/f-a/move", `{"parentId":null}`, http.StatusForbidden},
		{"delete the granted folder from its parent", "DELETE", "/folders/f-a", "", http.StatusForbidden},
	} {
		code, body := do(tc.method, tc.path, tc.body)
		if code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, code, body, tc.want)
		}
		noLeak(tc.name, body)
	}

	// A hidden folder or jump host answers exactly as a missing one.
	for _, tc := range []struct{ name, method, path, hidden, missing string }{
		{"create a host", "POST", "/hosts", `{"name":"x","folderId":"f-b"}`, `{"name":"x","folderId":"f-none"}`},
		{"create a folder", "POST", "/folders", `{"name":"x","parentId":"f-b"}`, `{"name":"x","parentId":"f-none"}`},
		{"move a host", "POST", "/hosts/" + host + "/move", `{"folderId":"f-b"}`, `{"folderId":"f-none"}`},
		{"choose a jump host", "PUT", "/hosts/" + host + "/settings", `{"jump_host":"` + jump + `"}`, `{"jump_host":"` + gone + `"}`},
		{"choose a folder's jump host", "PUT", "/folders/f-a/settings", `{"jump_host":"` + jump + `"}`, `{"jump_host":"` + gone + `"}`},
	} {
		hc, hb := do(tc.method, tc.path, tc.hidden)
		mc, mb := do(tc.method, tc.path, tc.missing)
		if hc != mc || hb != mb || hc == http.StatusOK || hc/100 != 4 {
			t.Errorf("%s: hidden %d %s, missing %d %s", tc.name, hc, hb, mc, mb)
		}
	}

	// Settings writes answer redacted, and keep the hidden own jump host.
	code, body := do("PUT", "/folders/f-a/settings", `{"ssh_user":"root"}`)
	if code != http.StatusOK || !strings.Contains(body, `"sourceHidden":true`) || !strings.Contains(body, `"valueHidden":true`) {
		t.Errorf("folder settings: %d %s", code, body)
	}
	noLeak("folder settings", body)
	code, body = do("PUT", "/hosts/"+host+"/settings", `{"ssh_user":"root"}`)
	if code != http.StatusOK || !strings.Contains(body, `"hidden":["jump_host"]`) {
		t.Errorf("host settings: %d %s", code, body)
	}
	noLeak("host settings", body)
	var own string
	if err := oh.db.QueryRowContext(ctx, `SELECT setting_overrides FROM hosts WHERE id = ?`, host).Scan(&own); err != nil ||
		!strings.Contains(own, jump) || !strings.Contains(own, "root") {
		t.Fatalf("stored overrides %s, %v", own, err)
	}
}
