package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/prefs"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
)

// TestBulkAndFavoriteRoutes: a bulk edit changes each host with its own
// event, refuses what the role may not do, and needs the typed confirmation
// to delete prod hosts; favourites list only what exists (T104).
func TestBulkAndFavoriteRoutes(t *testing.T) {
	t.Parallel()
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		cfg.Inventory = inventory.New(db.DB, log, authz)
		cfg.UserPrefs = prefs.New(db.DB)
	})
	ws := oh.a.ID
	for _, q := range []string{
		`INSERT INTO hosts (id, workspace_id, name, setting_overrides) VALUES ('h1', '` + ws + `', 'one', '{}'),
			('h2', '` + ws + `', 'two', '{"environment":"prod"}')`,
	} {
		if _, err := oh.db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	base := "/api/workspaces/" + ws
	type answer struct {
		Hosts []bulkHostJSON `json:"hosts"`
	}
	call := func(cookie, path, body string, status int) answer {
		t.Helper()
		rec := oh.do(t, req{method: "POST", path: base + path, cookie: cookie, body: body})
		if rec.Code != status {
			t.Fatalf("%s %s: %d %s", path, body, rec.Code, rec.Body)
		}
		var a answer
		if status == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
				t.Fatal(err)
			}
		}
		return a
	}
	call(oh.viewer, "/hosts/bulk/apply", `{"hosts":["h1"],"action":"delete"}`, http.StatusForbidden)
	call(oh.ops, "/hosts/bulk/apply", `{"hosts":[],"action":"delete"}`, http.StatusBadRequest)
	call(oh.ops, "/hosts/bulk/apply", `{"hosts":["h1","h1"],"action":"delete"}`, http.StatusBadRequest)
	call(oh.ops, "/hosts/bulk/apply", `{"hosts":["h1","h2"],"action":"tags","addTags":["role:db"]}`, http.StatusOK)
	var n int
	if err := oh.db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE action = 'host.tags' AND result = 'success'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("tag events %d %v", n, err)
	}
	// An operator may not assign a profile.
	got := call(oh.ops, "/hosts/bulk/apply", `{"hosts":["h1"],"action":"sshProfile","value":"p1"}`, http.StatusOK)
	if got.Hosts[0].Error == "" {
		t.Fatalf("operator assigned a profile: %+v", got)
	}
	for _, path := range []string{"/favorites/h1", "/favorites/h2", "/favorites/gone"} {
		if rec := oh.do(t, req{method: "PUT", path: base + path, cookie: oh.ops}); rec.Code != http.StatusNoContent {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
	}
	rec := oh.do(t, req{method: "GET", path: base + "/favorites", cookie: oh.ops})
	var fav struct {
		Favorites []hostJSON `json:"favorites"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &fav); err != nil || len(fav.Favorites) != 2 || fav.Favorites[0].ID != "h2" {
		t.Fatalf("favorites %d %s", rec.Code, rec.Body)
	}
	call(oh.ops, "/hosts/bulk/apply", `{"hosts":["h1","h2"],"action":"delete"}`, http.StatusConflict)
	got = call(oh.ops, "/hosts/bulk/apply", `{"hosts":["h1","h2"],"action":"delete","confirm":"prod"}`, http.StatusOK)
	for _, h := range got.Hosts {
		if h.Error != "" {
			t.Fatalf("delete %+v", got)
		}
	}
}
