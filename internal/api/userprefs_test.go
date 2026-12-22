package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/prefs"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
)

// TestUserPrefRoutes: each user keeps their own settings and last session,
// strictly validated, behind a session and CSRF.
func TestUserPrefRoutes(t *testing.T) {
	t.Parallel()
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, _ *audit.Log, _ *rbac.Service) {
		cfg.UserPrefs = prefs.New(db.DB)
	})
	const settings, session = "/api/prefs/settings", "/api/prefs/last-session"
	pane := `{"windows":[{"tabs":[{"root":{"pane":{"workspace":"w1","host":"h1","endpoint":"e1","kind":"terminal"}}}]}]}`
	for _, tt := range []struct{ path, good, bad, marker string }{
		{settings, `{"theme":"midnight","fontSize":16}`, `{"theme":"pink"}`, "midnight"},
		{session, pane, `{"windows":[{"tabs":[{"root":{"pane":{"workspace":"w1","kind":"terminal","ticket":"x"}}}]}]}`, `"e1"`},
	} {
		if rec := oh.do(t, req{method: "PUT", path: tt.path, cookie: oh.viewer, body: tt.good}); rec.Code != http.StatusNoContent {
			t.Fatalf("put %s: %d %s", tt.path, rec.Code, rec.Body)
		}
		rec := oh.do(t, req{method: "GET", path: tt.path, cookie: oh.viewer})
		if !strings.Contains(rec.Body.String(), tt.marker) || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("get %s: %d %s", tt.path, rec.Code, rec.Body)
		}
		if rec := oh.do(t, req{method: "GET", path: tt.path, cookie: oh.ops}); strings.Contains(rec.Body.String(), tt.marker) {
			t.Fatalf("%s: another user sees it: %s", tt.path, rec.Body)
		}
		if rec := oh.do(t, req{method: "PUT", path: tt.path, cookie: oh.viewer, csrf: "-", body: tt.good}); rec.Code != http.StatusForbidden {
			t.Fatalf("%s without CSRF: %d", tt.path, rec.Code)
		}
		if rec := oh.do(t, req{method: "GET", path: tt.path}); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s without session: %d", tt.path, rec.Code)
		}
		if rec := oh.do(t, req{method: "PUT", path: tt.path, cookie: oh.viewer, body: tt.bad}); rec.Code != http.StatusBadRequest {
			t.Fatalf("bad %s: %d %s", tt.path, rec.Code, rec.Body)
		}
		if rec := oh.do(t, req{method: "DELETE", path: tt.path, cookie: oh.viewer}); rec.Code != http.StatusNoContent {
			t.Fatalf("delete %s: %d", tt.path, rec.Code)
		}
		if rec := oh.do(t, req{method: "GET", path: tt.path, cookie: oh.viewer}); strings.Contains(rec.Body.String(), tt.marker) {
			t.Fatalf("%s after delete: %s", tt.path, rec.Body)
		}
	}
}
