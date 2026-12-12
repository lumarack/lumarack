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

const highlightPath = "/api/prefs/highlight-rules"

// TestHighlightRoutes: each user keeps their own rules, bounded and
// validated, behind a session and CSRF; a reset brings back the built-in
// rules.
func TestHighlightRoutes(t *testing.T) {
	t.Parallel()
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, _ *audit.Log, _ *rbac.Service) {
		cfg.HighlightRules = prefs.New(db.DB)
	})
	rec := oh.do(t, req{method: "GET", path: highlightPath, cookie: oh.viewer})
	if rec.Code != http.StatusOK || rec.Body.String() != `{"saved":false,"rules":[]}`+"\n" ||
		rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unset: %d %q", rec.Code, rec.Body)
	}
	const marker = "MARKER-term-7d1e"
	body := `{"rules":[{"term":"` + marker + `","color":"danger","wholeWord":true,"caseSensitive":false,"enabled":true}]}`
	if rec := oh.do(t, req{method: "PUT", path: highlightPath, cookie: oh.viewer, body: body}); rec.Code != http.StatusNoContent {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "GET", path: highlightPath, cookie: oh.viewer}); !strings.Contains(rec.Body.String(), `"saved":true`) ||
		!strings.Contains(rec.Body.String(), marker) {
		t.Fatalf("get: %s", rec.Body)
	}
	// Another user sees none of it.
	if rec := oh.do(t, req{method: "GET", path: highlightPath, cookie: oh.ops}); strings.Contains(rec.Body.String(), marker) {
		t.Fatalf("other user: %s", rec.Body)
	}
	// Writes need the CSRF token and a session.
	if rec := oh.do(t, req{method: "PUT", path: highlightPath, cookie: oh.viewer, csrf: "-", body: body}); rec.Code != http.StatusForbidden {
		t.Fatalf("no csrf: %d", rec.Code)
	}
	if rec := oh.do(t, req{method: "GET", path: highlightPath}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no session: %d", rec.Code)
	}
	for _, bad := range []string{
		`{"rules":[{"term":"x","color":"red"}]}`, `{"rules":[{"term":"","color":"info"}]}`,
		`{"rules":[{"term":"a\u001bb","color":"info"}]}`, `{"rules":null}`, `{"rules":[],"other":1}`,
		`{"rules":[` + strings.Repeat(`{"term":"x","color":"info"},`, 700) + `{"term":"y","color":"info"}]}`,
	} {
		rec := oh.do(t, req{method: "PUT", path: highlightPath, cookie: oh.viewer, body: bad})
		if rec.Code != http.StatusBadRequest && rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%.50s: %d", bad, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "a\x1bb") {
			t.Errorf("error echoes the value: %s", rec.Body)
		}
	}
	if rec := oh.do(t, req{method: "DELETE", path: highlightPath, cookie: oh.viewer}); rec.Code != http.StatusNoContent {
		t.Fatalf("reset: %d", rec.Code)
	}
	if rec := oh.do(t, req{method: "GET", path: highlightPath, cookie: oh.viewer}); !strings.Contains(rec.Body.String(), `"saved":false`) {
		t.Fatalf("after reset: %s", rec.Body)
	}
	// Not audited (Decision 4).
	var n int
	if err := oh.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit_events WHERE details LIKE ?`, "%"+marker+"%").Scan(&n); err != nil || n != 0 {
		t.Fatalf("audit rows naming the term: %d %v", n, err)
	}
}
