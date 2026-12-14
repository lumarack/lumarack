package api

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
)

func newImportExportHarness(t *testing.T) orgHarness {
	t.Helper()
	return newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		cfg.ImportExport = ie.New(ie.Config{Org: org.New(db.DB, log, authz), Inventory: inventory.New(db.DB, log, authz),
			Audit: log, Authz: authz})
	})
}

const apiSampleJSON = `{"format":"lumarack-inventory","version":1,"hosts":[{"name":"=h1","endpoints":[{"kind":"ssh","address":"10.9.0.1"}]}]}`

func sameOrigin() http.Header { return http.Header{"Sec-Fetch-Site": {"same-origin"}} }

// TestImportExportRoutes: viewers export but may not import; imports need
// CSRF, an octet-stream body within 4 MiB, valid options and the preview's
// plan; another workspace's folder is not found (T6.1b; T12, T13, T19, T38).
func TestImportExportRoutes(t *testing.T) {
	t.Parallel()
	oh := newImportExportHarness(t)
	a := "/api/workspaces/" + oh.a.ID
	q := "?format=json&on_conflict=skip"
	bin := "application/octet-stream"

	// Export: same-origin only, an attachment, never sniffed or cached.
	if rec := oh.do(t, req{method: "GET", path: a + "/export?format=json", cookie: oh.viewer}); rec.Code != http.StatusForbidden {
		t.Fatalf("export without Sec-Fetch-Site: %d", rec.Code)
	}
	rec := oh.do(t, req{method: "GET", path: a + "/export?format=csv", cookie: oh.viewer, header: sameOrigin()})
	h := rec.Header()
	if rec.Code != http.StatusOK || h.Get("Content-Type") != "text/csv; charset=utf-8" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Cache-Control") != "no-store" || !strings.HasPrefix(h.Get("Content-Disposition"), `attachment; filename="A-inventory-`) ||
		!strings.HasPrefix(rec.Body.String(), `"folder","host"`) {
		t.Fatalf("export %d %v %s", rec.Code, h, rec.Body)
	}
	// The exact size, so a download cut short is never taken for a whole file (T8.D4).
	if h.Get("Content-Length") != strconv.Itoa(rec.Body.Len()) {
		t.Fatalf("export Content-Length %q for %d bytes", h.Get("Content-Length"), rec.Body.Len())
	}
	for _, p := range []string{"?format=xml", "", "?format=json&format=csv"} {
		if rec := oh.do(t, req{method: "GET", path: a + "/export" + p, cookie: oh.viewer, header: sameOrigin()}); rec.Code != http.StatusBadRequest {
			t.Errorf("export %q: %d", p, rec.Code)
		}
	}
	if rec := oh.do(t, req{method: "GET", path: a + "/export?format=json", cookie: oh.otherTeam, header: sameOrigin()}); rec.Code != http.StatusNotFound {
		t.Fatalf("non-member export: %d", rec.Code)
	}

	// Import: viewers are refused by the router.
	for _, p := range []string{"/import/preview" + q, "/import" + q + "&plan=" + strings.Repeat("0", 64)} {
		if rec := oh.do(t, req{method: "POST", path: a + p, cookie: oh.viewer, ctype: bin, body: apiSampleJSON}); rec.Code != http.StatusForbidden {
			t.Errorf("viewer %s: %d", p, rec.Code)
		}
	}
	f, err := oh.org.CreateFolder(t.Context(), "u-other", oh.b.ID, org.NewFolder{Name: "B-folder"})
	if err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("#", int(ie.DefaultLimits.MaxBytes)+1)
	for _, tc := range []struct {
		name string
		r    req
		want int
		code string
	}{
		{"no csrf", req{path: a + "/import/preview" + q, csrf: "-", body: apiSampleJSON}, http.StatusForbidden, ""},
		{"json body", req{path: a + "/import/preview" + q, ctype: "application/json", body: apiSampleJSON}, http.StatusUnsupportedMediaType, ""},
		{"too large", req{path: a + "/import/preview?format=ssh_config", body: big}, http.StatusRequestEntityTooLarge, "too_large"},
		{"unknown option", req{path: a + "/import/preview" + q + "&x=1", body: apiSampleJSON}, http.StatusBadRequest, "invalid"},
		{"bad mode", req{path: a + "/import/preview?format=json&on_conflict=merge", body: apiSampleJSON}, http.StatusBadRequest, "invalid"},
		{"no plan", req{path: a + "/import" + q, body: apiSampleJSON}, http.StatusBadRequest, "invalid"},
		{"foreign folder", req{path: a + "/import/preview" + q + "&folder=" + f.ID, body: apiSampleJSON}, http.StatusNotFound, "not_found"},
		{"malformed", req{path: a + "/import/preview" + q, body: "{\n\"format\":"}, http.StatusUnprocessableEntity, "invalid"},
		{"stale plan", req{path: a + "/import" + q + "&plan=" + strings.Repeat("a", 64), body: apiSampleJSON}, http.StatusConflict, "changed"},
		{"row errors", req{path: a + "/import" + q + "&plan=" + strings.Repeat("a", 64),
			body: `{"format":"lumarack-inventory","version":1,"hosts":[{"name":"x","endpoints":[{"kind":"ssh","address":"127.0.0.1"}]}]}`},
			http.StatusUnprocessableEntity, "invalid"},
	} {
		tc.r.method, tc.r.cookie = "POST", oh.ops
		if tc.r.ctype == "" {
			tc.r.ctype = bin
		}
		rec := oh.do(t, tc.r)
		if rec.Code != tc.want || (tc.code != "" && !strings.Contains(rec.Body.String(), `"code":"`+tc.code+`"`)) {
			t.Errorf("%s: %d %s", tc.name, rec.Code, rec.Body)
		}
	}

	// Only the import paths take a raw body.
	for _, p := range []string{a + "/hosts", a + "/import/x", a + "/import/preview/x"} {
		if rec := oh.do(t, req{method: "POST", path: p, cookie: oh.ops, ctype: bin, body: "{}"}); rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("raw body to %s: %d", p, rec.Code)
		}
	}

	// Preview, then apply with its plan.
	rec = oh.do(t, req{method: "POST", path: a + "/import/preview" + q, cookie: oh.ops, ctype: bin, body: apiSampleJSON})
	pv := decodeInto[previewJSON](t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || pv.HostsCreated != 1 || len(pv.PlanHash) != 64 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("preview %d %s", rec.Code, rec.Body)
	}
	rec = oh.do(t, req{method: "POST", path: a + "/import" + q + "&plan=" + pv.PlanHash, cookie: oh.ops, ctype: bin, body: apiSampleJSON})
	if got := decodeInto[previewJSON](t, rec.Body.Bytes()); rec.Code != http.StatusOK || got.HostsCreated != 1 || got.PlanHash != "" {
		t.Fatalf("import %d %s", rec.Code, rec.Body)
	}
	// The host named "=h1" comes out neutralised in CSV (T35).
	rec = oh.do(t, req{method: "GET", path: a + "/export?format=csv", cookie: oh.viewer, header: sameOrigin()})
	if !strings.Contains(rec.Body.String(), `"'=h1"`) {
		t.Fatalf("csv export %s", rec.Body)
	}
}

// TestExportDeadline: an export ends once it has run maxExportTime, so a
// slow reader cannot hold an export slot (T38).
func TestExportDeadline(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	var buf bytes.Buffer
	d := &deadlineWriter{w: &buf, rc: http.NewResponseController(rec), end: time.Now().Add(time.Hour)}
	if _, err := d.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	d.end = time.Now().Add(-time.Second)
	if _, err := d.Write([]byte("b")); !errors.Is(err, errExportTime) || buf.String() != "a" {
		t.Fatalf("past the end: %v %q", err, buf.String())
	}
}
