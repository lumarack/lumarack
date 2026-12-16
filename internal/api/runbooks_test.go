package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/runbook"
	"github.com/lumarack/lumarack/internal/store"
)

// newRunbookHarness is the org harness with runbooks, and root as an admin
// of workspace A (oh.root is otherwise a member of none).
func newRunbookHarness(t *testing.T) orgHarness {
	t.Helper()
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, _ *rbac.Service) {
		cfg.Runbooks = runbook.New(db.DB, log)
	})
	if _, err := oh.db.ExecContext(t.Context(), `INSERT INTO memberships (user_id, workspace_id, role) VALUES ('u-root', ?, 'admin')`,
		oh.a.ID); err != nil {
		t.Fatal(err)
	}
	return oh
}

func runbooksPath(ws string) string { return "/api/workspaces/" + ws + "/runbooks" }

const rbMarker = "MARKER-step-77d1"

func rbYAML(name string) string {
	return "name: " + name + "\ntargets:\n  folder: Hidden/Secret\n  tags: [role:hidden]\nsteps:\n" +
		"  - name: say\n    run: echo " + rbMarker + "\n  - name: push\n    copy: { file: a.conf, dest: /etc/a.conf, mode: \"0644\" }\n"
}

func jsonBody(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (oh orgHarness) mkRunbook(t *testing.T, ws, tok, name string) runbookJSON {
	t.Helper()
	rec := oh.do(t, req{method: "POST", path: runbooksPath(ws), cookie: tok, body: jsonBody(t, map[string]string{"body": rbYAML(name)})})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create runbook: %d %s", rec.Code, rec.Body)
	}
	return decodeInto[runbookJSON](t, rec.Body.Bytes())
}

func (oh orgHarness) runbookEvents(t *testing.T) []map[string]any {
	t.Helper()
	rows, err := oh.db.QueryContext(t.Context(), `SELECT action, result, details FROM audit_events WHERE action LIKE 'runbook.%' ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var action, result, details string
		if err := rows.Scan(&action, &result, &details); err != nil {
			t.Fatal(err)
		}
		d := decodeInto[map[string]any](t, []byte(details))
		d["action"], d["result"] = action, result
		out = append(out, d)
	}
	return out
}

// TestRunbookRoutes: only a workspace admin writes runbooks, every member
// reads them, and every write is audited without the text (T10.2 Decision
// 5).
func TestRunbookRoutes(t *testing.T) {
	t.Parallel()
	oh := newRunbookHarness(t)
	base := runbooksPath(oh.a.ID)

	// Writes are admin only.
	for _, r := range []req{
		{method: "POST", path: base, body: `{"body":"x"}`},
		{method: "PUT", path: base + "/" + "11111111-1111-1111-1111-111111111111", body: `{"revision":1,"body":"x"}`},
		{method: "DELETE", path: base + "/11111111-1111-1111-1111-111111111111"},
		{method: "PUT", path: base + "/11111111-1111-1111-1111-111111111111/files/a.conf?revision=1", ctype: "application/octet-stream", body: "x"},
		{method: "DELETE", path: base + "/11111111-1111-1111-1111-111111111111/files/a.conf?revision=1"},
	} {
		for _, tok := range []string{oh.ops, oh.viewer} {
			r.cookie = tok
			if rec := oh.do(t, r); rec.Code != http.StatusForbidden {
				t.Errorf("%s %s by %s: %d", r.method, r.path, tok, rec.Code)
			}
		}
	}

	rb := oh.mkRunbook(t, oh.a.ID, oh.root, "deploy")
	if rb.Revision != 1 || rb.Spec.Name != "deploy" || len(rb.Spec.Steps) != 2 || rb.Spec.Targets == nil ||
		rb.Spec.Targets.Folder != "Hidden/Secret" || len(rb.Missing) != 1 || rb.Spec.Strategy.BatchSize != 5 ||
		rb.Spec.Steps[1].Copy == nil || rb.UpdatedByName != "u-root" {
		t.Fatalf("created %+v", rb)
	}
	item := base + "/" + rb.ID

	// Every member reads the list and the runbook.
	for _, tok := range []string{oh.viewer, oh.ops, oh.root} {
		rec := oh.do(t, req{method: "GET", path: base, cookie: tok})
		list := decodeInto[map[string][]runbookSummaryJSON](t, rec.Body.Bytes())["runbooks"]
		if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || len(list) != 1 || list[0].ID != rb.ID ||
			list[0].Steps != 2 || list[0].Missing != 1 {
			t.Fatalf("list: %d %s", rec.Code, rec.Body)
		}
		rec = oh.do(t, req{method: "GET", path: item, cookie: tok})
		got := decodeInto[runbookJSON](t, rec.Body.Bytes())
		if rec.Code != http.StatusOK || got.Body != rbYAML("deploy") || got.Spec.Targets == nil || got.ManifestSHA256 != rb.ManifestSHA256 {
			t.Fatalf("get: %d %s", rec.Code, rec.Body)
		}
	}

	// Update at a revision; a stale one is a 409 with its code.
	rec := oh.do(t, req{method: "PUT", path: item, cookie: oh.root, body: jsonBody(t, map[string]any{"revision": 1, "body": rbYAML("deploy") + "# v2\n"})})
	if up := decodeInto[runbookJSON](t, rec.Body.Bytes()); rec.Code != http.StatusOK || up.Revision != 2 {
		t.Fatalf("update: %d %s", rec.Code, rec.Body)
	}
	rec = oh.do(t, req{method: "PUT", path: item, cookie: oh.root, body: jsonBody(t, map[string]any{"revision": 1, "body": rbYAML("deploy") + "# v3\n"})})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"runbook_changed"`) {
		t.Fatalf("stale update: %d %s", rec.Code, rec.Body)
	}
	for _, body := range []string{`{"body":"x"}`, `{"revision":2}`, `{"revision":2,"body":"x","extra":1}`} {
		if rec := oh.do(t, req{method: "PUT", path: item, cookie: oh.root, body: body}); rec.Code != http.StatusBadRequest {
			t.Errorf("update %s: %d", body, rec.Code)
		}
	}
	if rec := oh.do(t, req{method: "POST", path: base, cookie: oh.root, body: jsonBody(t, map[string]any{"body": "x", "revision": 1})}); rec.Code != http.StatusBadRequest {
		t.Errorf("create with a revision: %d", rec.Code)
	}
	if rec := oh.do(t, req{method: "POST", path: base, cookie: oh.root, body: jsonBody(t, map[string]string{"body": rbYAML("Deploy")})}); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), `"code":"name_taken"`) {
		t.Errorf("duplicate name: %d %s", rec.Code, rec.Body)
	}

	// The raw text is a download nothing renders.
	rec = oh.do(t, req{method: "GET", path: item + "/yaml", cookie: oh.viewer})
	hd := rec.Header()
	if rec.Code != http.StatusOK || rec.Body.String() != rbYAML("deploy")+"# v2\n" ||
		!strings.HasPrefix(hd.Get("Content-Type"), "text/plain") || hd.Get("X-Content-Type-Options") != "nosniff" ||
		hd.Get("Cache-Control") != "no-store" || hd.Get("Content-Security-Policy") != "default-src 'none'; sandbox" ||
		!strings.HasPrefix(hd.Get("Content-Disposition"), "attachment;") {
		t.Fatalf("yaml: %d %v", rec.Code, hd)
	}

	// Revisions.
	rec = oh.do(t, req{method: "GET", path: item + "/revisions", cookie: oh.ops})
	revs := decodeInto[map[string][]runbookRevisionJSON](t, rec.Body.Bytes())["revisions"]
	if rec.Code != http.StatusOK || len(revs) != 1 || revs[0].Revision != 1 || revs[0].Body != rbYAML("deploy") {
		t.Fatalf("revisions: %d %s", rec.Code, rec.Body)
	}

	// Files: raw upload at a revision, list, delete.
	put := func(name string, rev int, ctype, content string) *httptest.ResponseRecorder {
		return oh.do(t, req{method: "PUT", path: fmt.Sprintf("%s/files/%s?revision=%d", item, name, rev), cookie: oh.root, ctype: ctype, body: content})
	}
	if rec := put("a.conf", 2, "application/json", "x"); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("json upload: %d", rec.Code)
	}
	if rec := oh.do(t, req{method: "PUT", path: item + "/files/a.conf", cookie: oh.root, ctype: "application/octet-stream", body: "x"}); rec.Code != http.StatusBadRequest {
		t.Errorf("upload without revision: %d", rec.Code)
	}
	if rec := oh.do(t, req{method: "PUT", path: item + "/files/a.conf?revision=2&x=1", cookie: oh.root, ctype: "application/octet-stream", body: "x"}); rec.Code != http.StatusBadRequest {
		t.Errorf("upload with another query: %d", rec.Code)
	}
	if rec := put("a.conf", 1, "application/octet-stream", "x"); rec.Code != http.StatusConflict {
		t.Errorf("stale upload: %d", rec.Code)
	}
	if rec := put("bad%20name", 2, "application/octet-stream", "x"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "file_invalid") {
		t.Errorf("bad file name: %d %s", rec.Code, rec.Body)
	}
	if rec := put("big", 2, "application/octet-stream", strings.Repeat("a", runbook.MaxFileBytes+1)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("2 MiB upload: %d", rec.Code)
	}
	if rec := put("key", 2, "application/octet-stream", "-----BEGIN PRIVATE KEY-----"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"secret"`) {
		t.Errorf("secret upload: %d %s", rec.Code, rec.Body)
	}
	rec = put("a.conf", 2, "application/octet-stream", "listen 80;\n")
	up := decodeInto[runbookJSON](t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || up.Revision != 3 || len(up.Files) != 1 || up.Files[0].Size != 11 || len(up.Missing) != 0 ||
		up.ManifestSHA256 == rb.ManifestSHA256 {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	rec = oh.do(t, req{method: "GET", path: item + "/files", cookie: oh.viewer})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"a.conf"`) || strings.Contains(rec.Body.String(), "listen") {
		t.Fatalf("files: %d %s", rec.Code, rec.Body)
	}
	rec = oh.do(t, req{method: "DELETE", path: item + "/files/a.conf?revision=3", cookie: oh.root})
	if del := decodeInto[runbookJSON](t, rec.Body.Bytes()); rec.Code != http.StatusOK || del.Revision != 4 || len(del.Files) != 0 {
		t.Fatalf("delete file: %d %s", rec.Code, rec.Body)
	}

	// Delete.
	if rec := oh.do(t, req{method: "DELETE", path: item, cookie: oh.root}); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	for _, p := range []string{item, item + "/yaml", item + "/revisions", item + "/files"} {
		if rec := oh.do(t, req{method: "GET", path: p, cookie: oh.root}); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s after delete: %d", p, rec.Code)
		}
	}

	// Every write is audited, never with the text.
	want := []string{"runbook.create/success", "runbook.update/success", "runbook.update/failure", "runbook.create/failure",
		"runbook.update/failure", "runbook.update/failure", "runbook.update/failure", "runbook.update/success",
		"runbook.update/success", "runbook.delete/success"}
	evs := oh.runbookEvents(t)
	var got []string
	for _, e := range evs {
		raw, _ := json.Marshal(e)
		for _, leak := range []string{rbMarker, "Hidden", "listen", "PRIVATE"} {
			if strings.Contains(string(raw), leak) {
				t.Errorf("event holds %q: %s", leak, raw)
			}
		}
		got = append(got, fmt.Sprint(e["action"], "/", e["result"]))
	}
	for _, w := range want {
		found := false
		for _, g := range got {
			found = found || g == w
		}
		if !found {
			t.Errorf("no %s event in %v", w, got)
		}
	}
	if strings.Contains(oh.logs.String(), rbMarker) {
		t.Fatal("runbook text reached the log")
	}
}

// TestRunbookRefusals: hostile text is a 400 with a place and a constant
// reason, never the text.
func TestRunbookRefusals(t *testing.T) {
	t.Parallel()
	oh := newRunbookHarness(t)
	base := runbooksPath(oh.a.ID)
	cases := []struct {
		label, body string
		code        string
		line        float64
	}{
		{"alias", "name: &MARKER x\nsteps:\n  - name: a\n    run: id\n", "invalid", 1},
		{"unknown field", "name: x\nMARKER: y\nsteps:\n  - name: a\n    run: id\n", "invalid", 2},
		{"tag", "name: !!MARKER x\nsteps:\n  - name: a\n    run: id\n", "invalid", 1},
		{"secret", "name: x\nsteps:\n  - name: a\n    run: mysql --password=MARKER\n", "secret", 4},
		{"not yaml", "name: [MARKER\n", "invalid", 1},
	}
	for _, tc := range cases {
		rec := oh.do(t, req{method: "POST", path: base, cookie: oh.root, body: jsonBody(t, map[string]string{"body": tc.body})})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", tc.label, rec.Code, rec.Body)
			continue
		}
		ans := decodeInto[map[string]any](t, rec.Body.Bytes())
		if ans["code"] != tc.code || ans["line"] != tc.line || strings.Contains(rec.Body.String(), "MARKER") {
			t.Errorf("%s: %s", tc.label, rec.Body)
		}
	}
	for _, r := range []req{
		{method: "POST", path: base, body: "name: x", ctype: "text/plain"},
		{method: "POST", path: base, body: strings.Repeat(" ", 7*runbook.MaxBodyBytes)},
	} {
		r.cookie = oh.root
		if rec := oh.do(t, r); rec.Code != http.StatusUnsupportedMediaType && rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s %q...: %d", r.method, r.body[:5], rec.Code)
		}
	}
	for _, p := range []string{"/not-an-id", "/" + strings.Repeat("a", 36)} {
		if rec := oh.do(t, req{method: "GET", path: base + p, cookie: oh.root}); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, rec.Code)
		}
	}
	if strings.Contains(oh.logs.String(), "MARKER") {
		t.Fatal("runbook text reached the log")
	}
}

// TestRunbookRoutesScoped (T12): another workspace's runbooks answer 404 on
// every route, whatever the caller's role there.
func TestRunbookRoutesScoped(t *testing.T) {
	t.Parallel()
	oh := newRunbookHarness(t)
	rb := oh.mkRunbook(t, oh.a.ID, oh.root, "deploy")
	if _, err := oh.db.ExecContext(t.Context(), `INSERT INTO memberships (user_id, workspace_id, role) VALUES ('u-root', ?, 'admin')`, oh.b.ID); err != nil {
		t.Fatal(err)
	}
	b := runbooksPath(oh.b.ID)
	for _, r := range []req{
		{method: "GET", path: b + "/" + rb.ID},
		{method: "GET", path: b + "/" + rb.ID + "/yaml"},
		{method: "GET", path: b + "/" + rb.ID + "/revisions"},
		{method: "GET", path: b + "/" + rb.ID + "/files"},
		{method: "PUT", path: b + "/" + rb.ID, body: `{"revision":1,"body":"name: x\nsteps:\n  - name: a\n    run: id\n"}`},
		{method: "DELETE", path: b + "/" + rb.ID},
		{method: "PUT", path: b + "/" + rb.ID + "/files/a.conf?revision=1", ctype: "application/octet-stream", body: "x"},
		{method: "DELETE", path: b + "/" + rb.ID + "/files/a.conf?revision=1"},
	} {
		r.cookie = oh.root
		rec := oh.do(t, r)
		if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), rbMarker) {
			t.Errorf("%s %s: %d %s", r.method, r.path, rec.Code, rec.Body)
		}
	}
	if rec := oh.do(t, req{method: "GET", path: b, cookie: oh.root}); strings.Contains(rec.Body.String(), rb.ID) {
		t.Errorf("workspace B lists A's runbook: %s", rec.Body)
	}
	// A member of B only reaches nothing of A's.
	for _, p := range []string{"", "/" + rb.ID, "/" + rb.ID + "/yaml"} {
		if rec := oh.do(t, req{method: "GET", path: runbooksPath(oh.a.ID) + p, cookie: oh.otherTeam}); rec.Code == http.StatusOK {
			t.Errorf("B's member reads A's %q: %s", p, rec.Body)
		}
	}
	if rec := oh.do(t, req{method: "POST", path: runbooksPath(oh.a.ID), cookie: oh.otherTeam, body: `{"body":"x"}`}); rec.Code == http.StatusCreated {
		t.Errorf("B's admin creates in A: %d", rec.Code)
	}
}

// TestRunbookRoutesFolderScoped (T10.1, T10.2 review M1): a folder-scoped
// member reads runbooks without the targets block and the raw text, and is
// refused the raw text, the revisions and every write.
func TestRunbookRoutesFolderScoped(t *testing.T) {
	t.Parallel()
	oh := newRunbookHarness(t)
	rb := oh.mkRunbook(t, oh.a.ID, oh.root, "deploy")
	if _, err := oh.db.ExecContext(t.Context(), `INSERT INTO users (id, username) VALUES ('u-scoped', 'scoped')`); err != nil {
		t.Fatal(err)
	}
	authz := rbac.New(oh.db.DB, audit.New(oh.db.DB))
	for _, base := range []rbac.Role{rbac.RoleNone, rbac.RoleViewer} {
		if err := authz.SetScopedMembership(t.Context(), "u-root", "u-scoped", oh.a.ID, base); err != nil {
			t.Fatal(err)
		}
		tok, _ := oh.auth.newSession("scoped", false)
		path := runbooksPath(oh.a.ID)
		rec := oh.do(t, req{method: "GET", path: path, cookie: tok})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), rb.ID) {
			t.Fatalf("base %s list: %d %s", base, rec.Code, rec.Body)
		}
		rec = oh.do(t, req{method: "GET", path: path + "/" + rb.ID, cookie: tok})
		got := decodeInto[runbookJSON](t, rec.Body.Bytes())
		if rec.Code != http.StatusOK || got.Spec.Targets != nil || got.Body != "" || len(got.Spec.Steps) != 2 ||
			strings.Contains(rec.Body.String(), "Hidden") || strings.Contains(rec.Body.String(), "role:hidden") {
			t.Fatalf("base %s get: %d %s", base, rec.Code, rec.Body)
		}
		if rec := oh.do(t, req{method: "GET", path: path + "/" + rb.ID + "/files", cookie: tok}); rec.Code != http.StatusOK {
			t.Errorf("base %s files: %d", base, rec.Code)
		}
		for _, r := range []req{
			{method: "GET", path: path + "/" + rb.ID + "/yaml"},
			{method: "GET", path: path + "/" + rb.ID + "/revisions"},
			{method: "POST", path: path, body: `{"body":"x"}`},
			{method: "PUT", path: path + "/" + rb.ID, body: `{"revision":1,"body":"x"}`},
			{method: "DELETE", path: path + "/" + rb.ID},
			{method: "PUT", path: path + "/" + rb.ID + "/files/a.conf?revision=1", ctype: "application/octet-stream", body: "x"},
			{method: "DELETE", path: path + "/" + rb.ID + "/files/a.conf?revision=1"},
		} {
			r.cookie = tok
			rec := oh.do(t, r)
			if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "Hidden") {
				t.Errorf("base %s: %s %s: %d %s", base, r.method, r.path, rec.Code, rec.Body)
			}
		}
	}
}

// TestRawBodyPath: only the import routes and a runbook's file upload take
// a raw body.
func TestRawBodyPath(t *testing.T) {
	t.Parallel()
	const ws = "/api/workspaces/w"
	for _, tc := range []struct {
		method, path string
		want         bool
	}{
		{"POST", ws + "/import", true},
		{"POST", ws + "/import/preview", true},
		{"PUT", ws + "/runbooks/r/files/a.conf", true},
		{"PUT", ws + "/runbooks/r", false},
		{"PUT", ws + "/runbooks/r/files", false},
		{"PUT", ws + "/runbooks/r/files/a/b", false},
		{"PUT", ws + "/runbooks//files/a", false},
		{"PUT", ws + "/hosts/h/files/a.conf", false},
		{"POST", ws + "/runbooks/r/files/a.conf", false},
		{"DELETE", ws + "/runbooks/r/files/a.conf", false},
		{"PUT", "/api/other/w/runbooks/r/files/a", false},
	} {
		if got := rawBodyPath(tc.method, tc.path); got != tc.want {
			t.Errorf("%s %s: %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}
