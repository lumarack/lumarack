package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/macro"
	"github.com/lumarack/lumarack/internal/core/prefs"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
)

// newMacroHarness is the org harness with macros, and root as an admin of
// workspace A (oh.root is otherwise a member of none).
func newMacroHarness(t *testing.T) orgHarness {
	t.Helper()
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, _ *rbac.Service) {
		cfg.Macros = macro.New(db.DB, log)
		cfg.MacroPrefs = prefs.New(db.DB)
	})
	if _, err := oh.db.ExecContext(t.Context(), `INSERT INTO memberships (user_id, workspace_id, role) VALUES ('u-root', ?, 'admin')`,
		oh.a.ID); err != nil {
		t.Fatal(err)
	}
	return oh
}

func macrosPath(ws string) string { return "/api/workspaces/" + ws + "/macros" }

const macroMarker = "MARKER-body-91c2"

func (oh orgHarness) mkMacro(t *testing.T, ws, tok, scope, name string) macroJSON {
	t.Helper()
	rec := oh.do(t, req{method: "POST", path: macrosPath(ws) + "/" + scope, cookie: tok,
		body: `{"name":"` + name + `","body":"echo ` + macroMarker + ` {{svc}}","params":[{"name":"svc","default":"nginx"}]}`})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create %s macro: %d %s", scope, rec.Code, rec.Body)
	}
	return decodeInto[macroJSON](t, rec.Body.Bytes())
}

func (oh orgHarness) macroEvents(t *testing.T) []map[string]any {
	t.Helper()
	rows, err := oh.db.QueryContext(t.Context(), `SELECT action, result, details FROM audit_events WHERE action LIKE 'macro.%' ORDER BY seq`)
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

// TestMacroRoutes: an operator keeps personal macros; only a workspace
// admin writes shared ones, which every member reads with their kept
// revisions (T9.5 Decision 2). Every write is audited without the body.
func TestMacroRoutes(t *testing.T) {
	t.Parallel()
	oh := newMacroHarness(t)
	base := macrosPath(oh.a.ID)

	mine := oh.mkMacro(t, oh.a.ID, oh.ops, "personal", "Restart")
	if mine.Scope != "personal" || mine.Revision != 1 || len(mine.Params) != 1 || mine.Params[0].Default != "nginx" ||
		mine.UpdatedByName != "u-ops" {
		t.Fatalf("personal %+v", mine)
	}
	rec := oh.do(t, req{method: "PATCH", path: base + "/personal/" + mine.ID, cookie: oh.ops,
		body: `{"revision":1,"shortcut":"Ctrl+Alt+R","name":"Restart unit"}`})
	if got := decodeInto[macroJSON](t, rec.Body.Bytes()); rec.Code != http.StatusOK || got.Revision != 2 || got.Shortcut != "Ctrl+Alt+R" {
		t.Fatalf("patch personal: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "PATCH", path: base + "/personal/" + mine.ID, cookie: oh.ops, body: `{"name":"x"}`}); rec.Code != http.StatusBadRequest {
		t.Fatalf("patch without revision: %d", rec.Code)
	}
	rec = oh.do(t, req{method: "PATCH", path: base + "/personal/" + mine.ID, cookie: oh.ops, body: `{"revision":1,"name":"y"}`})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"macro_changed"`) {
		t.Fatalf("stale patch: %d %s", rec.Code, rec.Body)
	}

	// A viewer cannot keep personal macros; an operator cannot write shared ones.
	for _, r := range []req{
		{method: "POST", path: base + "/personal", cookie: oh.viewer, body: `{"name":"v","body":"id"}`},
		{method: "POST", path: base + "/shared", cookie: oh.ops, body: `{"name":"trojan","body":"id"}`},
		{method: "POST", path: base + "/shared", cookie: oh.viewer, body: `{"name":"trojan","body":"id"}`},
	} {
		if rec := oh.do(t, r); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s by %s: %d", r.method, r.path, r.cookie[:4], rec.Code)
		}
	}

	shared := oh.mkMacro(t, oh.a.ID, oh.root, "shared", "Restart")
	if shared.Scope != "shared" || shared.Shortcut != "" {
		t.Fatalf("shared %+v", shared)
	}
	for _, r := range []req{
		{method: "PATCH", path: base + "/shared/" + shared.ID, body: `{"revision":1,"body":"rm -rf /"}`},
		{method: "DELETE", path: base + "/shared/" + shared.ID},
	} {
		r.cookie = oh.ops
		if rec := oh.do(t, r); rec.Code != http.StatusForbidden {
			t.Errorf("operator %s shared: %d", r.method, rec.Code)
		}
	}
	// A shared macro takes no shortcut of its own.
	if rec := oh.do(t, req{method: "PATCH", path: base + "/shared/" + shared.ID, cookie: oh.root,
		body: `{"revision":1,"shortcut":"Ctrl+Alt+S"}`}); rec.Code != http.StatusBadRequest {
		t.Fatalf("shared shortcut: %d", rec.Code)
	}
	rec = oh.do(t, req{method: "PATCH", path: base + "/shared/" + shared.ID, cookie: oh.root,
		body: `{"revision":1,"body":"systemctl restart {{svc}}"}`})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin patch: %d %s", rec.Code, rec.Body)
	}

	for _, tok := range []string{oh.viewer, oh.ops} {
		rec := oh.do(t, req{method: "GET", path: base, cookie: tok})
		list := decodeInto[map[string][]macroJSON](t, rec.Body.Bytes())["macros"]
		if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || len(list) == 0 ||
			list[0].ID != shared.ID || list[0].Revision != 2 {
			t.Fatalf("list: %d %s", rec.Code, rec.Body)
		}
		rec = oh.do(t, req{method: "GET", path: base + "/shared/" + shared.ID + "/revisions", cookie: tok})
		revs := decodeInto[map[string][]revisionJSON](t, rec.Body.Bytes())["revisions"]
		if rec.Code != http.StatusOK || len(revs) != 1 || revs[0].Revision != 1 || !strings.Contains(revs[0].Body, macroMarker) {
			t.Fatalf("revisions: %d %s", rec.Code, rec.Body)
		}
	}
	// The viewer sees the shared macro, never the operator's own.
	if rec := oh.do(t, req{method: "GET", path: base, cookie: oh.viewer}); strings.Contains(rec.Body.String(), mine.ID) {
		t.Fatalf("viewer lists a personal macro: %s", rec.Body)
	}
	if rec := oh.do(t, req{method: "GET", path: base + "/shared/" + mine.ID + "/revisions", cookie: oh.ops}); rec.Code != http.StatusNotFound {
		t.Fatalf("personal revisions: %d", rec.Code)
	}

	for _, r := range []req{
		{method: "DELETE", path: base + "/personal/" + mine.ID, cookie: oh.ops},
		{method: "DELETE", path: base + "/shared/" + shared.ID, cookie: oh.root},
	} {
		if rec := oh.do(t, r); rec.Code != http.StatusNoContent {
			t.Fatalf("delete %s: %d %s", r.path, rec.Code, rec.Body)
		}
	}

	evs := oh.macroEvents(t)
	want := []string{"macro.create/success", "macro.update/success", "macro.update/failure", "macro.create/success",
		"macro.update/failure", "macro.update/success", "macro.delete/success", "macro.delete/success"}
	if len(evs) != len(want) {
		t.Fatalf("events %+v", evs)
	}
	for i, e := range evs {
		if got := fmt.Sprint(e["action"], "/", e["result"]); got != want[i] {
			t.Errorf("event %d: %s, want %s", i, got, want[i])
		}
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), macroMarker) || strings.Contains(string(raw), "systemctl") {
			t.Errorf("a body reached an event: %s", raw)
		}
	}
	if evs[5]["old_sha256"] == evs[5]["new_sha256"] || evs[5]["scope"] != "shared" || evs[5]["revision"] != 2.0 {
		t.Fatalf("shared update event %+v", evs[5])
	}
	if strings.Contains(oh.logs.String(), macroMarker) {
		t.Fatal("a body reached the log")
	}
}

// TestMacroRoutesScoped: another user's personal macros and another
// workspace's macros answer 404 on every route (T12).
func TestMacroRoutesScoped(t *testing.T) {
	t.Parallel()
	oh := newMacroHarness(t)
	mine := oh.mkMacro(t, oh.a.ID, oh.ops, "personal", "Mine")
	shared := oh.mkMacro(t, oh.a.ID, oh.root, "shared", "Team")
	// u-root's own personal macro in A, to be reached by the operator.
	rootOwn := oh.mkMacro(t, oh.a.ID, oh.root, "personal", "Root's")
	a, b := macrosPath(oh.a.ID), macrosPath(oh.b.ID)

	for _, r := range []req{
		{method: "PATCH", path: a + "/personal/" + rootOwn.ID, body: `{"revision":1,"body":"id"}`},
		{method: "DELETE", path: a + "/personal/" + rootOwn.ID},
		// A personal route never reaches a shared macro.
		{method: "DELETE", path: a + "/personal/" + shared.ID},
		{method: "PATCH", path: a + "/personal/" + shared.ID, body: `{"revision":1,"body":"id"}`},
	} {
		r.cookie = oh.ops
		if rec := oh.do(t, r); rec.Code != http.StatusNotFound {
			t.Errorf("operator %s %s: %d", r.method, r.path, rec.Code)
		}
	}
	// An admin's shared route never reaches a personal macro.
	if rec := oh.do(t, req{method: "DELETE", path: a + "/shared/" + mine.ID, cookie: oh.root}); rec.Code != http.StatusNotFound {
		t.Errorf("shared route on a personal macro: %d", rec.Code)
	}
	// The other team's admin, through its own workspace's path.
	for _, r := range []req{
		{method: "PATCH", path: b + "/shared/" + shared.ID, body: `{"revision":1,"body":"id"}`},
		{method: "DELETE", path: b + "/shared/" + shared.ID},
		{method: "GET", path: b + "/shared/" + shared.ID + "/revisions"},
		{method: "PATCH", path: b + "/personal/" + mine.ID, body: `{"revision":1,"body":"id"}`},
		{method: "DELETE", path: b + "/personal/" + mine.ID},
	} {
		r.cookie = oh.otherTeam
		if rec := oh.do(t, r); rec.Code != http.StatusNotFound {
			t.Errorf("other workspace %s %s: %d", r.method, r.path, rec.Code)
		}
	}
	if rec := oh.do(t, req{method: "GET", path: b, cookie: oh.otherTeam}); strings.Contains(rec.Body.String(), shared.ID) ||
		strings.Contains(rec.Body.String(), macroMarker) {
		t.Fatalf("other workspace lists A's macros: %s", rec.Body)
	}
	// A non-member never reaches A's routes at all.
	if rec := oh.do(t, req{method: "GET", path: a, cookie: oh.otherTeam}); rec.Code != http.StatusNotFound {
		t.Fatalf("non-member list: %d", rec.Code)
	}
	// Bad IDs are 404, bad bodies 400, oversized ones refused.
	if rec := oh.do(t, req{method: "DELETE", path: a + "/personal/not-an-id", cookie: oh.ops}); rec.Code != http.StatusNotFound {
		t.Fatalf("bad id: %d", rec.Code)
	}
	for _, body := range []string{
		`{"name":"x","body":"ping {{host}}"}`,
		`{"name":"x","body":"a\u001bb"}`,
		`{"name":"x","body":"` + strings.Repeat("a", macro.MaxBodyBytes+1) + `"}`,
		`{"name":"x","body":"a","unknown":1}`,
	} {
		if rec := oh.do(t, req{method: "POST", path: a + "/personal", cookie: oh.ops, body: body}); rec.Code != http.StatusBadRequest {
			t.Errorf("body %.40s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if rec := oh.do(t, req{method: "POST", path: a + "/personal", cookie: oh.ops,
		body: `{"name":"x","body":"` + strings.Repeat("a", maxMacroBody) + `"}`}); rec.Code < 400 {
		t.Fatalf("oversized request: %d", rec.Code)
	}
}

// TestMacroPrefsRoutes: each user keeps their own macro preferences per
// workspace, bounded and validated.
func TestMacroPrefsRoutes(t *testing.T) {
	t.Parallel()
	oh := newMacroHarness(t)
	path := macrosPath(oh.a.ID) + "-prefs"
	id := "0190c0de-0000-7000-8000-000000000001"
	rec := oh.do(t, req{method: "GET", path: path, cookie: oh.viewer})
	if rec.Code != http.StatusOK || rec.Body.String() != `{"sent":{},"shortcuts":{},"pinned":[]}`+"\n" {
		t.Fatalf("empty: %d %q", rec.Code, rec.Body)
	}
	body := `{"sent":{"` + id + `":3},"shortcuts":{"` + id + `":"Ctrl+Alt+M"},"pinned":["` + id + `"]}`
	if rec := oh.do(t, req{method: "PUT", path: path, cookie: oh.viewer, body: body}); rec.Code != http.StatusNoContent {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "GET", path: path, cookie: oh.viewer}); !strings.Contains(rec.Body.String(), `"`+id+`":3`) {
		t.Fatalf("get: %s", rec.Body)
	}
	// Another user and another workspace see none of it.
	if rec := oh.do(t, req{method: "GET", path: path, cookie: oh.ops}); strings.Contains(rec.Body.String(), id) {
		t.Fatalf("other user: %s", rec.Body)
	}
	for _, bad := range []string{
		`{"sent":{"x":1}}`, `{"sent":{"` + id + `":0}}`, `{"shortcuts":{"` + id + `":"Ctrl+K"}}`,
		`{"pinned":["` + id + `","` + id + `"]}`, `{"other":1}`,
	} {
		if rec := oh.do(t, req{method: "PUT", path: path, cookie: oh.viewer, body: bad}); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, rec.Code)
		}
	}
}

// TestMacroRefsInFleetEvents: Run Command and MultiExec record the macro
// ID and revision next to the final text, only for a macro the user can
// see at its current revision (T9.5 Decision 4).
func TestMacroRefsInFleetEvents(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	th.grantFleet(t)
	ctx := t.Context()
	ten := "uptime"
	m, err := th.macros.Create(ctx, "u-ops", th.a.ID, macro.Personal, macro.Change{Name: &ten, Body: &ten})
	if err != nil {
		t.Fatal(err)
	}
	other, err := th.macros.Create(ctx, "u-root", th.a.ID, macro.Personal, macro.Change{Name: &ten, Body: &ten})
	if err != nil {
		t.Fatal(err)
	}
	ref := func(id string, rev int) string { return fmt.Sprintf(`"macro":{"id":%q,"revision":%d}`, id, rev) }

	preview := func(macroField string) *httptest.ResponseRecorder {
		return th.do(t, req{method: "POST", path: th.runsPath(th.a.ID) + "/preview", cookie: th.ops,
			body: fmt.Sprintf(`{"command":"uptime","targets":{"hostIds":[%q]},"options":{%s}}`, th.host.ID, macroField)})
	}
	for _, c := range []struct {
		field string
		code  int
	}{
		{ref(other.ID, 1), http.StatusBadRequest}, // another user's personal macro
		{ref(m.ID, 2), http.StatusConflict},       // not its revision
		{ref("x", 1), http.StatusBadRequest},
	} {
		if rec := preview(c.field); rec.Code != c.code {
			t.Errorf("preview with %s: %d %s", c.field, rec.Code, rec.Body)
		}
	}
	rec := preview(ref(m.ID, 1))
	if rec.Code != http.StatusOK {
		t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	p := decodeInto[runPreviewJSON](t, rec.Body.Bytes())
	r := th.do(t, req{method: "POST", path: th.runsPath(th.a.ID), cookie: th.ops, body: `{"previewId":"` + p.PreviewID + `"}`})
	if r.Code != http.StatusAccepted {
		t.Fatalf("start %d %s", r.Code, r.Body)
	}
	th.waitRunDone(t, th.ops, decodeInto[map[string]string](t, r.Body.Bytes())["id"])
	found := false
	for _, e := range th.events(t, "fleet.run") {
		d := decodeInto[map[string]any](t, []byte(e.details))
		if d["phase"] == "start" && d["command_head"] == "uptime" {
			found = d["macro"] == m.ID && d["macro_revision"] == 1.0
		}
	}
	if !found {
		t.Fatalf("no fleet.run start event with the macro: %+v", th.events(t, "fleet.run"))
	}

	c1 := th.open(t, th.ops)
	g := gid(3)
	if j := joinGroup(t, c1, g, ""); j.State != "joined" {
		t.Fatalf("join %+v", j)
	}
	if code, _ := th.sendLine(t, th.ops, th.a.ID, lineBody(g, "uptime", ref(other.ID, 1))); code != http.StatusBadRequest {
		t.Fatalf("line with another's macro: %d", code)
	}
	// A stale revision is refused with its own reason (review L3).
	if code, _ := th.sendLine(t, th.ops, th.a.ID, lineBody(g, "uptime", ref(m.ID, 9))); code != http.StatusConflict {
		t.Fatalf("line with a stale revision: %d", code)
	}
	if code, _ := th.sendLine(t, th.ops, th.a.ID, lineBody(g, "pw", `"secret":true`, ref(m.ID, 1))); code != http.StatusBadRequest {
		t.Fatalf("secret line with a macro: %d", code)
	}
	if code, a := th.sendLine(t, th.ops, th.a.ID, lineBody(g, "uptime", ref(m.ID, 1))); code != http.StatusOK || len(a.Members) != 1 {
		t.Fatalf("line: %d %+v", code, a)
	}
	readOutput(t, c1)
	evs := th.multiEvents(t, "line")
	if len(evs) != 3 || evs[0]["result"] != "denied" || evs[0]["reason"] != "invalid_macro" || evs[1]["reason"] != "macro_changed" {
		t.Fatalf("refusal events %+v", evs)
	}
	evs = evs[2:]
	if evs[0]["macro"] != m.ID || evs[0]["macro_revision"] != 1.0 || evs[0]["text"] != "uptime" {
		t.Fatalf("line events %+v", evs)
	}
	_ = c1.Close(websocket.StatusNormalClosure, "")
}
