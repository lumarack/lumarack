package api

import (
	"encoding/csv"
	"net/http"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
)

func (ch credentialHarness) getPage(t *testing.T, cookie, path string) (int, string) {
	t.Helper()
	rec := ch.do(t, req{method: "GET", path: path, cookie: cookie, header: http.Header{"Sec-Fetch-Site": {"same-origin"}}})
	return rec.Code, rec.Body.String()
}

// Only the admins of a workspace read its events, only instance admins read
// all, and nothing else shows an event (T177).
func TestAuditRights(t *testing.T) {
	t.Parallel()
	ch := newCredentialHarness(t)
	const query = "?format=csv"
	a, b := "/api/workspaces/"+ch.a.ID+"/audit", "/api/workspaces/"+ch.b.ID+"/audit"
	for _, tc := range []struct {
		name, cookie, path string
		want               int
	}{
		{"workspace admin", ch.root, a, 200}, {"other workspace's admin", ch.otherTeam, b, 200},
		{"operator", ch.ops, a, 403}, {"viewer", ch.viewer, a, 403},
		{"not a member", ch.otherTeam, a, 404},
		// An instance admin without a membership uses the instance's log.
		{"instance admin, no member", ch.root, b, 404},
		{"instance", ch.root, "/api/admin/audit", 200}, {"instance as workspace admin", ch.otherTeam, "/api/admin/audit", 403},
	} {
		for _, path := range []string{tc.path, tc.path + "/export" + query} {
			if code, body := ch.getPage(t, tc.cookie, path); code != tc.want {
				t.Errorf("%s: GET %s: %d %s", tc.name, path, code, body)
			}
		}
	}
	_, body := ch.getPage(t, ch.otherTeam, b)
	if strings.Contains(body, ch.a.ID) || !strings.Contains(body, `"membership.set"`) {
		t.Errorf("workspace B's log: %s", body)
	}
	for _, q := range []string{"?usr=x", "?user=a&user=b", "?limit=0", "?limit=501", "?before=x", "?from=yesterday", "?action=A"} {
		if code, _ := ch.getPage(t, ch.root, a+q); code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, code)
		}
	}
	// A page of another site cannot start an export.
	if rec := ch.do(t, req{method: "GET", path: a + "/export" + query, cookie: ch.root,
		header: http.Header{"Sec-Fetch-Site": {"same-site"}}}); rec.Code != http.StatusForbidden {
		t.Errorf("cross-origin export: %d", rec.Code)
	}
}

// An export is audited, neutralises formulas and matches the filter (T178).
func TestAuditExport(t *testing.T) {
	t.Parallel()
	ch := newCredentialHarness(t)
	log := audit.New(ch.db.DB)
	if err := log.Append(t.Context(), audit.Event{UserID: "u-ops", WorkspaceID: ch.a.ID, Target: "=cmd|' /C calc'!A0",
		Action: "test.formula", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	path := "/api/workspaces/" + ch.a.ID + "/audit/export?action=test.formula&format="
	code, body := ch.getPage(t, ch.root, path+"csv")
	rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if code != 200 || err != nil || len(rows) != 2 || rows[1][10] != "'=cmd|' /C calc'!A0" {
		t.Fatalf("csv: %d %v %q", code, err, rows)
	}
	code, body = ch.getPage(t, ch.root, path+"json")
	rec, err := audit.ParseLine([]byte(strings.TrimSpace(body)))
	if code != 200 || err != nil || !rec.HashOK() {
		t.Fatalf("json: %d %v %s", code, err, body)
	}
	if code, _ = ch.getPage(t, ch.root, path+"xml"); code != http.StatusBadRequest {
		t.Errorf("xml: %d", code)
	}
	list, err := log.Search(t.Context(), audit.WorkspaceView(ch.a.ID), audit.Filter{Action: ActionAuditExport}, 0, 0)
	if err != nil || len(list) != 2 || !strings.Contains(list[1].Details, `"action":"test.formula"`) || list[1].UserID != "u-root" {
		t.Errorf("export events %+v, %v", list, err)
	}
}

func TestAuditVerify(t *testing.T) {
	t.Parallel()
	ch := newCredentialHarness(t)
	verify := func(cookie string) (int, auditVerifyJSON) {
		rec := ch.do(t, req{method: "POST", path: "/api/admin/audit/verify", cookie: cookie, body: `{}`})
		if rec.Code != 200 {
			return rec.Code, auditVerifyJSON{}
		}
		return rec.Code, decodeInto[auditVerifyJSON](t, rec.Body.Bytes())
	}
	if code, v := verify(ch.root); code != 200 || !v.OK || v.Events == 0 {
		t.Fatalf("verify: %d %+v", code, v)
	}
	if code, _ := verify(ch.otherTeam); code != http.StatusForbidden {
		t.Fatalf("verify as workspace admin: %d", code)
	}
	for _, q := range []string{`DROP TRIGGER audit_events_no_update`, `UPDATE audit_events SET result = 'failure' WHERE seq = 2`} {
		if _, err := ch.db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	if _, v := verify(ch.root); v.OK || v.BrokenAt != 2 {
		t.Fatalf("after an edit: %+v", v)
	}
	if _, body := ch.getPage(t, ch.root, "/api/admin/audit?before=3&limit=1"); !strings.Contains(body, `"intact":false`) {
		t.Errorf("an edited event is not marked: %s", body)
	}
}

// Each report needs its right, shows a folder-scoped member only their
// hosts, and never a secret (T179).
func TestReports(t *testing.T) {
	t.Parallel()
	ch := newCredentialHarness(t)
	a := ch.a.ID
	p := ch.mkProfile(t, ch.root, a, `{"name":"old one","kind":"ssh","username":"root","secret":"`+bmcPassword+`"}`)
	for _, q := range []string{
		`INSERT INTO users (id, username) VALUES ('u-scoped', 'scoped')`,
		`INSERT INTO folders (id, workspace_id, name, settings) VALUES ('f-r', '` + a + `', 'R', '{"ssh_credential_profile":"` + p.ID + `"}')`,
		`INSERT INTO folders (id, workspace_id, name) VALUES ('f-a', '` + a + `', 'FA'), ('f-b', '` + a + `', 'FB')`,
		`INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES ('h-in', '` + a + `', 'f-r', 'inherits'), ('h-a', '` + a + `', 'f-a', 'seen'),
			('h-b', '` + a + `', 'f-b', 'hidden'), ('h-none', '` + a + `', 'f-a', 'no-endpoint')`,
		`INSERT INTO endpoints (id, host_id, kind, address, port) VALUES ('e1', 'h-in', 'ssh', 'a.example', 22), ('e2', 'h-a', 'ssh', 'b.example', 22),
			('e3', 'h-b', 'bmc', 'c.example', 443)`,
		`UPDATE secrets SET created_at = '2020-01-01T00:00:00Z'`,
	} {
		if _, err := ch.db.ExecContext(t.Context(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	ch.setScoped(t, a, true)
	scoped, _ := ch.auth.newSession("scoped", false)
	base := "/api/workspaces/" + a + "/reports/"
	for _, tc := range []struct {
		name, cookie, report string
		want                 int
		has, hasNot          string
	}{
		{"operator", ch.ops, "connections", 403, "", ""},
		{"operator", ch.ops, "quiet-hosts", 403, "", ""},
		{"operator", ch.ops, "old-credentials", 403, "", ""},
		{"scoped", scoped, "quiet-hosts", 403, "", ""},
		{"scoped", scoped, "old-credentials", 403, "", ""},
		{"other team", ch.otherTeam, "hosts-without-login", 404, "", ""},
		{"admin", ch.root, "connections", 200, "", bmcPassword},
		{"admin", ch.root, "quiet-hosts", 200, "hidden", bmcPassword},
		{"admin", ch.root, "old-credentials", 200, "inherits", bmcPassword},
		{"viewer", ch.viewer, "hosts-without-login", 200, "hidden", "inherits"},
		{"viewer", ch.viewer, "hosts-without-login", 200, "seen", "no-endpoint"},
		{"scoped", scoped, "hosts-without-login", 200, "seen", "hidden"},
	} {
		for _, suffix := range []string{"", "/csv"} {
			code, body := ch.getPage(t, tc.cookie, base+tc.report+suffix)
			if code != tc.want || !strings.Contains(body, tc.has) || tc.hasNot != "" && strings.Contains(body, tc.hasNot) {
				t.Errorf("%s %s%s: %d %s", tc.name, tc.report, suffix, code, body)
			}
		}
	}
	for _, q := range []string{"quiet-hosts?days=0", "quiet-hosts?days=9999", "old-credentials?day=3", "connections?days=3",
		"connections?from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z"} {
		if code, _ := ch.getPage(t, ch.root, base+q); code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, code)
		}
	}
	// One just changed is not old.
	ch.mkProfile(t, ch.root, a, `{"name":"new one","kind":"ssh","username":"root","secret":"x-password"}`)
	if _, body := ch.getPage(t, ch.root, base+"old-credentials?days=1"); strings.Contains(body, "new one") {
		t.Errorf("a new credential is listed: %s", body)
	}
}
