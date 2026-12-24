package api

import (
	"context"
	"encoding/csv"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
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
	if rows[0][12] != "intact" || rows[1][12] != "true" {
		t.Errorf("intact: %q", rows)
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

// A downloaded file can be checked: oldest first, the events of other
// workspaces counted as missing (T17, T178).
func TestAuditExportVerifies(t *testing.T) {
	t.Parallel()
	ch := newCredentialHarness(t)
	for _, tc := range []struct {
		path    string
		partial bool
	}{{"/api/admin/audit/export?format=json", false}, {"/api/workspaces/" + ch.b.ID + "/audit/export?format=json", true}} {
		code, body := ch.getPage(t, ch.root, tc.path)
		if tc.partial {
			code, body = ch.getPage(t, ch.otherTeam, tc.path)
		}
		rep, err := audit.VerifyPartialExport(strings.NewReader(body))
		if code != 200 || err != nil || !rep.OK() || rep.Events < 1 {
			t.Fatalf("%s: %d %+v %v", tc.path, code, rep, err)
		}
		if rep, err = audit.VerifyExport(strings.NewReader(body)); !tc.partial && (err != nil || !rep.OK() || rep.Events < 2) {
			t.Fatalf("whole log: %+v %v", rep, err)
		}
	}
}

// Reading the whole instance's log is recorded, once an hour, and an export
// that fails or is refused is as well (T177, T178).
func TestAuditReadsAreRecorded(t *testing.T) {
	t.Parallel()
	ch := newCredentialHarness(t)
	log := audit.New(ch.db.DB)
	count := func(action, result string) int {
		t.Helper()
		n, err := log.CountUpTo(t.Context(), audit.InstanceView(), audit.Filter{Action: action, Result: result}, 100)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for range 3 {
		if code, _ := ch.getPage(t, ch.root, "/api/admin/audit"); code != 200 {
			t.Fatal(code)
		}
	}
	if n := count(ActionAuditView, "success"); n != 1 {
		t.Errorf("%d view events", n)
	}
	if code, _ := ch.getPage(t, ch.root, "/api/workspaces/"+ch.a.ID+"/reports/quiet-hosts/csv"); code != 200 || count(ActionReportExport, "success") != 1 {
		t.Errorf("report: %d, %d events", code, count(ActionReportExport, "success"))
	}
}

// oneExport is an audit log of n equal events. during runs before the rows.
type oneExport struct {
	AuditReader
	n, count  int
	during    func()
	appendErr error
	events    []audit.Event
}

func (o *oneExport) Append(_ context.Context, e audit.Event) error {
	if o.appendErr != nil {
		return o.appendErr
	}
	o.events = append(o.events, e)
	return nil
}
func (o *oneExport) Head(context.Context) (audit.Head, error) { return audit.Head{Seq: 1}, nil }
func (o *oneExport) CountUpTo(context.Context, audit.View, audit.Filter, int) (int, error) {
	return o.count, nil
}
func (o *oneExport) Each(_ context.Context, _ audit.View, _ audit.Filter, _ int64, fn func(audit.Found) error) error {
	o.during()
	for range o.n {
		if err := fn(audit.Found{}); err != nil {
			return err
		}
	}
	return nil
}

type authzFunc func() error

func (f authzFunc) Authorize(context.Context, string, rbac.Permission, string) error { return f() }

// An export stops when its session or right ends, is not sent without its
// event, and is refused when it is too long (T4, T14, T178).
func TestAuditExportFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		count           int
		appendErr       error
		session, right  error
		code            int
		aborted         bool
		result, details string
	}{
		{"whole", 5, nil, nil, nil, 200, false, "success", ""},
		{"logged out", 5, nil, auth.ErrSessionInvalid, nil, 200, true, "failure", "revoked"},
		{"demoted", 5, nil, nil, rbac.ErrForbidden, 200, true, "failure", "revoked"},
		{"too many", audit.MaxExport + 1, nil, nil, nil, 400, false, "failure", "too_many"},
		{"no event", 5, errors.New("disk"), nil, nil, 500, false, "", ""},
	} {
		var session, right error
		log := &oneExport{n: recheckRows + 1, count: tc.count, appendErr: tc.appendErr}
		log.during = func() { session, right = tc.session, tc.right }
		h := newAuditHandlers(log, authzFunc(func() error { return right }), time.Now, slog.New(slog.DiscardHandler))
		ctx := context.WithValue(t.Context(), sessionKey{}, auth.Session{User: auth.User{ID: "u"}})
		ctx = context.WithValue(ctx, liveKey{}, liveSession{check: func(context.Context, bool) (auth.Session, error) {
			return auth.Session{}, session
		}})
		rec, aborted := httptest.NewRecorder(), false
		func() {
			defer func() { aborted = recover() != nil }()
			h.export(instance(rbac.PermViewInstanceAudit), instanceAudit)(rec, httptest.NewRequestWithContext(ctx, "GET", "/?format=csv", nil))
		}()
		if rec.Code != tc.code || aborted != tc.aborted {
			t.Errorf("%s: %d, aborted %v", tc.name, rec.Code, aborted)
		}
		if tc.appendErr != nil {
			if strings.Contains(rec.Body.String(), "seq,") {
				t.Errorf("%s: sent without an event", tc.name)
			}
			continue
		}
		last := log.events[len(log.events)-1]
		if got, _ := last.Details["error"].(string); last.Result != tc.result || got != tc.details {
			t.Errorf("%s: event %+v", tc.name, last)
		}
	}
}

// Nobody alone holds every slot (T178).
func TestLogSlots(t *testing.T) {
	t.Parallel()
	s := newLogSlots(3, 2)
	for i, step := range []struct {
		user string
		want bool
	}{{"a", true}, {"a", true}, {"a", false}, {"b", true}, {"c", false}} {
		if got := s.take(step.user); got != step.want {
			t.Fatalf("step %d: %v", i, got)
		}
	}
	s.release("a")
	if !s.take("c") || s.take("a") {
		t.Fatal("wrong after a release")
	}
	s.release("a")
	if len(s.held) != 2 {
		t.Fatalf("held %v", s.held)
	}
}
