package api

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
)

// newUserHarness is the org harness with the real user and membership
// services. Sessions are fakeAuth's; see TestUserManagementAcceptance for
// real ones.
func newUserHarness(t *testing.T) orgHarness {
	t.Helper()
	return newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		cfg.Users, cfg.Members = auth.New(db.DB, nil, log), authz
		cfg.SSOProviders = fakeProviders{"corp": "https://login.example.com/realms/ops"}
	})
}

// fakeProviders maps provider IDs to issuers, as the OIDC config will.
type fakeProviders map[string]string

func (f fakeProviders) Issuer(id string) (string, bool) {
	iss, ok := f[id]
	return iss, ok
}

// auditTail returns "action result user target workspace details" for the
// audit events whose action starts with prefix.
func (oh orgHarness) auditTail(t *testing.T, prefix string) []string {
	t.Helper()
	rows, err := oh.db.QueryContext(t.Context(), `SELECT action || ' ' || result || ' ' || coalesce(user_id, '-') || ' ' ||
		target || ' ' || coalesce(workspace_id, '-') || ' ' || details FROM audit_events WHERE action LIKE ? || '%' ORDER BY seq`, prefix)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// Every new route answers 401 without a session, 403 without the
// permission and 404 to non-members, as declared.
func TestUserRoutesAccess(t *testing.T) {
	t.Parallel()
	oh := newUserHarness(t)
	a, b := oh.a.ID, oh.b.ID
	routes := []struct {
		method, path, body string
		// codes for: no session, ops (operator of A), other (admin of B), root
		// (instance admin, no membership)
		want [4]int
	}{
		{"GET", "/api/admin/users", "", [4]int{401, 403, 403, 200}},
		{"POST", "/api/admin/users", `{"username":"new1"}`, [4]int{401, 403, 403, 201}},
		{"POST", "/api/admin/users/u-ops/reset-password", "", [4]int{401, 403, 403, 200}},
		{"PUT", "/api/admin/users/u-ops/instance-admin", `{"instanceAdmin":false}`, [4]int{401, 403, 403, 204}},
		{"PUT", "/api/admin/users/u-viewer/disabled", `{"disabled":false}`, [4]int{401, 403, 403, 204}},
		{"PUT", "/api/admin/users/u-viewer/identity", `{"provider":"corp","subject":"s-1"}`, [4]int{401, 403, 403, 204}},
		{"DELETE", "/api/admin/users/u-viewer/identity", "", [4]int{401, 403, 403, 204}},
		{"GET", "/api/admin/password-login", "", [4]int{401, 403, 403, 200}},
		{"PUT", "/api/admin/password-login", `{"mode":"all"}`, [4]int{401, 403, 403, 200}},
		{"GET", "/api/admin/workspaces/" + a + "/members", "", [4]int{401, 403, 403, 200}},
		{"PUT", "/api/admin/workspaces/" + a + "/members/u-viewer", `{"role":"viewer"}`, [4]int{401, 403, 403, 204}},
		{"DELETE", "/api/admin/workspaces/" + b + "/members/u-ops", "", [4]int{401, 403, 403, 404}},
		{"GET", "/api/workspaces/" + a + "/members", "", [4]int{401, 403, 404, 404}},
		{"PUT", "/api/workspaces/" + a + "/members/u-viewer", `{"role":"viewer"}`, [4]int{401, 403, 404, 404}},
		{"DELETE", "/api/workspaces/" + a + "/members/u-viewer", "", [4]int{401, 403, 404, 404}},
		{"GET", "/api/workspaces/" + b + "/members", "", [4]int{401, 404, 200, 404}},
	}
	for _, rt := range routes {
		for i, tok := range []string{"", oh.ops, oh.otherTeam, oh.root} {
			rec := oh.do(t, req{method: rt.method, path: rt.path, body: rt.body, cookie: tok})
			if rec.Code != rt.want[i] {
				t.Errorf("%s %s as #%d: %d %s, want %d", rt.method, rt.path, i, rec.Code, rec.Body, rt.want[i])
			}
		}
	}
}

func TestUserEndpoints(t *testing.T) {
	t.Parallel()
	oh := newUserHarness(t)

	rec := oh.do(t, req{method: "POST", path: "/api/admin/users", cookie: oh.root, body: `{"username":"carol"}`})
	if rec.Code != http.StatusCreated || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create: %d %q %s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body)
	}
	created := decodeInto[oneTimeJSON](t, rec.Body.Bytes())
	if created.User.Username != "carol" || !created.User.PasswordChangeRequired || created.User.InstanceAdmin || len(created.Password) != 39 {
		t.Fatalf("created %+v", created)
	}
	for _, c := range []struct {
		body string
		want int
	}{{`{"username":"CAROL"}`, 409}, {`{"username":"a b"}`, 400}, {`{"username":"x","admin":true}`, 400}} {
		if rec := oh.do(t, req{method: "POST", path: "/api/admin/users", cookie: oh.root, body: c.body}); rec.Code != c.want {
			t.Errorf("create %s: %d, want %d", c.body, rec.Code, c.want)
		}
	}

	rec = oh.do(t, req{method: "GET", path: "/api/admin/users", cookie: oh.root})
	list := decodeInto[struct{ Users []adminUserJSON }](t, rec.Body.Bytes())
	if len(list.Users) != 5 || list.Users[0].Username != "carol" {
		t.Fatalf("users %+v", list.Users)
	}

	path := "/api/admin/users/" + created.User.ID + "/reset-password"
	rec = oh.do(t, req{method: "POST", path: path, cookie: oh.root})
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body)
	}
	if reset := decodeInto[oneTimeJSON](t, rec.Body.Bytes()); reset.Password == created.Password || reset.User.ID != created.User.ID {
		t.Fatalf("reset %+v", reset)
	}
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/api/admin/users/u-root/reset-password", "", 409},
		{"POST", "/api/admin/users/ghost/reset-password", "", 404},
		{"POST", "/api/admin/users/" + strings.Repeat("x", 65) + "/reset-password", "", 404},
		{"PUT", "/api/admin/users/u-root/instance-admin", `{"instanceAdmin":false}`, 409},
		{"PUT", "/api/admin/users/u-ops/instance-admin", `{}`, 400},
		{"PUT", "/api/admin/users/ghost/instance-admin", `{"instanceAdmin":true}`, 404},
	} {
		if rec := oh.do(t, req{method: c.method, path: c.path, body: c.body, cookie: oh.root}); rec.Code != c.want {
			t.Errorf("%s %s: %d %s, want %d", c.method, c.path, rec.Code, rec.Body, c.want)
		}
	}
	rows := oh.auditTail(t, "user.")
	if len(rows) != 8 { // malformed requests (400, overlong ID) are refused before the service
		t.Fatalf("user events:\n%s", strings.Join(rows, "\n"))
	}
	for _, r := range rows {
		if strings.Contains(r, created.Password) {
			t.Fatal("one-time password in the audit log")
		}
	}
}

// The lifecycle routes map every refusal to its answer; the issuer comes
// from the provider configuration, never from the request (T10.3a).
func TestUserLifecycleEndpoints(t *testing.T) {
	t.Parallel()
	oh := newUserHarness(t)
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"PUT", "/api/admin/users/u-ops/disabled", `{}`, 400},
		{"PUT", "/api/admin/users/ghost/disabled", `{"disabled":true}`, 404},
		{"PUT", "/api/admin/users/u-root/disabled", `{"disabled":true}`, 409},
		{"PUT", "/api/admin/users/u-ops/identity", `{"provider":"other","subject":"s"}`, 400},
		{"PUT", "/api/admin/users/u-ops/identity", `{"provider":"corp","subject":"s","issuer":"https://evil.example"}`, 400},
		{"PUT", "/api/admin/users/u-ops/identity", `{"provider":"corp","subject":""}`, 400},
		{"PUT", "/api/admin/users/u-ops/identity", `{"provider":"corp","subject":"s-ops"}`, 204},
		{"PUT", "/api/admin/users/u-viewer/identity", `{"provider":"corp","subject":"s-ops"}`, 409},
		{"DELETE", "/api/admin/users/u-viewer/identity", "", 409},
		{"DELETE", "/api/admin/users/ghost/identity", "", 404},
		{"PUT", "/api/admin/password-login", `{"mode":"nobody"}`, 400},
		// The harness's users have no passwords: no break-glass admin.
		{"PUT", "/api/admin/password-login", `{"mode":"admins_only"}`, 409},
		{"PUT", "/api/admin/users/u-ops/disabled", `{"disabled":true}`, 204},
	} {
		if rec := oh.do(t, req{method: c.method, path: c.path, body: c.body, cookie: oh.root}); rec.Code != c.want {
			t.Errorf("%s %s %s: %d %s, want %d", c.method, c.path, c.body, rec.Code, rec.Body, c.want)
		}
	}
	rec := oh.do(t, req{method: "GET", path: "/api/admin/users", cookie: oh.root})
	list := decodeInto[struct{ Users []adminUserJSON }](t, rec.Body.Bytes())
	var ops adminUserJSON
	for _, u := range list.Users {
		if u.ID == "u-ops" {
			ops = u
		}
	}
	if !ops.Disabled || ops.Identity == nil || *ops.Identity != (identityJSON{Provider: "corp",
		Issuer: "https://login.example.com/realms/ops", Subject: "s-ops"}) {
		t.Fatalf("listed %+v", ops)
	}
	rec = oh.do(t, req{method: "GET", path: "/api/admin/password-login", cookie: oh.root})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"mode":"all"`) {
		t.Fatalf("password login: %d %s", rec.Code, rec.Body)
	}
}

// Without a configured provider, nothing can be linked.
func TestLinkWithoutProviders(t *testing.T) {
	t.Parallel()
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		cfg.Users, cfg.Members = auth.New(db.DB, nil, log), authz
	})
	rec := oh.do(t, req{method: "PUT", path: "/api/admin/users/u-ops/identity", cookie: oh.root,
		body: `{"provider":"corp","subject":"s"}`})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("link: %d %s", rec.Code, rec.Body)
	}
}

// Disabling a user over the API ends their real session before their next
// request, and their password login gets the wrong-password answer
// (T10.3 decision 5, T14).
func TestDisableRefusesNextRequest(t *testing.T) {
	t.Parallel()
	var users *auth.Service
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		users = auth.New(db.DB, nil, log)
		cfg.Auth, cfg.Users, cfg.Members = users, users, authz
	})
	ctx := t.Context()
	pw := []byte("a long enough password")
	if _, err := users.CreateUser(ctx, auth.NewUser{Username: "boss", Password: pw, InstanceAdmin: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := users.CreateUser(ctx, auth.NewUser{Username: "eve", Password: pw}); err != nil {
		t.Fatal(err)
	}
	boss, _, err := users.Login(ctx, "boss", pw, "")
	if err != nil {
		t.Fatal(err)
	}
	eve, eveSess, err := users.Login(ctx, "eve", pw, "")
	if err != nil {
		t.Fatal(err)
	}
	if rec := oh.do(t, req{method: "GET", path: "/api/session", cookie: eve}); rec.Code != http.StatusOK {
		t.Fatalf("eve before: %d", rec.Code)
	}
	rec := oh.do(t, req{method: "PUT", path: "/api/admin/users/" + eveSess.User.ID + "/disabled", cookie: boss, body: `{"disabled":true}`})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "GET", path: "/api/session", cookie: eve}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("eve after: %d", rec.Code)
	}
	rec = oh.do(t, req{method: "POST", path: "/api/login", body: `{"username":"eve","password":"a long enough password"}`})
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "username or password is wrong") {
		t.Fatalf("login while disabled: %d %s", rec.Code, rec.Body)
	}
}

// A workspace admin manages their own workspace's members, by exact
// username, and nothing outside it.
func TestWorkspaceAdminMembers(t *testing.T) {
	t.Parallel()
	oh := newUserHarness(t)
	base := "/api/workspaces/" + oh.b.ID + "/members"
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"PUT", base + "/U-OPS", `{"role":"viewer"}`, 204},
		{"PUT", base + "/u-ops", `{"role":"operator"}`, 204},
		{"PUT", base + "/u-ops", `{"role":"owner"}`, 400},
		{"PUT", base + "/u-op", `{"role":"viewer"}`, 404},
		// An invalid role is refused before the lookup: no answer tells
		// whether a username exists without adding them.
		{"PUT", base + "/u-op", `{"role":"x"}`, 400},
		{"PUT", base + "/u-ops", `{"role":"viewer","workspace":"` + oh.a.ID + `"}`, 400},
		{"DELETE", base + "/u-viewer", "", 404},
		{"GET", "/api/admin/workspaces/" + oh.a.ID + "/members", "", 403},
		{"PUT", "/api/admin/users/u-other/instance-admin", `{"instanceAdmin":true}`, 403},
	} {
		if rec := oh.do(t, req{method: c.method, path: c.path, body: c.body, cookie: oh.otherTeam}); rec.Code != c.want {
			t.Errorf("%s %s %s: %d %s, want %d", c.method, c.path, c.body, rec.Code, rec.Body, c.want)
		}
	}
	rec := oh.do(t, req{method: "GET", path: base, cookie: oh.otherTeam})
	got := decodeInto[struct{ Members []memberJSON }](t, rec.Body.Bytes())
	if len(got.Members) != 2 || !reflect.DeepEqual(got.Members[0], memberJSON{UserID: "u-ops", Username: "u-ops", Role: "operator"}) ||
		got.Members[1].Username != "u-other" {
		t.Fatalf("members %+v", got.Members)
	}
	// Workspace A is unchanged: u-ops is still its operator.
	members, err := rbac.New(oh.db.DB, audit.New(oh.db.DB)).Members(t.Context(), oh.a.ID)
	if err != nil || len(members) != 2 || members[0].Role != rbac.RoleOperator {
		t.Fatalf("A members %+v, %v", members, err)
	}
	if rec := oh.do(t, req{method: "DELETE", path: base + "/u-ops", cookie: oh.otherTeam}); rec.Code != 204 {
		t.Fatalf("remove: %d", rec.Code)
	}
	ws := oh.b.ID
	want := []string{
		"membership.set success u-other user:u-ops " + ws + ` {"role":"viewer"}`,
		"membership.set success u-other user:u-ops " + ws + ` {"role":"operator"}`,
		"membership.set failure u-other user " + ws + ` {"error":"role must be admin, operator or viewer","role":"owner","username":"u-ops"}`,
		"membership.set failure u-other user " + ws + ` {"error":"user, workspace or membership not found","username":"u-op"}`,
		"membership.set failure u-other user " + ws + ` {"error":"role must be admin, operator or viewer","role":"x","username":"u-op"}`,
		"membership.remove failure u-other user:u-viewer " + ws + ` {"error":"user, workspace or membership not found"}`,
		"membership.remove success u-other user:u-ops " + ws + " {}",
	}
	rows := oh.auditTail(t, "membership.")
	rows = rows[len(rows)-len(want):] // after the harness's own setup
	if strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
}

// A role changed in place applies to the same session's next request,
// without a new login (T14): an operator demoted to viewer can still read
// but no longer write.
func TestRoleDemotionAppliesToNextRequest(t *testing.T) {
	t.Parallel()
	oh := newUserHarness(t)
	folders := "/api/workspaces/" + oh.a.ID + "/folders"
	member := "/api/admin/workspaces/" + oh.a.ID + "/members/u-root"
	if rec := oh.do(t, req{method: "PUT", path: member, cookie: oh.root, body: `{"role":"operator"}`}); rec.Code != 204 {
		t.Fatalf("join as operator: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "POST", path: folders, cookie: oh.root, body: `{"name":"before"}`}); rec.Code != http.StatusCreated {
		t.Fatalf("operator write: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "PUT", path: member, cookie: oh.root, body: `{"role":"viewer"}`}); rec.Code != 204 {
		t.Fatalf("demote: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "POST", path: folders, cookie: oh.root, body: `{"name":"after"}`}); rec.Code != http.StatusForbidden {
		t.Fatalf("write after demotion: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "GET", path: folders, cookie: oh.root}); rec.Code != http.StatusOK {
		t.Fatalf("read after demotion: %d", rec.Code)
	}
}

// An instance admin manages any workspace's members without a membership;
// adding themselves is audited as such and only then grants access.
func TestInstanceAdminMembers(t *testing.T) {
	t.Parallel()
	oh := newUserHarness(t)
	folders := "/api/workspaces/" + oh.a.ID + "/folders"
	if rec := oh.do(t, req{method: "GET", path: folders, cookie: oh.root}); rec.Code != 404 {
		t.Fatalf("implicit access: %d", rec.Code)
	}
	path := "/api/admin/workspaces/" + oh.a.ID + "/members/u-root"
	if rec := oh.do(t, req{method: "PUT", path: path, cookie: oh.root, body: `{"role":"viewer"}`}); rec.Code != 204 {
		t.Fatalf("add self: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "GET", path: folders, cookie: oh.root}); rec.Code != 200 {
		t.Fatalf("after joining: %d", rec.Code)
	}
	if rows := oh.auditTail(t, "membership.set"); rows[len(rows)-1] !=
		"membership.set success u-root user:u-root "+oh.a.ID+` {"role":"viewer","self":true}` {
		t.Fatalf("event %q", rows[len(rows)-1])
	}
	if rec := oh.do(t, req{method: "DELETE", path: path, cookie: oh.root}); rec.Code != 204 {
		t.Fatalf("leave: %d", rec.Code)
	}
	// Taking effect on the next request (T14), without ending sessions.
	if rec := oh.do(t, req{method: "GET", path: folders, cookie: oh.root}); rec.Code != 404 {
		t.Fatalf("after leaving: %d", rec.Code)
	}
	for _, p := range []string{"/api/admin/workspaces/nope/members", "/api/admin/workspaces/nope/members/u-ops"} {
		for _, m := range []string{"GET", "PUT", "DELETE"} {
			if m == "GET" && strings.HasSuffix(p, "u-ops") {
				continue
			}
			if rec := oh.do(t, req{method: m, path: p, cookie: oh.root, body: `{"role":"viewer"}`}); rec.Code != 404 {
				t.Errorf("%s %s: %d", m, p, rec.Code)
			}
		}
	}
}

// The T2.1c acceptance check with real sessions: an instance admin creates
// a user, adds them as operator and demotes another instance admin, whose
// sessions end; every step is in the verified audit chain.
func TestUserManagementAcceptance(t *testing.T) {
	t.Parallel()
	var users *auth.Service
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		users = auth.New(db.DB, nil, log)
		cfg.Auth, cfg.Users, cfg.Members = users, users, authz
	})
	ctx := t.Context()
	pw := []byte("a long enough password")
	for _, n := range []string{"boss", "ann"} {
		if _, err := users.CreateUser(ctx, auth.NewUser{Username: n, Password: pw, InstanceAdmin: true}); err != nil {
			t.Fatal(err)
		}
	}
	boss, _, err := users.Login(ctx, "boss", pw, "")
	if err != nil {
		t.Fatal(err)
	}
	ann, annSess, err := users.Login(ctx, "ann", pw, "")
	if err != nil {
		t.Fatal(err)
	}

	rec := oh.do(t, req{method: "POST", path: "/api/admin/users", cookie: boss, body: `{"username":"dave"}`})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	dave := decodeInto[oneTimeJSON](t, rec.Body.Bytes())
	rec = oh.do(t, req{method: "PUT", path: "/api/admin/workspaces/" + oh.a.ID + "/members/dave", cookie: boss, body: `{"role":"operator"}`})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("add member: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "GET", path: "/api/admin/users", cookie: ann}); rec.Code != 200 {
		t.Fatalf("ann before demotion: %d", rec.Code)
	}
	rec = oh.do(t, req{method: "PUT", path: "/api/admin/users/" + annSess.User.ID + "/instance-admin", cookie: boss, body: `{"instanceAdmin":false}`})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("demote: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "GET", path: "/api/session", cookie: ann}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("demoted admin's session: %d", rec.Code)
	}
	if rec := oh.do(t, req{method: "GET", path: "/api/session", cookie: boss}); rec.Code != http.StatusOK {
		t.Fatalf("acting admin's session: %d", rec.Code)
	}

	rep, err := audit.New(oh.db.DB).Verify(ctx)
	if err != nil || !rep.OK() {
		t.Fatalf("verify: %+v, %v", rep, err)
	}
	var steps int
	if err := oh.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE result = 'success' AND (
		(action = 'user.create' AND target = 'user:' || ?) OR
		(action = 'membership.set' AND target = 'user:' || ? AND workspace_id = ?) OR
		(action = 'user.instance_admin' AND target = 'user:' || ?))`,
		dave.User.ID, dave.User.ID, oh.a.ID, annSess.User.ID).Scan(&steps); err != nil || steps != 3 {
		t.Fatalf("acceptance events: %d, %v", steps, err)
	}
}

// The membership routes carry the run_fleet grant (T9.3a): a workspace
// admin grants it to an operator in their own workspace, lists it, cannot
// set it on another role, and a role change clears it. An operator, even a
// granted one, cannot grant it.
func TestMemberFleetGrant(t *testing.T) {
	t.Parallel()
	oh := newUserHarness(t)
	ctx := t.Context()
	b := oh.b.ID
	authz := rbac.New(oh.db.DB, audit.New(oh.db.DB))
	if _, err := oh.db.ExecContext(ctx, `INSERT INTO users (id, username) VALUES ('u-op2', 'u-op2'), ('u-v2', 'u-v2')`); err != nil {
		t.Fatal(err)
	}
	member := func(name string) string { return "/api/workspaces/" + b + "/members/" + name }
	put := func(name, body string) int {
		t.Helper()
		return oh.do(t, req{method: "PUT", path: member(name), cookie: oh.otherTeam, body: body}).Code
	}
	granted := func(name string) bool {
		t.Helper()
		rec := oh.do(t, req{method: "GET", path: "/api/workspaces/" + b + "/members", cookie: oh.otherTeam})
		list := decodeInto[struct{ Members []memberJSON }](t, rec.Body.Bytes())
		for _, m := range list.Members {
			if m.Username == name {
				return m.Fleet
			}
		}
		t.Fatalf("%s not listed: %s", name, rec.Body)
		return false
	}
	if c := put("u-op2", `{"role":"operator","fleet":true}`); c != http.StatusNoContent || !granted("u-op2") {
		t.Fatalf("grant: %d", c)
	}
	if err := authz.Authorize(ctx, "u-op2", rbac.PermRunFleet, b); err != nil {
		t.Fatalf("granted operator: %v", err)
	}
	if c := put("u-op2", `{"role":"operator"}`); c != http.StatusNoContent || !granted("u-op2") {
		t.Fatalf("omitted fleet changed the grant: %d", c)
	}
	for _, body := range []string{`{"role":"viewer","fleet":true}`, `{"role":"admin","fleet":true}`, `{"role":"operator","fleet":"yes"}`, `{"role":"operator","fleet":1}`} {
		if c := put("u-v2", body); c != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", body, c)
		}
	}
	// false is accepted on any role and stores nothing.
	if c := put("u-v2", `{"role":"viewer","fleet":false}`); c != http.StatusNoContent || granted("u-v2") {
		t.Fatalf("fleet false on a viewer: %d", c)
	}
	if c := put("u-op2", `{"role":"viewer"}`); c != http.StatusNoContent || granted("u-op2") {
		t.Fatalf("demotion kept the grant: %d", c)
	}
	if c := put("u-op2", `{"role":"operator"}`); c != http.StatusNoContent || granted("u-op2") {
		t.Fatalf("promotion brought the grant back: %d", c)
	}
	if err := authz.Authorize(ctx, "u-op2", rbac.PermRunFleet, oh.b.ID); err == nil {
		t.Fatal("operator kept run_fleet after demotion")
	}
	// An operator of A cannot grant it in A, to anyone.
	if rec := oh.do(t, req{method: "PUT", path: "/api/workspaces/" + oh.a.ID + "/members/u-ops", cookie: oh.ops,
		body: `{"role":"operator","fleet":true}`}); rec.Code != http.StatusForbidden {
		t.Fatalf("operator granting: %d", rec.Code)
	}
	if err := authz.Authorize(ctx, "u-ops", rbac.PermRunFleet, oh.a.ID); err == nil {
		t.Fatal("operator granted itself run_fleet")
	}
	got := oh.auditTail(t, "membership.set")
	want := []string{
		`membership.set success u-other user:u-op2 ` + b + ` {"fleet":true,"fleet_granted":true,"role":"operator"}`,
		`membership.set success u-other user:u-op2 ` + b + ` {"role":"operator"}`,
		`membership.set failure u-other user ` + b + ` {"error":"only operators can be granted run_fleet","fleet":true,"role":"viewer","username":"u-v2"}`,
		`membership.set failure u-other user ` + b + ` {"error":"only operators can be granted run_fleet","fleet":true,"role":"admin","username":"u-v2"}`,
		`membership.set success u-other user:u-v2 ` + b + ` {"fleet":false,"role":"viewer"}`,
		`membership.set success u-other user:u-op2 ` + b + ` {"fleet_cleared":true,"role":"viewer"}`,
		`membership.set success u-other user:u-op2 ` + b + ` {"role":"operator"}`,
	}
	if len(got) < len(want) || strings.Join(got[len(got)-len(want):], "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant to end with:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Instance admins set the grant through the admin route too (T9.3a).
func TestAdminMemberFleetGrant(t *testing.T) {
	t.Parallel()
	oh := newUserHarness(t)
	authz := rbac.New(oh.db.DB, audit.New(oh.db.DB))
	rec := oh.do(t, req{method: "PUT", path: "/api/admin/workspaces/" + oh.a.ID + "/members/u-ops", cookie: oh.root,
		body: `{"role":"operator","fleet":true}`})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("grant: %d %s", rec.Code, rec.Body)
	}
	if err := authz.Authorize(t.Context(), "u-ops", rbac.PermRunFleet, oh.a.ID); err != nil {
		t.Fatalf("granted operator: %v", err)
	}
	rec = oh.do(t, req{method: "GET", path: "/api/admin/workspaces/" + oh.a.ID + "/members", cookie: oh.root})
	if !strings.Contains(rec.Body.String(), `"username":"u-ops","role":"operator","fleet":true`) {
		t.Fatalf("list: %s", rec.Body)
	}
	got := oh.auditTail(t, "membership.set")
	if last := got[len(got)-1]; last != `membership.set success u-root user:u-ops `+oh.a.ID+` {"fleet":true,"fleet_granted":true,"role":"operator"}` {
		t.Fatalf("event: %s", last)
	}
}

// The member list marks single sign-on accounts with their provider
// (T10.3 review M3).
func TestMembersCarryProvider(t *testing.T) {
	t.Parallel()
	oh := newUserHarness(t)
	if _, err := oh.db.ExecContext(t.Context(), `UPDATE users SET external_provider = 'corp',
		external_issuer = 'https://login.example.com', external_subject = 's1' WHERE id = 'u-ops'`); err != nil {
		t.Fatal(err)
	}
	base := "/api/workspaces/" + oh.b.ID + "/members"
	if rec := oh.do(t, req{method: "PUT", path: base + "/u-ops", body: `{"role":"viewer"}`, cookie: oh.otherTeam}); rec.Code != 204 {
		t.Fatalf("add: %d %s", rec.Code, rec.Body)
	}
	rec := oh.do(t, req{method: "GET", path: base, cookie: oh.otherTeam})
	got := decodeInto[struct{ Members []memberJSON }](t, rec.Body.Bytes())
	for _, m := range got.Members {
		switch m.Username {
		case "u-ops":
			if m.Provider != "corp" {
				t.Errorf("u-ops = %+v", m)
			}
		default:
			if m.Provider != "" {
				t.Errorf("%s = %+v", m.Username, m)
			}
		}
	}
	if !strings.Contains(rec.Body.String(), `"provider":"corp"`) {
		t.Fatalf("body = %s", rec.Body)
	}
}
