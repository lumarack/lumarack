package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/directory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// fakeDirectory is a scripted directory service: alice's password is "right".
type fakeDirectory struct {
	auth  *fakeAuth
	err   error // answered instead of a sign-in or link
	calls int
	got   directory.Change
	kicks int
	res   directory.TestResult
}

func (f *fakeDirectory) check(login string, password []byte) error {
	f.calls++
	switch {
	case f.err != nil:
		return f.err
	case !strings.EqualFold(login, "alice") || string(password) != "right":
		return &directory.Refusal{Reason: "wrong_password"}
	}
	return nil
}

func (f *fakeDirectory) Public(context.Context) (string, bool, error) { return "Corp", true, nil }

func (f *fakeDirectory) SignIn(_ context.Context, login string, password []byte, _ string) (auth.LoginResult, error) {
	if err := f.check(login, password); err != nil {
		return auth.LoginResult{}, err
	}
	token, s := f.auth.newSession("alice", false)
	return auth.LoginResult{Token: token, Session: s}, nil
}

func (f *fakeDirectory) Config(context.Context) (directory.View, error) {
	return directory.View{Config: directory.Config{Name: "Corp"}, Configured: true, HasSecret: true, Issuer: "directory:x"}, nil
}

func (f *fakeDirectory) Configure(_ context.Context, _ string, ch directory.Change) error {
	ch.Secret = []byte(string(ch.Secret))
	f.got = ch
	return f.err
}

func (f *fakeDirectory) Remove(context.Context, string) error { return f.err }

func (f *fakeDirectory) Test(_ context.Context, _ string, ch directory.Change, _ string, _ []byte) (directory.TestResult, error) {
	f.got = ch
	return f.res, f.err
}

func (f *fakeDirectory) FindUser(context.Context, string) (*directory.Found, error) {
	return nil, f.err
}

func (f *fakeDirectory) FindGroups(context.Context, string) ([]directory.Group, error) {
	return nil, f.err
}

func (f *fakeDirectory) VerifyOwner(_ context.Context, _ string, password []byte) error {
	if string(password) != "mine" {
		return auth.ErrInvalidCredentials
	}
	return nil
}

func (f *fakeDirectory) Link(_ context.Context, _, _, login string, password []byte) error {
	return f.check(login, password)
}

func (f *fakeDirectory) Kick() { f.kicks++ }

type fakeMappings struct{ list []rbac.Mapping }

func (f *fakeMappings) Mappings(context.Context) ([]rbac.Mapping, error) { return f.list, nil }

func (f *fakeMappings) CreateMapping(_ context.Context, _ string, m rbac.Mapping) (rbac.Mapping, error) {
	m.ID = fmt.Sprint(len(f.list))
	f.list = append(f.list, m)
	return m, nil
}

func (f *fakeMappings) DeleteMapping(context.Context, string, string) error { return rbac.ErrNotFound }

func (f *fakeMappings) GroupAdmins(context.Context) (map[string][]string, error) { return nil, nil }

func directoryHarness(t *testing.T) (harness, *fakeDirectory, *fakeMappings) {
	t.Helper()
	fa := &fakeAuth{password: "right"}
	fd, fm := &fakeDirectory{auth: fa}, &fakeMappings{}
	c := &testClock{t: testHarnessTime}
	cfg := testConfig(fstest.MapFS{})
	cfg.Auth, cfg.Now, cfg.Directory, cfg.GroupMappings = fa, c.now, fd, fm
	cfg.RBAC = &fakeRBAC{grants: map[string]map[string]bool{"u-root": {"manage_settings": true, "manage_users": true}}}
	ev := &eventRecorder{}
	cfg.AuthEvents = ev
	return harness{h: NewServer(cfg).Handler(), auth: fa, clock: c, events: ev}, fd, fm
}

func TestDirectoryLogin(t *testing.T) {
	t.Parallel()
	h, fd, _ := directoryHarness(t)
	try := func(name, password string) (int, string, bool) {
		rec := h.do(t, req{method: "POST", path: "/api/login/directory", body: fmt.Sprintf(`{"username":%q,"password":%q}`, name, password)})
		return rec.Code, rec.Body.String(), sessionCookie(t, rec) != nil
	}
	if code, body, in := try("alice", "right"); code != 200 || !in || !strings.Contains(body, `"username":"alice"`) {
		t.Fatalf("login = %d %s", code, body)
	}
	// An answer that is no refusal costs the user nothing, and its text stays
	// here.
	for _, tc := range []struct {
		err  error
		want int
	}{
		{&directory.Problem{Code: directory.CodeConnect}, http.StatusBadGateway},
		{directory.ErrBusy, http.StatusServiceUnavailable},
		{directory.ErrOff, http.StatusNotFound},
		{vault.ErrSealed, http.StatusLocked},
		{errors.New("boom SECRET"), http.StatusInternalServerError},
		{&directory.Refusal{Reason: directory.ReasonUsername, Accepted: true}, http.StatusForbidden},
	} {
		fd.err = tc.err
		if code, body, in := try("alice", "right"); code != tc.want || in || strings.Contains(body, "SECRET") {
			t.Errorf("%v: %d %s", tc.err, code, body)
		}
	}
	fd.err = nil
	// Wrong passwords are slowed and locked like local ones, whatever the
	// case of the name, and without touching the local login of that name.
	calls := fd.calls
	last := 0
	for i := range 8 {
		h.clock.advance(5 * time.Second) // past the short waits
		last, _, _ = try([]string{"alice", "Alice"}[i%2], "wrong")
	}
	if last != http.StatusTooManyRequests || fd.calls-calls != pairPolicy.lockAfter {
		t.Errorf("last = %d after %d tries", last, fd.calls-calls)
	}
	if got := h.events.results(ActionDirectoryLogin); len(got) == 0 {
		t.Error("nothing was reported")
	}
	h.auth.loginUser = "alice"
	if rec := h.do(t, req{method: "POST", path: "/api/login", body: `{"username":"alice","password":"right"}`}); rec.Code != 200 {
		t.Errorf("local login = %d", rec.Code)
	}
}

func TestDirectoryLink(t *testing.T) {
	t.Parallel()
	h, fd, _ := directoryHarness(t)
	token, _ := h.auth.newSession("al", false)
	link := func(own, password string) int {
		return h.do(t, req{method: "POST", path: "/api/auth/directory/link", cookie: token,
			body: fmt.Sprintf(`{"password":%q,"username":"alice","directoryPassword":%q}`, own, password)}).Code
	}
	if code := link("not mine", "right"); code != http.StatusForbidden || fd.calls != 0 {
		t.Errorf("wrong own password = %d, %d directory calls", code, fd.calls)
	}
	if code := link("mine", "wrong"); code != http.StatusForbidden {
		t.Errorf("wrong directory password = %d", code)
	}
	if code := link("mine", "right"); code != http.StatusNoContent {
		t.Errorf("link = %d", code)
	}
	for err, want := range map[error]int{auth.ErrIdentityTaken: 409, auth.ErrAlreadyLinked: 409, auth.ErrSessionInvalid: 401} {
		fd.err = err
		if code := link("mine", "right"); code != want {
			t.Errorf("%v = %d", err, code)
		}
	}
}

func TestDirectoryAdmin(t *testing.T) {
	t.Parallel()
	h, fd, fm := directoryHarness(t)
	admin, _ := h.auth.newSession("root", true)
	user, _ := h.auth.newSession("op", false)
	do := func(method, path, body, cookie string) (int, string) {
		rec := h.do(t, req{method: method, path: path, body: body, cookie: cookie})
		return rec.Code, rec.Body.String()
	}
	for _, r := range [][2]string{{"GET", "/api/admin/directory"}, {"PUT", "/api/admin/directory"}, {"DELETE", "/api/admin/directory"},
		{"POST", "/api/admin/directory/test"}, {"POST", "/api/admin/directory/find-user"}, {"POST", "/api/admin/directory/find-groups"},
		{"GET", "/api/admin/group-mappings"}, {"POST", "/api/admin/group-mappings"}, {"DELETE", "/api/admin/group-mappings/x"}} {
		body := ""
		if r[0] != "GET" {
			body = "{}"
		}
		if code, _ := do(r[0], r[1], body, user); code != http.StatusForbidden {
			t.Errorf("%s %s as a user = %d", r[0], r[1], code)
		}
		if code, _ := do(r[0], r[1], body, ""); code != http.StatusUnauthorized {
			t.Errorf("%s %s without a session = %d", r[0], r[1], code)
		}
	}
	code, body := do("PUT", "/api/admin/directory", `{"name":"Corp","servers":["dc.test:636"],"bindPassword":"hush hush"}`, admin)
	if code != 200 || strings.Contains(body, "hush") || !strings.Contains(body, `"hasSecret":true`) || string(fd.got.Secret) == "" ||
		fd.got.Servers[0] != "dc.test:636" {
		t.Errorf("configure = %d %s", code, body)
	}
	fd.err = fmt.Errorf("%w: the domain", directory.ErrInvalid)
	if code, body := do("PUT", "/api/admin/directory", `{}`, admin); code != 400 || !strings.Contains(body, "Check this: the domain.") {
		t.Errorf("invalid = %d %s", code, body)
	}
	fd.err = nil

	const mapping = `{"provider":%q,"groupKey":"S-1-5-32-1","groupName":"Ops","workspaceId":%q,"role":%q%s}`
	for _, tc := range []struct {
		provider, ws, role, more string
		want                     int
	}{
		{"directory", "w", "operator", "", 201},
		{"directory", "", "instance_admin", "", 400},
		{"directory", "w", "operator", `,"confirmInstanceAdmin":true`, 400},
		{"directory", "", "instance_admin", `,"confirmInstanceAdmin":true`, 201},
		{"other", "w", "operator", "", 400},
	} {
		if code, body := do("POST", "/api/admin/group-mappings", fmt.Sprintf(mapping, tc.provider, tc.ws, tc.role, tc.more), admin); code != tc.want {
			t.Errorf("%+v = %d %s", tc, code, body)
		}
	}
	if len(fm.list) != 2 || fd.kicks != 2 {
		t.Errorf("%d mappings, %d rechecks", len(fm.list), fd.kicks)
	}
	if code, _ := do("DELETE", "/api/admin/group-mappings/x", "", admin); code != 404 {
		t.Errorf("deleting an unknown one = %d", code)
	}
	// A test names the groups with a role here and only counts the others.
	fd.res = directory.TestResult{Steps: []directory.Step{{Name: "connect"}}, Groups: []string{"S-1-5-32-1", "S-1-5-32-9"}}
	code, body = do("POST", "/api/admin/directory/test", `{"testUser":"alice","testPassword":"hush"}`, admin)
	if code != 200 || !strings.Contains(body, `"groupCount":2`) || strings.Contains(body, "S-1-5-32-9") || strings.Contains(body, "hush") {
		t.Errorf("test = %d %s", code, body)
	}
}

// An instance admin through a group is shown the administration.
func TestSessionOfGroupAdmin(t *testing.T) {
	t.Parallel()
	h, _, _ := directoryHarness(t)
	token, _ := h.auth.newSession("root", false)
	if rec := h.do(t, req{method: "GET", path: "/api/session", cookie: token}); !strings.Contains(rec.Body.String(), `"instanceAdmin":true`) {
		t.Errorf("session = %s", rec.Body)
	}
}

func TestDirectoryBodiesAreRedacted(t *testing.T) {
	t.Parallel()
	hush := "hush"
	for _, v := range []any{directoryBody{BindPassword: "hush", TestPassword: "hush"}, hostLoginBody{Secret: &hush}, loginTestBody{Secret: &hush},
		directoryLinkBody{linkBody: linkBody{Password: "hush"}, DirectoryPassword: "hush"}} {
		j, _ := json.Marshal(v)
		var log strings.Builder
		slog.New(slog.NewTextHandler(&log, nil)).Info("x", "v", v)
		if out := fmt.Sprintf("%v %+v %#v %s %d ", v, v, v, v, v) + string(j) + log.String(); strings.Contains(out, "hush") {
			t.Errorf("%T shows a password: %s", v, out)
		}
	}
}
