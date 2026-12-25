package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/servertools"
	"github.com/lumarack/lumarack/internal/core/servertools/cron"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/store"
)

// fakeTools records what reached the service and answers err or a sample.
type fakeTools struct {
	ServerTools
	mu     sync.Mutex
	err    error
	calls  []string
	who    servertools.Caller
	edit   cron.Edit
	conf   servertools.Confirm
	query  servertools.JournalQuery
	closed []string
	sudo   string
	valid  bool
}

func (f *fakeTools) note(call string, who servertools.Caller) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls, f.who = append(f.calls, call), who
	return f.err
}

func (f *fakeTools) Policy(context.Context, string) (servertools.Mode, error) {
	return servertools.ModeView, nil
}

func (f *fakeTools) SetPolicy(_ context.Context, _, _ string, m servertools.Mode) error {
	return f.note("policy "+string(m), servertools.Caller{})
}

func (f *fakeTools) Overview(_ context.Context, who servertools.Caller) (servertools.Overview, error) {
	return servertools.Overview{Policy: servertools.ModeView, Linux: true, User: "ops", Zone: "UTC", Now: time.Unix(0, 0)}, f.note("overview", who)
}

func (f *fakeTools) Containers(_ context.Context, who servertools.Caller) ([]servertools.Container, bool, error) {
	return []servertools.Container{{ID: "x", Name: "web"}}, true, f.note("containers", who)
}

func (f *fakeTools) ChangeContainer(_ context.Context, who servertools.Caller, id, _, action string, c servertools.Confirm) error {
	f.conf = c
	return f.note(action+" "+id, who)
}

func (f *fakeTools) Journal(_ context.Context, who servertools.Caller, q servertools.JournalQuery) (servertools.Log, error) {
	f.query = q
	return servertools.Log{Lines: []servertools.LogLine{{Text: "<b>&", Priority: 3}}, Next: "s=1"}, f.note("journal", who)
}

func (f *fakeTools) EditCrontab(_ context.Context, who servertools.Caller, _ string, e cron.Edit, c servertools.Confirm) (servertools.Crontab, error) {
	f.edit, f.conf = e, c
	return servertools.Crontab{Allowed: true, Lines: []servertools.JobLine{{Kind: cron.Job, Raw: "x"}}}, f.note("edit", who)
}

func (f *fakeTools) TurnOnSudo(ctx context.Context, who servertools.Caller, password []byte, valid func(context.Context) bool) (time.Time, error) {
	f.sudo, f.valid = string(password), valid(ctx)
	return time.Time{}, f.note("sudo", who)
}

func (f *fakeTools) TurnOffSudo(who servertools.Caller, left bool) {
	_ = f.note("sudo off "+strconv.FormatBool(left), who)
}

func (f *fakeTools) SudoWait(servertools.Caller) time.Duration { return 90 * time.Second }

func (f *fakeTools) SudoHosts(context.Context, string, string) ([]servertools.SudoHost, error) {
	return []servertools.SudoHost{{HostID: "h1", Name: "web-01"}}, f.note("sudo hosts", servertools.Caller{})
}

func (f *fakeTools) AllowSudo(_ context.Context, _, _, host string, allow bool) error {
	return f.note("allow "+host+" "+strconv.FormatBool(allow), servertools.Caller{})
}

func (f *fakeTools) InstallUpdates(_ context.Context, who servertools.Caller, list []servertools.Choice, hash string, removals bool, c servertools.Confirm) error {
	f.conf = c
	return f.note("install "+list[0].Name+"="+list[0].Version+" "+hash+" "+strconv.FormatBool(removals), who)
}

func (f *fakeTools) EndSession(ref string) { f.CloseSession(ref) }

func (f *fakeTools) CloseSession(ref string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = append(f.closed, ref)
}

func TestServerToolRoutes(t *testing.T) {
	t.Parallel()
	ft := &fakeTools{}
	oh := newOrgHarnessWith(t, func(cfg *Config, _ *store.DB, _ *audit.Log, _ *rbac.Service) { cfg.ServerTools = ft })
	ws := "/api/workspaces/" + oh.a.ID
	base := ws + "/hosts/h1/endpoints/e1/tools"
	post := func(cookie, path, body string) (int, string) {
		rec := oh.do(t, req{method: "POST", path: base + path, cookie: cookie, body: body})
		if rec.Code == http.StatusOK && rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s may be cached", path)
		}
		return rec.Code, rec.Body.String()
	}

	// A viewer, a member of another workspace and a stranger get nowhere.
	for _, p := range []string{"", "/containers", "/containers/logs", "/containers/change", "/services", "/services/status",
		"/services/change", "/journal", "/cron", "/cron/check", "/cron/edit", "/cron/undo", "/cron/system", "/vitals", "/files", "/files/read",
		"/security", "/updates", "/updates/plan", "/updates/refresh", "/updates/install", "/restart", "/shut-down", "/sudo", "/sudo/off"} {
		for who, cookie := range map[string]string{"viewer": oh.viewer, "other team": oh.otherTeam, "nobody": ""} {
			if code, body := post(cookie, p, `{}`); code != http.StatusForbidden && code != http.StatusNotFound && code != http.StatusUnauthorized {
				t.Errorf("%s on %q: %d %s", who, p, code, body)
			}
		}
	}
	if len(ft.calls) != 0 {
		t.Fatalf("a refused request reached the service: %v", ft.calls)
	}
	if code, body := post(oh.ops, "", `{}`); code != http.StatusOK || !strings.Contains(body, `"user":"ops"`) {
		t.Fatalf("overview: %d %s", code, body)
	}
	if ft.who != (servertools.Caller{Session: sessionRef(oh.ops), UserID: "u-ops", WorkspaceID: oh.a.ID, HostID: "h1", EndpointID: "e1"}) {
		t.Errorf("caller %+v", ft.who)
	}
	if code, body := post(oh.ops, "/journal", `{"unit":"a.service","since":"2026-01-01T00:00:00Z","priority":4,"lines":5}`); code != http.StatusOK ||
		!strings.Contains(body, `"next":"s=1"`) || ft.query.Priority != 4 || ft.query.Since.Year() != 2026 || !ft.query.Until.IsZero() {
		t.Errorf("journal: %d %s, %+v", code, body, ft.query)
	}
	if code, body := post(oh.ops, "/cron/edit", `{"hash":"h","op":"replace","index":2,"old":"a","new":"b","confirm":{"host":"web-01"}}`); code != http.StatusOK ||
		ft.edit != (cron.Edit{Op: cron.Replace, Index: 2, Old: "a", New: "b"}) || ft.conf.Host != "web-01" {
		t.Errorf("edit: %d %s, %+v", code, body, ft.edit)
	}
	if code, _ := post(oh.ops, "/containers/change", `{"id":"x","action":"stop","delete":true}`); code != http.StatusBadRequest {
		t.Errorf("an unknown field: %d", code)
	}

	for err, want := range map[error]struct {
		status int
		code   string
	}{
		servertools.ErrDisabled:        {403, "tools_off"},
		servertools.ErrViewOnly:        {403, "view_only"},
		servertools.ErrProdUnconfirmed: {409, "prod_unconfirmed"},
		servertools.ErrCritical:        {409, "critical"},
		servertools.ErrUnknownOutcome:  {504, "unknown"},
		servertools.ErrNeedsRoot:       {403, "needs_root"},
		servertools.ErrGone:            {409, "gone"},
		sshx.ErrToolOutput:             {502, "not_understood"},
		sshx.ErrSealed:                 {423, "sealed"},
		sshx.ErrNotFound:               {404, "not_found"},
	} {
		ft.err = err
		if code, body := post(oh.ops, "/containers/change", `{"id":"x","action":"stop"}`); code != want.status || !strings.Contains(body, `"code":"`+want.code+`"`) {
			t.Errorf("%v: %d %s", err, code, body)
		}
	}
	ft.err = nil

	// The policy: every member reads it, admins set it.
	if rec := oh.do(t, req{method: "GET", path: ws + "/server-tools-policy", cookie: oh.viewer}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"view"`) {
		t.Errorf("read policy: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "PUT", path: ws + "/server-tools-policy", cookie: oh.ops, body: `{"mode":"change"}`}); rec.Code != http.StatusForbidden {
		t.Errorf("an operator set the policy: %d", rec.Code)
	}
}

func TestServerToolsLimit(t *testing.T) {
	t.Parallel()
	ft := &fakeTools{}
	oh := newOrgHarnessWith(t, func(cfg *Config, _ *store.DB, _ *audit.Log, _ *rbac.Service) {
		cfg.ServerTools = ft
		at := time.Now()
		cfg.Now = func() time.Time { return at }
	})
	path := "/api/workspaces/" + oh.a.ID + "/hosts/h1/endpoints/e1/tools"
	for range toolRequestsPerUser {
		if rec := oh.do(t, req{method: "POST", path: path, cookie: oh.ops, body: `{}`}); rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
	}
	if rec := oh.do(t, req{method: "POST", path: path, cookie: oh.ops, body: `{}`}); rec.Code != http.StatusTooManyRequests {
		t.Errorf("over the limit: %d", rec.Code)
	}
	if rec := oh.do(t, req{method: "POST", path: path + "/sudo/off", cookie: oh.ops, body: `{"left":true}`}); rec.Code != http.StatusNoContent {
		t.Errorf("forgetting a password over the limit: %d", rec.Code)
	}
}

func TestSudoRoutes(t *testing.T) {
	t.Parallel()
	ft := &fakeTools{}
	var roles *rbac.Service
	oh := newOrgHarnessWith(t, func(cfg *Config, _ *store.DB, _ *audit.Log, r *rbac.Service) { cfg.ServerTools, roles = ft, r })
	ws := "/api/workspaces/" + oh.a.ID
	base := ws + "/hosts/h1/endpoints/e1/tools"
	const pw = "a sudo password"
	send := func(method, cookie, path, body string) (int, string, http.Header) {
		rec := oh.do(t, req{method: method, path: path, cookie: cookie, body: body})
		if strings.Contains(rec.Body.String(), pw) {
			t.Errorf("%s answers with the password", path)
		}
		return rec.Code, rec.Body.String(), rec.Header()
	}
	if code, body, _ := send("POST", oh.ops, base+"/sudo", `{"password":"`+pw+`"}`); code != http.StatusOK || !strings.Contains(body, `"seconds":300`) ||
		ft.sudo != pw || !ft.valid {
		t.Errorf("on: %d %s, %q, %v", code, body, ft.sudo, ft.valid)
	}
	if code, _, _ := send("POST", oh.ops, base+"/sudo/off", `{"left":true}`); code != http.StatusNoContent || ft.calls[len(ft.calls)-1] != "sudo off true" {
		t.Errorf("off: %d, %v", code, ft.calls)
	}
	for err, want := range map[error]struct {
		status int
		code   string
	}{
		sshx.ErrSudoPassword:           {403, "sudo_wrong"},
		sshx.ErrSudoCounts:             {403, "sudo_wrong_last"},
		sshx.ErrSudoDenied:             {403, "sudo_denied"},
		sshx.ErrSudoTerminal:           {409, "sudo_terminal"},
		sshx.ErrLoginChanged:           {409, "login_changed"},
		servertools.ErrSudoNotAllowed:  {403, "sudo_not_allowed"},
		servertools.ErrSudoWait:        {429, "sudo_wait"},
		servertools.ErrSudoOff:         {403, "sudo_off"},
		servertools.ErrUnknownOutcome:  {504, "unknown"},
		servertools.ErrProdUnconfirmed: {409, "prod_unconfirmed"},
	} {
		ft.err = err
		code, body, header := send("POST", oh.ops, base+"/sudo", `{"password":"`+pw+`"}`)
		if code != want.status || !strings.Contains(body, `"code":"`+want.code+`"`) {
			t.Errorf("%v: %d %s", err, code, body)
		}
		if want.code == "sudo_wait" && header.Get("Retry-After") != "90" {
			t.Errorf("retry after %q", header.Get("Retry-After"))
		}
	}
	ft.err = nil
	// Which hosts allow it is an admin's to see and to set.
	for _, r := range [][2]string{{"GET", "/sudo-hosts"}, {"PUT", "/sudo-hosts/h1"}, {"DELETE", "/sudo-hosts/h1"}} {
		if code, _, _ := send(r[0], oh.ops, ws+r[1], ""); code != http.StatusForbidden {
			t.Errorf("an operator: %s %s: %d", r[0], r[1], code)
		}
	}
	if err := roles.SetMembership(t.Context(), "actor", "u-root", oh.a.ID, rbac.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if code, body, _ := send("GET", oh.root, ws+"/sudo-hosts", ""); code != http.StatusOK || !strings.Contains(body, `"name":"web-01"`) {
		t.Errorf("list: %d %s", code, body)
	}
	if code, _, _ := send("PUT", oh.root, ws+"/sudo-hosts/h1", ""); code != http.StatusNoContent || ft.calls[len(ft.calls)-1] != "allow h1 true" {
		t.Errorf("allow: %d, %v", code, ft.calls)
	}
	if code, _, _ := send("POST", oh.ops, base+"/updates/install",
		`{"packages":[{"name":"curl","version":"2"}],"hash":"h","removals":true,"confirm":{"host":"web-01","critical":false}}`); code != http.StatusNoContent ||
		ft.calls[len(ft.calls)-1] != "install curl=2 h true" || ft.conf.Host != "web-01" {
		t.Errorf("install: %d, %v", code, ft.calls)
	}
}
