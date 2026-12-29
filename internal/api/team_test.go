package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/desktop"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
	"github.com/lumarack/lumarack/internal/teamclient"
)

func TestTeamPath(t *testing.T) {
	t.Parallel()
	for rest, want := range map[string]bool{
		"api/session":        true,
		"api/workspaces/w/x": true,
		"session":            false,
		"api":                false,
		"api/":               false,
		"api//session":       false,
		"api/../healthz":     false,
		"api/x/..":           false,
		"api/./x":            false,
		`api/x\y`:            false,
		"api/x%2f..":         false,
		"api/x?y":            false,
		"api/x\ny":           false,
	} {
		if _, ok := teamPath(rest); ok != want {
			t.Errorf("%q: %v", rest, ok)
		}
	}
}

// Every route of a server is either passed on to it or left to its web app,
// by name: a new one is withheld until someone decides (T141).
func TestEveryServerRouteIsDecided(t *testing.T) {
	t.Parallel()
	decided := map[string]int{}
	for _, list := range [][]string{teamForwarded, teamSockets, teamWithheld} {
		for _, p := range list {
			decided[p]++
		}
	}
	s := NewServer(testConfig(fstest.MapFS{}))
	seen := map[string]bool{}
	for _, rt := range s.apiRoutes {
		seen[rt.pattern] = true
		if decided[rt.pattern] != 1 {
			t.Errorf("%s is in %d of the lists of team_routes.go; it must be in one", rt.pattern, decided[rt.pattern])
		}
	}
	for p := range decided {
		if !seen[p] {
			t.Errorf("team_routes.go names %s, which no server has", p)
		}
	}
	forwarded, sockets := teamList(teamForwarded), teamList(teamSockets)
	for path, want := range map[string]bool{
		"GET /api/session":                                      true,
		"GET /api/workspaces/w/x":                               false,
		"POST /api/workspaces/w/hosts":                          true,
		"GET /api/admin/users":                                  false,
		"POST /api/vault/unseal":                                false,
		"POST /api/workspaces/w/credential-profiles/p/reveal":   false,
		"POST /api/workspaces/w/hosts/h/endpoints/e/bmc-ticket": false,
		"POST /api/workspaces/w/hosts/h/endpoints/e/bmc-direct": false,
		"GET /api/workspaces/w/hosts/h/endpoints/e/rdp-file":    false,
	} {
		method, at, _ := strings.Cut(path, " ")
		if forwarded.has(method, at) != want {
			t.Errorf("%s: forwarded %v", path, !want)
		}
	}
	if !sockets.has("GET", "/api/workspaces/w/hosts/h/endpoints/e/terminal") {
		t.Error("no terminal socket")
	}
}

// Go holds a team window to its own server, whatever its page does.
func TestTeamWindowMay(t *testing.T) {
	t.Parallel()
	const id = "a0b1c2d3e4f50617"
	for req, want := range map[string]bool{
		"GET /":                                  true,
		"GET /_app/x.js":                         true,
		"GET /api/desktop/team/" + id + "/api/x": true,
		"DELETE /api/desktop/team/" + id + "/api/x":           true,
		"GET /api/desktop/servers":                            true,
		"POST /api/desktop/servers/" + id + "/web":            true,
		"POST /api/desktop/open-link":                         true,
		"POST /api/desktop/save":                              true,
		"POST /api/desktop/clipboard":                         true,
		"GET /api/desktop/team/0000000000000000/api/x":        false,
		"POST /api/desktop/servers/" + id + "/sign-in":        false,
		"POST /api/desktop/servers/0000000000000000/web":      false,
		"POST /api/desktop/servers":                           false,
		"GET /api/session":                                    false,
		"GET /api/desktop":                                    false,
		"POST /api/desktop/lock":                              false,
		"GET /api/workspaces":                                 false,
		"POST /api/desktop/windows":                           false,
		"POST /api/desktop/local/folders":                     false,
		"POST /api/workspaces/w/credential-profiles/p/reveal": false,
	} {
		method, path, _ := strings.Cut(req, " ")
		if teamWindowMay(method, path, id) != want {
			t.Errorf("%s: %v", req, !want)
		}
	}
}

// The desktop against a real server over TLS: the pinned certificate, the
// sign-in, requests and a socket passed on, and no token reaching the page
// (T141–T146).
func TestTeamServerThroughTheDesktop(t *testing.T) {
	t.Parallel()
	rig := newRemoteRig(t, rfb)
	rig.auth.mu.Lock()
	rig.auth.loginUser, rig.auth.password = "ops", "a long team password"
	rig.auth.mu.Unlock()

	team := httptest.NewUnstartedServer(nil)
	cfg := *rig.cfg
	cfg.AllowedHosts = []string{team.Listener.Addr().String()}
	cfg.TLSCertificate = &tls.Certificate{}
	handler := NewServer(cfg).Handler()
	team.Config.Handler = handler
	team.StartTLS()
	t.Cleanup(team.Close)

	dir := t.TempDir()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(dir, "desktop.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	client, err := teamclient.New(teamclient.Config{Dir: dir, Audit: audit.New(db.DB)})
	if err != nil {
		t.Fatal(err)
	}
	d := newDesktopHarness(t, func(c *Config) { c.Team = client })
	d.d.setUp = true
	csrf := d.csrf(t)
	token, err := d.d.SessionToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	do := func(method, path, body string, code int) *httptest.ResponseRecorder {
		t.Helper()
		h := csrf.Clone()
		if method == http.MethodGet {
			h = http.Header{"Sec-Fetch-Site": {"same-origin"}}
		}
		rec := d.do(t, method, path, body, h)
		if rec.Code != code {
			t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body)
		}
		return rec
	}

	// An unknown certificate is shown, not accepted.
	add := `{"name":"Office","url":"` + team.URL + `"`
	rec := do("POST", "/api/desktop/servers", add+`}`, http.StatusConflict)
	var cert struct{ Code, Fingerprint string }
	if err := json.Unmarshal(rec.Body.Bytes(), &cert); err != nil || cert.Code != "team_certificate" || cert.Fingerprint == "" {
		t.Fatalf("certificate: %s", rec.Body)
	}
	if len(client.List()) != 0 {
		t.Fatal("kept an untrusted server")
	}
	rec = do("POST", "/api/desktop/servers", add+`,"pin":"`+cert.Fingerprint+`"}`, http.StatusCreated)
	var server teamclient.Server
	if err := json.Unmarshal(rec.Body.Bytes(), &server); err != nil {
		t.Fatal(err)
	}
	base := "/api/desktop/team/" + server.ID + "/"
	do("GET", base+"api/session", "", http.StatusConflict)
	one := "/api/desktop/servers/" + server.ID
	do("POST", one+"/sign-in", `{"username":"ops","password":"wrong password here"}`, http.StatusForbidden)
	do("POST", one+"/sign-in", `{"username":"ops","password":"a long team password"}`, http.StatusOK)

	rec = do("GET", base+"api/session", "", http.StatusOK)
	var sess sessionJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &sess); err != nil || sess.User.Username != "ops" {
		t.Fatalf("session: %s", rec.Body)
	}
	if sess.CSRFToken != csrfToken(token) {
		t.Error("the page got another token than its own")
	}
	if len(rec.Header().Values("Set-Cookie")) != 0 || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Errorf("headers %v", rec.Header())
	}
	if rec := do("GET", base+"api/workspaces", "", http.StatusOK); !strings.Contains(rec.Body.String(), rig.a.ID) {
		t.Errorf("workspaces: %s", rec.Body)
	}
	do("GET", base+"api/desktop", "", http.StatusForbidden)
	do("GET", base+"api/admin/users", "", http.StatusForbidden)
	// What the app's page asks first when it starts in a team window.
	do("GET", base+"api/setup", "", http.StatusOK)
	do("POST", base+"api/setup", "{}", http.StatusForbidden)
	// The server still decides: a write it refuses is refused.
	do("POST", base+"api/workspaces/"+rig.b.ID+"/folders", `{"name":"mine"}`, http.StatusNotFound)

	// A read from another site and a write without this app's token never
	// reach the server.
	if rec := d.do(t, "GET", base+"api/workspaces", "", http.Header{"Sec-Fetch-Site": {"cross-site"}}); rec.Code != http.StatusForbidden {
		t.Errorf("cross-site read: %d", rec.Code)
	}
	if rec := d.do(t, "POST", base+"api/workspaces", `{}`, nil); rec.Code != http.StatusForbidden {
		t.Errorf("write without a token: %d", rec.Code)
	}

	// A socket, from page to VNC server through both.
	// The loopback listener, as the app serves it.
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- d.s.Serve(ctx, ln) }()
	t.Cleanup(func() {
		stop()
		if err := <-served; err != nil {
			t.Log(err)
		}
	})
	ws := desktopTerminal{addr: ln.Addr().String(), token: token}
	dial := func() *websocket.Conn {
		t.Helper()
		path := base + "socket" + rig.route(rig.vnc.ID, "vnc")
		// Without the app's own token nothing is opened on the server.
		var ticket socketTicketJSON
		body := `{"path":"` + path + `"}`
		if err := json.Unmarshal(do("POST", "/api/desktop/socket-ticket", body, http.StatusOK).Body.Bytes(), &ticket); err != nil {
			t.Fatal(err)
		}
		c, status := ws.dial(t, DesktopHost, "http://"+DesktopHost, path, ws.protocols(ticket.Ticket)...)
		if c == nil {
			t.Fatalf("dial: %d", status)
		}
		return c
	}
	c := dial()
	rig.handshake(t, c)
	wsWrite(t, c, rfb)
	if _, m := wsRead(t, c); m != rfb {
		t.Fatalf("echo %q", m)
	}
	// Signing out ends it.
	do("DELETE", one+"/session", "", http.StatusNoContent)
	if _, m := wsRead(t, c); !strings.HasPrefix(m, "closed: ") {
		t.Fatalf("after sign-out: %q", m)
	}
	do("GET", base+"api/session", "", http.StatusConflict)
}

// fakeTeam answers Do with what a test says.
type fakeTeam struct {
	Team
	do func(ctx context.Context) (*http.Response, error)
}

func (f fakeTeam) Do(ctx context.Context, _ string, _ teamclient.Request) (*http.Response, error) {
	return f.do(ctx)
}

type endless struct{ ctx context.Context }

func (e endless) Read(p []byte) (int, error) {
	if e.ctx.Err() != nil {
		return 0, e.ctx.Err()
	}
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

type stalled struct{ ctx context.Context }

func (s stalled) Read([]byte) (int, error) {
	<-s.ctx.Done()
	return 0, s.ctx.Err()
}

// A server's answer is bounded in size and in time, and never passed on short
// (T146).
func TestTeamAnswersAreBounded(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		body   func(context.Context) io.Reader
		length int64
	}{
		"a declared size over the limit": {func(context.Context) io.Reader { return strings.NewReader("{}") }, 1 << 20},
		"an endless body":                {func(ctx context.Context) io.Reader { return endless{ctx} }, -1},
		"a stalled body":                 {func(ctx context.Context) io.Reader { return stalled{ctx} }, -1},
	} {
		h := &teamHandlers{logger: discardLogger(), maxAnswer: 4 << 10, maxDownload: 4 << 10, stall: 50 * time.Millisecond,
			team: fakeTeam{do: func(ctx context.Context) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, ContentLength: tc.length,
					Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(tc.body(ctx))}, nil
			}}}
		rec := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", nil)
		r.SetPathValue("rest", "api/workspaces")
		aborted := func() (aborted bool) {
			defer func() {
				p := recover()
				err, _ := p.(error)
				aborted = errors.Is(err, http.ErrAbortHandler)
				if p != nil && !aborted {
					panic(p)
				}
			}()
			h.proxy(rec, r)
			return false
		}()
		if !aborted && rec.Code != http.StatusBadGateway {
			t.Errorf("%s: passed on as %d, %d bytes", name, rec.Code, rec.Body.Len())
		}
		if rec.Body.Len() > 5<<10 {
			t.Errorf("%s: %d bytes held", name, rec.Body.Len())
		}
	}
}

// Go holds the windows apart where it is wired in, not only in teamWindowMay
// (T141, T142).
func TestTeamWindowGuard(t *testing.T) {
	t.Parallel()
	const id = "a0b1c2d3e4f50617"
	windows := desktop.NewWindows(func(string, string, *desktop.Placement, func()) (desktop.Window, error) {
		return shut{}, nil
	})
	guard := teamWindowGuard(windows, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	status := func(method, path, window string) int {
		r := httptest.NewRequestWithContext(t.Context(), method, path, nil)
		if window != "" {
			r.Header.Set(wailsWindowName, window)
		}
		w := httptest.NewRecorder()
		guard.ServeHTTP(w, r)
		return w.Code
	}
	if status(http.MethodGet, "/api/session", "") != http.StatusNoContent {
		t.Error("refused before any team window")
	}
	if err := windows.Open(desktop.ViewTeam, id, nil); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, window string
		want         int
	}{
		{"/api/session", desktop.MainWindowID, http.StatusNoContent},
		{"/api/session", "", http.StatusForbidden},
		{"/api/session", "made-up", http.StatusForbidden},
		{"/api/session", id, http.StatusForbidden},
		{"/api/desktop/team/" + id + "/api/session", id, http.StatusNoContent},
		{"/api/desktop/team/0000000000000000/api/session", id, http.StatusForbidden},
		{"/", "", http.StatusNoContent},
	} {
		if got := status(http.MethodGet, tc.path, tc.window); got != tc.want {
			t.Errorf("%q from %q: %d", tc.path, tc.window, got)
		}
	}
	if windows.Has(id) || windows.Owns(id) || len(windows.Placements()) != 0 {
		t.Error("a team window counts as one of the app's own")
	}
}

func TestTeamTarget(t *testing.T) {
	t.Parallel()
	path, escaped, ok := teamTarget(http.MethodDelete, "api/workspaces/w/discovery/ranges/10.0.0.0/24")
	if !ok || path != "/api/workspaces/w/discovery/ranges/10.0.0.0/24" ||
		escaped != "/api/workspaces/w/discovery/ranges/10.0.0.0%2F24" || !teamList(teamForwarded).has("DELETE", escaped) {
		t.Errorf("%q %q %v", path, escaped, ok)
	}
	for _, rest := range []string{
		"api/workspaces/w/discovery/ranges/../admin", "api/workspaces/../discovery/ranges/10.0.0.0/24",
		"api/admin/users/x/y/10.0.0.0/24",
	} {
		if _, escaped, _ := teamTarget(http.MethodDelete, rest); escaped != "" {
			t.Errorf("%q escaped to %q", rest, escaped)
		}
	}
}

// shut is a window that does nothing.
type shut struct{}

func (shut) Close()                               {}
func (shut) Placement() (desktop.Placement, bool) { return desktop.Placement{}, true }

// An import goes through as the bytes it is.
func TestTeamImportIsPassedOn(t *testing.T) {
	t.Parallel()
	h := &teamHandlers{logger: discardLogger(), maxAnswer: 4 << 10, maxDownload: 4 << 10, stall: time.Minute,
		team: fakeTeam{do: func(context.Context) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
		}}}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/x", strings.NewReader("a,b"))
	r.Header.Set("Content-Type", "application/octet-stream")
	r.SetPathValue("rest", "api/workspaces/w/import/preview")
	w := httptest.NewRecorder()
	h.proxy(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
