package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
	"github.com/lumarack/lumarack/internal/teamclient"
)

func TestTeamPath(t *testing.T) {
	t.Parallel()
	for rest, want := range map[string]bool{
		"api/session":           true,
		"api/workspaces":        true,
		"api/workspaces/w/x":    true,
		"api/logout":            true,
		"session":               false,
		"api":                   false,
		"api/":                  false,
		"api//session":          false,
		"api/../healthz":        false,
		"api/x/..":              false,
		"api/./x":               false,
		`api/x\y`:               false,
		"api/x%2f..":            false,
		"api/x?y":               false,
		"api/x\ny":              false,
		"api/desktop":           false,
		"api/desktop/servers":   false,
		"api/login":             false,
		"api/login/totp":        false,
		"api/password":          false,
		"api/setup":             false,
		"api/totp/enrol":        false,
		"api/desktop-grant":     false,
		"api/auth/oidc/x":       false,
		"api/w/h/e/e/rdp-file":  false,
		"api/w/h/e/e/rdp-files": true,
	} {
		if _, ok := teamPath(rest); ok != want {
			t.Errorf("%q: %v", rest, ok)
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
	do("GET", base+"api/desktop", "", http.StatusNotFound)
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
