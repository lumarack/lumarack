package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/proxy"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
)

// consoleUpstreams stand in for a driver's BMC: /console/ws is its
// console stream, relayed to an echo server.
type consoleUpstreams struct{ echo string }

func (c consoleUpstreams) Open(context.Context, proxy.Session) (proxy.Upstream, error) {
	return consoleUpstream(c), nil
}

type consoleUpstream struct{ echo string }

func (consoleUpstream) RoundTrip(context.Context, *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
}

func (c consoleUpstream) DialWebSocket(ctx context.Context, _ *http.Request) (*websocket.Conn, *http.Response, error) {
	return websocket.Dial(ctx, c.echo, &websocket.DialOptions{CompressionMode: websocket.CompressionDisabled})
}
func (consoleUpstream) ResponseHeaders(*http.Request, int) []string { return nil }
func (consoleUpstream) Close(string)                                {}

func (consoleUpstream) Console(r *http.Request) drivers.ConsoleKind {
	if r.URL.Path == "/console/ws" {
		return drivers.ConsoleStream
	}
	return drivers.ConsoleNone
}

// newConsoleHarness is a bmcHarness whose endpoint has a console.
func newConsoleHarness(t *testing.T) (bmcHarness, *httptest.Server) {
	t.Helper()
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		for {
			if _, _, err := c.Read(context.Background()); err != nil {
				return
			}
		}
	}))
	t.Cleanup(echo.Close)
	c := &clock{t: time.Now()}
	var svc *proxy.Service
	hh := newTLSPinHarnessWith(t, func(cfg *Config, pins *tlslegacy.PinService, log *audit.Log) {
		svc = proxy.New(proxy.Config{Domain: testBMCDomain, Scheme: "http", Pins: pins, Audit: log,
			Logger: cfg.Logger, Now: c.now, ClientIP: ClientAddr,
			Upstreams: consoleUpstreams{echo: "ws" + strings.TrimPrefix(echo.URL, "http")}})
		cfg.BMC = svc
	})
	bh := bmcHarness{tlsPinHarness: hh, proxy: svc, clock: c}
	bh.pin(t)
	srv := httptest.NewServer(bh.h)
	t.Cleanup(srv.Close)
	return bh, srv
}

// openConsole opens the panel as cookie's user and its console stream.
func (bh bmcHarness) openConsole(t *testing.T, srv *httptest.Server, cookie string) *websocket.Conn {
	t.Helper()
	_, pc := bh.redeem(t, bh.ticketURL(t, cookie))
	if pc == nil {
		t.Fatal("no proxy cookie")
	}
	h := http.Header{}
	h.Set("Origin", "http://"+bh.bmcHost())
	h.Set("Sec-Fetch-Site", "same-origin")
	h.Set("Cookie", proxy.CookieName+"="+pc.Value)
	ctx, cancel := context.WithTimeout(t.Context(), waitBudget(t))
	defer cancel()
	c, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/console/ws",
		&websocket.DialOptions{Host: bh.bmcHost(), HTTPHeader: h})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		t.Fatalf("console: %v", err)
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	return c
}

func (bh bmcHarness) consolePath(ws, host, ep string) string {
	return "/api/workspaces/" + ws + "/hosts/" + host + "/endpoints/" + ep + "/console"
}

// TestConsoleAPI: members with connect see who holds the console, the
// holder sees it is theirs, viewers and other workspaces are refused, and
// only admins release it, which closes the holder's console with 4409 and
// is audited with the admin as actor and the holder in the details
// (T4.3b2).
func TestConsoleAPI(t *testing.T) {
	t.Parallel()
	bh, srv := newConsoleHarness(t)
	path := bh.consolePath(bh.a.ID, bh.host.ID, bh.ep.ID)
	get := func(cookie string) consoleJSON {
		t.Helper()
		rec := bh.do(t, req{method: "GET", path: path, cookie: cookie})
		if rec.Code != http.StatusOK {
			t.Fatalf("get: %d %s", rec.Code, rec.Body)
		}
		return decodeInto[consoleJSON](t, rec.Body.Bytes())
	}
	if c := get(bh.ops); c.InUse || c.Holder != nil || c.Since != nil {
		t.Fatalf("free console: %+v", c)
	}
	if rec := bh.do(t, req{method: "DELETE", path: path, cookie: bh.root}); rec.Code != http.StatusConflict {
		t.Fatalf("release of a free console: %d", rec.Code)
	}
	// The refused release is audited in the admin's workspace (D1, G4).
	var nhActor, nhWS, nhTarget string
	if err := bh.db.QueryRowContext(t.Context(), `SELECT user_id, workspace_id, target FROM audit_events
		WHERE action = ? AND result = 'failure' AND json_extract(details, '$.outcome') = 'not_held'`,
		proxy.ActionConsoleRelease).Scan(&nhActor, &nhWS, &nhTarget); err != nil ||
		nhActor != "u-root" || nhWS != bh.a.ID || nhTarget != "endpoint:"+bh.ep.ID {
		t.Fatalf("not_held event: %s %s %s %v", nhActor, nhWS, nhTarget, err)
	}

	conn := bh.openConsole(t, srv, bh.ops)
	if c := get(bh.ops); !c.InUse || !c.ByYou || c.Holder == nil || *c.Holder != "u-ops" || c.Since == nil {
		t.Fatalf("holder's view: %+v", c)
	}
	if c := get(bh.root); !c.InUse || c.ByYou || c.Holder == nil || *c.Holder != "u-ops" {
		t.Fatalf("admin's view: %+v", c)
	}

	for _, tc := range []struct {
		name, method, path, cookie string
		want                       int
	}{
		{"viewer get", "GET", path, bh.viewer, http.StatusForbidden},
		{"viewer release", "DELETE", path, bh.viewer, http.StatusForbidden},
		{"operator release", "DELETE", path, bh.ops, http.StatusForbidden},
		{"other workspace", "GET", path, bh.otherTeam, http.StatusNotFound},
		// An admin of another workspace naming this endpoint under theirs
		// (T12).
		{"cross workspace get", "GET", bh.consolePath(bh.b.ID, bh.host.ID, bh.ep.ID), bh.otherTeam, http.StatusNotFound},
		{"cross workspace release", "DELETE", bh.consolePath(bh.b.ID, bh.host.ID, bh.ep.ID), bh.otherTeam, http.StatusNotFound},
		{"endpoint under another host", "GET", bh.consolePath(bh.a.ID, bh.ssh.ID, bh.ep.ID), bh.ops, http.StatusNotFound},
	} {
		if rec := bh.do(t, req{method: tc.method, path: tc.path, cookie: tc.cookie}); rec.Code != tc.want {
			t.Fatalf("%s: %d %s", tc.name, rec.Code, rec.Body)
		}
	}
	if c := get(bh.ops); !c.InUse {
		t.Fatal("refused release ended the console")
	}

	if rec := bh.do(t, req{method: "DELETE", path: path, cookie: bh.root}); rec.Code != http.StatusNoContent {
		t.Fatalf("release: %d %s", rec.Code, rec.Body)
	}
	_, _, err := conn.Read(t.Context())
	var ce websocket.CloseError
	if !errors.As(err, &ce) || ce.Code != 4409 {
		t.Fatalf("holder's console: %v", err)
	}
	if c := get(bh.ops); c.InUse {
		t.Fatalf("after release: %+v", c)
	}

	var actor, ws, target, result, raw string
	if err := bh.db.QueryRowContext(t.Context(), `SELECT user_id, workspace_id, target, result, details
		FROM audit_events WHERE action = ? AND result = 'success'`, proxy.ActionConsoleRelease).Scan(&actor, &ws, &target, &result, &raw); err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatal(err)
	}
	if actor != "u-root" || ws != bh.a.ID || target != "endpoint:"+bh.ep.ID || result != "success" ||
		d["holder"] != "u-ops" || d["holder_session"] == nil || d["console"] == nil || d["host"] != bh.host.ID {
		t.Fatalf("release event %s %s %s %s %v", actor, ws, target, result, d)
	}
}
