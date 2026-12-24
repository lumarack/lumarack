package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/login"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/remotex"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

// fakeTester answers login tests with err and keeps what it was given.
type fakeTester struct {
	err   error
	tries int
	last  string
}

func (f *fakeTester) TestLogin(_ context.Context, _, _, _, _ string, l credential.Credential) error {
	f.tries, f.last = f.tries+1, l.Username+":"+string(l.Secret)
	return f.err
}

func newLoginHarness(t *testing.T) (credentialHarness, *fakeTester, *fakeTester) {
	t.Helper()
	ssh, bmc := &fakeTester{}, &fakeTester{}
	ch := newCredentialHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service, v *vault.Service) {
		cfg.Logins = &login.Service{Creds: credential.NewForTests(db.DB, log, v, authz), Inv: inventory.New(db.DB, log, authz), Authz: authz,
			SSH: ssh, BMC: bmc}
	})
	return ch, ssh, bmc
}

const typedSecret = "typed-Secret-4711"

// noSecret fails when the typed secret is in an answer, an event or the log.
func (ch credentialHarness) noSecret(t *testing.T, bodies ...string) {
	t.Helper()
	var events string
	if err := ch.db.QueryRowContext(t.Context(), `SELECT coalesce(group_concat(details || target), '') FROM audit_events`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	for _, s := range append(bodies, events, ch.logs.String()) {
		if strings.Contains(s, typedSecret) {
			t.Fatal("the secret got out")
		}
	}
}

// TestHostWithLogin: a host is created with typed logins, which are stored
// as credentials named after user and host, and the answers never hold a
// secret (T154, T10).
func TestHostWithLogin(t *testing.T) {
	t.Parallel()
	ch, _, _ := newLoginHarness(t)
	ws := "/api/workspaces/" + ch.a.ID
	body := `{"name":"web-01","endpoints":[{"kind":"ssh","address":"10.0.0.5"},{"kind":"bmc","address":"10.0.1.5"}],"logins":[` +
		`{"kind":"ssh","username":"root","secret":"` + typedSecret + `"},{"kind":"bmc","username":"ADMIN","secret":"` + typedSecret + `"}]}`
	rec := ch.do(t, req{method: "POST", path: ws + "/hosts", cookie: ch.ops, body: body})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "logins[0]") {
		t.Fatalf("operator: %d %s", rec.Code, rec.Body)
	}
	rec = ch.do(t, req{method: "POST", path: ws + "/hosts", cookie: ch.root, body: body})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	host := decodeInto[createdJSON](t, rec.Body.Bytes())
	list := ch.do(t, req{method: "GET", path: ws + "/credential-profiles", cookie: ch.root}).Body.String()
	for _, want := range []string{`"root on web-01"`, `"ADMIN on web-01"`} {
		if !strings.Contains(list, want) {
			t.Fatalf("no profile %s in %s", want, list)
		}
	}
	ch.noSecret(t, rec.Body.String(), list)

	// The same host name in another folder takes a free credential name.
	f := ch.mkFolder(t, ch.a.ID, `{"name":"DC2"}`)
	rec = ch.do(t, req{method: "POST", path: ws + "/hosts/" + host.ID + "/move", cookie: ch.root, body: `{"folderId":"` + f.ID + `"}`})
	if rec.Code >= 300 {
		t.Fatalf("move: %d %s", rec.Code, rec.Body)
	}
	set := func(cookie, body string) (int, string) {
		t.Helper()
		rec := ch.do(t, req{method: "PUT", path: ws + "/hosts/" + host.ID + "/login", cookie: cookie, body: body})
		return rec.Code, rec.Body.String()
	}
	code, got := set(ch.root, `{"kind":"ssh","username":"root","secret":"`+typedSecret+`"}`)
	if code != http.StatusOK || !strings.Contains(got, "ssh_credential_profile") {
		t.Fatalf("own login: %d %s", code, got)
	}
	ch.noSecret(t, got)
	if code, got = set(ch.root, `{"kind":"ssh","username":"deploy","generate":"ed25519","forFolder":true}`); code != http.StatusOK {
		t.Fatalf("generated key for the folder: %d %s", code, got)
	}
	if code, got = set(ch.root, `{"kind":"bmc","inherit":true}`); code != http.StatusOK {
		t.Fatalf("inherit: %d %s", code, got)
	}
	for name, b := range map[string]string{
		"nothing":         `{"kind":"ssh"}`,
		"both":            `{"kind":"ssh","profileId":"x","secret":"` + typedSecret + `"}`,
		"both ways":       `{"kind":"ssh","inherit":true,"secret":"` + typedSecret + `"}`,
		"unknown profile": `{"kind":"ssh","profileId":"nope"}`,
		"unknown kind":    `{"kind":"telnet","username":"root","secret":"` + typedSecret + `"}`,
		"bad user":        `{"kind":"ssh","username":"-x","secret":"` + typedSecret + `"}`,
		"unknown field":   `{"kind":"ssh","username":"x","password":"` + typedSecret + `"}`,
	} {
		if code, got := set(ch.root, b); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, code, got)
		}
	}
	for name, cookie := range map[string]string{"operator": ch.ops, "viewer": ch.viewer, "another team": ch.otherTeam} {
		if code, got := set(cookie, `{"kind":"ssh","username":"x","secret":"`+typedSecret+`"}`); code < 400 {
			t.Errorf("%s: %d %s", name, code, got)
		}
	}
	ch.noSecret(t)
}

// TestLoginTestRoute: each outcome of a test in plain words, one try for each
// request, bounded for each user (T157).
func TestLoginTestRoute(t *testing.T) {
	t.Parallel()
	ch, ssh, bmc := newLoginHarness(t)
	ws := "/api/workspaces/" + ch.a.ID
	rec := ch.do(t, req{method: "POST", path: ws + "/hosts", cookie: ch.root,
		body: `{"name":"web-01","endpoints":[{"kind":"ssh","address":"10.0.0.5"}]}`})
	host := decodeInto[createdJSON](t, rec.Body.Bytes())
	try := func(cookie, kind string) (int, string) {
		t.Helper()
		rec := ch.do(t, req{method: "POST", path: ws + "/hosts/" + host.ID + "/endpoints/" + host.Endpoints[0].ID + "/login-test",
			cookie: cookie, body: `{"kind":"` + kind + `","username":"root","secret":"` + typedSecret + `"}`})
		return rec.Code, rec.Body.String()
	}
	if code, got := try(ch.ops, "ssh"); code != http.StatusForbidden || ssh.tries != 0 {
		t.Fatalf("operator: %d %s", code, got)
	}
	for _, tc := range []struct {
		f    *fakeTester
		kind string
		err  error
		code int
		want string
	}{
		{ssh, "ssh", nil, 200, `"accepted"`},
		{ssh, "ssh", sshx.ErrAuthFailed, 200, `"refused"`},
		{ssh, "ssh", sshx.ErrUnasked, 200, `"unclear"`},
		{ssh, "ssh", &sshx.JumpHopError{Err: sshx.ErrAuthFailed}, 502, "jump host"},
		{ssh, "ssh", sshx.ErrHostKeyChanged, 409, "nothing was sent"},
		{bmc, "bmc", redfish.ErrAuth, 200, `"refused"`},
		{bmc, "bmc", redfish.ErrNoRedfish, 200, `"unclear"`},
		{bmc, "bmc", redfish.ErrPin, 409, "nothing was sent"},
		{bmc, "bmc", redfish.ErrRateLimited, 429, "ten seconds"},
		{nil, "vnc", nil, 400, ""}, // a VNC password has no user name
	} {
		before := 0
		if tc.f != nil {
			before, tc.f.err = tc.f.tries, tc.err
		}
		code, got := try(ch.root, tc.kind)
		if code != tc.code || !strings.Contains(got, tc.want) {
			t.Errorf("%s %v: %d %s", tc.kind, tc.err, code, got)
		}
		if tc.f != nil && (tc.f.tries != before+1 || tc.f.last != "root:"+typedSecret) {
			t.Errorf("%s %v: tried %d times", tc.kind, tc.err, tc.f.tries-before)
		}
		ch.noSecret(t, got)
	}
	if code, got := try(ch.root, "ssh"); code != http.StatusTooManyRequests || !strings.Contains(got, "lock an account") {
		t.Fatalf("the user's limit: %d %s", code, got)
	}
}

// TestLoginTestRefusals: refused tests are bounded for each login and each
// device, whoever runs them (T157).
func TestLoginTestRefusals(t *testing.T) {
	t.Parallel()
	ch, ssh, _ := newLoginHarness(t)
	ws := "/api/workspaces/" + ch.a.ID
	rec := ch.do(t, req{method: "POST", path: ws + "/hosts", cookie: ch.root,
		body: `{"name":"web-01","endpoints":[{"kind":"ssh","address":"10.0.0.5"},{"kind":"ssh","address":"10.0.0.6"}]}`})
	host := decodeInto[createdJSON](t, rec.Body.Bytes())
	try := func(ep int, user string) int {
		t.Helper()
		rec := ch.do(t, req{method: "POST", path: ws + "/hosts/" + host.ID + "/endpoints/" + host.Endpoints[ep].ID + "/login-test",
			cookie: ch.root, body: `{"kind":"ssh","username":"` + user + `","secret":"` + typedSecret + `"}`})
		if rec.Code == http.StatusTooManyRequests && !strings.Contains(rec.Body.String(), "15 minutes") {
			t.Fatalf("the wrong limit: %s", rec.Body)
		}
		return rec.Code
	}
	// What works, or never reached the login, is not counted.
	for _, err := range []error{nil, sshx.ErrUnreachable} {
		ssh.err = err
		try(0, "root")
	}
	ssh.err = sshx.ErrAuthFailed
	for i := range refusedPerLogin {
		// One that the device may have counted is not given back either.
		if ssh.err = sshx.ErrAuthFailed; i == 1 {
			ssh.err = sshx.ErrTestUnclear
		}
		if code := try(0, "root"); code != http.StatusOK {
			t.Fatalf("refusal %d: %d", i, code)
		}
	}
	n := ssh.tries
	if code := try(0, "root"); code != http.StatusTooManyRequests || ssh.tries != n {
		t.Fatalf("one more: %d, %d tries", code, ssh.tries-n)
	}
	if a, b := try(0, "other"), try(1, "root"); a != http.StatusOK || b != http.StatusOK {
		t.Fatalf("another login %d, another device %d", a, b)
	}
	// The device has its own limit, whatever the name.
	if code := try(0, "third"); code != http.StatusTooManyRequests {
		t.Fatalf("a fifth refusal on one device: %d", code)
	}
}

// In no stretch of the window more than the limit get through.
func TestSlidingLimiter(t *testing.T) {
	t.Parallel()
	now := time.Now()
	l := newSlidingLimiter(3, time.Minute, 2, func() time.Time { return now })
	take := func(want bool) {
		t.Helper()
		if ok, wait := l.take("a"); ok != want || !ok && (wait <= 0 || wait > time.Minute) {
			t.Fatalf("take: %t, wait %s", ok, wait)
		}
	}
	take(true)
	now = now.Add(59 * time.Second)
	take(true)
	take(true)
	take(false)
	now = now.Add(2 * time.Second)
	take(true)
	take(false)
	l.refund("a")
	take(true)
	if ok, _ := l.take("b"); !ok {
		t.Fatal("no room for a second key")
	}
	if ok, _ := l.take("c"); ok {
		t.Fatal("more keys than allowed")
	}
	if now = now.Add(time.Minute); len(l.at) != 2 {
		t.Fatalf("%d keys", len(l.at))
	}
	if ok, _ := l.take("c"); !ok || len(l.at) != 1 {
		t.Fatalf("old keys stay: %d", len(l.at))
	}
}

// Two logins for one purpose are refused, not silently dropped.
func TestDuplicateSetupLogins(t *testing.T) {
	t.Parallel()
	ch, _, _ := newLoginHarness(t)
	l := `{"kind":"ssh","username":"root","secret":"` + typedSecret + `"}`
	rec := ch.do(t, req{method: "POST", path: "/api/workspaces/" + ch.a.ID + "/hosts", cookie: ch.root,
		body: `{"name":"web-01","endpoints":[{"kind":"ssh","address":"10.0.0.5"}],"logins":[` + l + `,` + l + `]}`})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "logins[1]") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	ch.noSecret(t, rec.Body.String())
}

// TestRestoreRoute: the login before a change is offered with the profile and
// put back; a stale revision is refused (T158, T160).
func TestRestoreRoute(t *testing.T) {
	t.Parallel()
	ch, _, _ := newLoginHarness(t)
	ws := "/api/workspaces/" + ch.a.ID + "/credential-profiles/"
	p := ch.mkProfile(t, ch.root, ch.a.ID, `{"name":"web","kind":"ssh","username":"root","secret":"`+typedSecret+`"}`)
	patch := `{"username":"ops","secret":"another-secret-1","revision":1}`
	rec := ch.do(t, req{method: "PATCH", path: ws + p.ID, cookie: ch.root, body: patch})
	got := decodeInto[profileJSON](t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || got.Revision != 2 || got.Previous == nil || got.Previous.Username != "root" {
		t.Fatalf("change: %d %s", rec.Code, rec.Body)
	}
	if rec = ch.do(t, req{method: "PATCH", path: ws + p.ID, cookie: ch.root, body: patch}); rec.Code != http.StatusConflict {
		t.Fatalf("stale change: %d %s", rec.Code, rec.Body)
	}
	if rec = ch.do(t, req{method: "POST", path: ws + p.ID + "/restore", cookie: ch.ops, body: `{"revision":2}`}); rec.Code != http.StatusForbidden {
		t.Fatalf("operator: %d %s", rec.Code, rec.Body)
	}
	rec = ch.do(t, req{method: "POST", path: ws + p.ID + "/restore", cookie: ch.root, body: `{"revision":2}`})
	if got = decodeInto[profileJSON](t, rec.Body.Bytes()); rec.Code != http.StatusOK || got.Username != "root" || got.Revision != 3 {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	if rec = ch.do(t, req{method: "POST", path: ws + p.ID + "/restore", cookie: ch.root, body: `{"revision":2}`}); rec.Code != http.StatusConflict {
		t.Fatalf("stale restore: %d %s", rec.Code, rec.Body)
	}
	for _, tc := range []struct {
		cookie string
		want   int
	}{{ch.ops, http.StatusForbidden}, {ch.root, http.StatusNoContent}, {ch.root, http.StatusConflict}} {
		if f := ch.do(t, req{method: "POST", path: ws + p.ID + "/forget-previous", cookie: tc.cookie, body: `{"revision":3}`}); f.Code != tc.want {
			t.Fatalf("forget: %d %s, want %d", f.Code, f.Body, tc.want)
		}
	}
	ch.noSecret(t, rec.Body.String())
}

// TestVNCLoginTest: a VNC password is tried only on a path that proves the
// server or that the admin allows, and ends after the answer (T138, T157).
func TestVNCLoginTest(t *testing.T) {
	t.Parallel()
	r := newRemoteRig(t, rfb)
	r.f.challenge = true
	svc, ok := r.srv.cfg.Remote.(*lazyRemote)
	if !ok {
		t.Fatal("no remote service")
	}
	try := func(user string, unverified bool) error {
		return svc.TestLogin(t.Context(), user, r.a.ID, r.host.ID, r.vnc.ID, []byte("s3cretpw"), unverified, vncHandshakeTimeout)
	}
	if err := try("u-ops", true); err == nil {
		t.Fatal("an operator tried a password")
	}
	if err := try("u-root", false); err == nil || r.f.received() != "" {
		t.Fatalf("unverified path: %v, server received %q", err, r.f.received())
	}
	if err := try("u-root", true); err != nil {
		t.Fatal(err)
	}
	// A stored consent counts on the path it was given for only.
	consent := func(path string) {
		t.Helper()
		if _, err := r.db.ExecContext(t.Context(), `UPDATE remote_endpoints SET credential_profile = (SELECT id FROM credential_profiles WHERE kind = 'vnc'),
			credential_unverified = 1, credential_path = ? WHERE id = ?`, path, r.vnc.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := credential.NewForTests(r.db.DB, audit.New(r.db.DB), r.vault, r.rbac).CreateProfile(t.Context(), "u-root", r.a.ID,
		credential.NewProfile{Name: "screen", Kind: credential.KindVNC, SecretType: credential.SecretPassword, Secret: []byte("s3cretpw")}); err != nil {
		t.Fatal(err)
	}
	consent("jump:another")
	if err := try("u-root", false); !errors.Is(err, remotex.ErrUnverified) {
		t.Fatalf("consent for another path: %v", err)
	}
	consent("direct")
	if err := try("u-root", false); err != nil {
		t.Fatalf("consent for this path: %v", err)
	}
	var ok1, failed, allowed int
	if err := r.db.QueryRowContext(t.Context(), `SELECT count(*) FILTER (WHERE result = 'success'), count(*) FILTER (WHERE result = 'failure'),
		count(*) FILTER (WHERE result = 'failure' AND json_extract(details, '$.unverified') = 1)
		FROM audit_events WHERE action = 'vnc.login.test'`).Scan(&ok1, &failed, &allowed); err != nil || ok1 != 2 || failed != 3 || allowed != 1 {
		t.Fatalf("events: %d ok, %d failed, %d on an allowed path, %v", ok1, failed, allowed, err)
	}
}
