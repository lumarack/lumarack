package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/credential/keyfile/keyfiletest"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

const askPass = "a Passphrase-77" //nolint:gosec // G101: a test value

func (th terminalHarness) hostPath() string {
	return "/api/workspaces/" + th.a.ID + "/hosts/" + th.host.ID
}

func (th terminalHarness) assign(t *testing.T, profile *string) {
	t.Helper()
	if err := th.inv.SetHostSettings(t.Context(), "u-root", th.a.ID, th.host.ID, org.Settings{SSHCredentialProfile: profile}); err != nil {
		t.Fatal(err)
	}
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// wantNoSecret fails if an audit event holds one of the secrets.
func (th terminalHarness) wantNoSecret(t *testing.T, secrets ...string) {
	t.Helper()
	for _, e := range th.events(t, credential.ActionKeyOpen, credential.ActionPasswordHold, credential.ActionCreate, sshx.ActionConnect, sshx.ActionSession, sshx.ActionFiles) {
		for _, s := range secrets {
			if strings.Contains(e.details, s) {
				t.Errorf("event %s holds a secret: %s", e.action, e.details)
			}
		}
	}
}

// TestLockedKeyTerminal (T221): the host is not called on while the key is
// locked; its passphrase is asked for once and serves every terminal of the
// session, until it logs out.
func TestLockedKeyTerminal(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pub := sg.PublicKey()
	th.shell.pub.Store(&pub)
	file := string(keyfiletest.Write(k, keyfiletest.PPK{Version: 3, Comment: "ops", Passphrase: askPass}))
	inspect := "/api/workspaces/" + th.a.ID + "/credential-profiles/inspect-key"
	for _, c := range []struct {
		cookie, passphrase string
		status             int
		want               string
	}{
		{th.root, askPass, 200, `"opened":true`}, {th.root, "wrong one", 400, `"key_passphrase"`}, {th.ops, askPass, 403, ""},
	} {
		rec := th.do(t, req{method: "POST", path: inspect, cookie: c.cookie, body: jsonOf(t, map[string]string{"secret": file, "passphrase": c.passphrase})})
		if rec.Code != c.status || !strings.Contains(rec.Body.String(), c.want) || strings.Contains(rec.Body.String(), "PuTTY") {
			t.Fatalf("inspect: %d %s", rec.Code, rec.Body)
		}
	}
	p := th.mkProfile(t, th.root, th.a.ID, jsonOf(t, map[string]any{"name": "ops key", "kind": "ssh", "username": "root",
		"secretType": "private_key", "secret": file, "passphrase": askPass, "keepLocked": true}))
	th.assign(t, &p.ID)
	before, _ := th.shell.state()

	locked := func(what string) {
		t.Helper()
		c, _, err := th.dial(t, th.opts(th.ops))
		if err != nil {
			t.Fatal(err)
		}
		if e := refused(t, c); e.Code != "key_locked" || e.ProfileID != p.ID || e.Profile != "ops key" {
			t.Fatalf("%s: %+v", what, e)
		}
	}
	locked("before")
	if n, _ := th.shell.state(); n != before {
		t.Fatal("the host was called on with a locked key")
	}
	open := func(cookie, passphrase string) (int, string) {
		t.Helper()
		rec := th.do(t, req{method: "POST", path: th.hostPath() + "/ssh-key/open", cookie: cookie,
			body: jsonOf(t, map[string]string{"profileId": p.ID, "passphrase": passphrase})})
		return rec.Code, rec.Body.String()
	}
	if code, body := open(th.viewer, askPass); code != http.StatusForbidden {
		t.Fatalf("viewer: %d %s", code, body)
	}
	if code, body := open(th.ops, "wrong one"); code != http.StatusBadRequest || !strings.Contains(body, "key_passphrase") {
		t.Fatalf("wrong passphrase: %d %s", code, body)
	}
	if code, body := open(th.ops, askPass); code != http.StatusNoContent {
		t.Fatalf("open: %d %s", code, body)
	}
	th.open(t, th.ops)
	th.open(t, th.ops)
	if rec := th.do(t, req{method: "POST", path: "/api/logout", cookie: th.ops, body: `{}`}); rec.Code >= 300 {
		t.Fatalf("logout: %d %s", rec.Code, rec.Body)
	}
	if err := th.ssh.OpenKey(t.Context(), "u-ops", th.a.ID, th.host.ID, p.ID, []byte(askPass)); !errors.Is(err, credential.ErrKeyLocked) {
		t.Fatalf("without a session: %v", err)
	}
	if th.cfg.Credentials.(*credential.Service).KeyOpen(t.Context(), "u-ops", credential.Profile{ID: p.ID, KeyLocked: true, Revision: p.Revision}) {
		t.Fatal("still open after the logout")
	}
	th.wantNoSecret(t, askPass, "wrong one", "PuTTY")
}

// TestPasswordAfterKeyTerminal (T226): a host that wants a password after the
// key says so, and gets the one that is typed.
func TestPasswordAfterKeyTerminal(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pub := sg.PublicKey()
	th.shell.pub.Store(&pub)
	th.shell.passwordToo.Store(true)
	block, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	file := string(pem.EncodeToMemory(block))
	p := th.mkProfile(t, th.root, th.a.ID, jsonOf(t, map[string]any{"name": "ops key", "kind": "ssh", "username": "root", "secretType": "private_key", "secret": file}))
	th.assign(t, &p.ID)
	wants := func(what, message string) {
		t.Helper()
		c, _, err := th.dial(t, th.opts(th.ops))
		if err != nil {
			t.Fatal(err)
		}
		if e := refused(t, c); e.Code != "second_password" || e.ProfileID != p.ID || e.At != th.ep.ID || !strings.Contains(e.Message, message) {
			t.Fatalf("%s: %+v", what, e)
		}
	}
	hold := func(cookie, password string, want int) {
		t.Helper()
		rec := th.do(t, req{method: "POST", path: th.hostPath() + "/endpoints/" + th.ep.ID + "/ssh-password", cookie: cookie,
			body: jsonOf(t, map[string]string{"profileId": p.ID, "password": password})})
		if rec.Code != want {
			t.Fatalf("hold: %d %s, want %d", rec.Code, rec.Body, want)
		}
	}
	wants("nothing typed", "wants a password")
	hold(th.viewer, "right-pw", http.StatusForbidden)
	hold(th.ops, "", http.StatusBadRequest)
	hold(th.ops, "wrong-pw-1", http.StatusNoContent)
	wants("wrong", "not accept the password")
	hold(th.ops, "right-pw", http.StatusNoContent)
	th.open(t, th.ops)
	th.open(t, th.ops)

	// Typed together with a key that is not stored.
	th.assign(t, nil)
	body := map[string]string{"username": "root", "secretType": "private_key", "secret": file}
	for _, c := range []struct{ password, code string }{{"", "login_second"}, {"wrong-pw-1", "login_refused"}, {"right-pw", ""}} {
		if c.password != "" {
			body["password"] = c.password
		}
		rec := th.do(t, req{method: "POST", path: th.hostPath() + "/endpoints/" + th.ep.ID + "/typed-login", cookie: th.ops, body: jsonOf(t, body)})
		if rec.Code != http.StatusOK {
			t.Fatalf("typed login: %d %s", rec.Code, rec.Body)
		}
		conn, _, err := th.dial(t, th.withLogin(th.ops, decodeInto[struct{ Ticket string }](t, rec.Body.Bytes()).Ticket))
		if err != nil {
			t.Fatal(err)
		}
		if c.code == "" {
			if _, b := read(t, conn); !strings.Contains(string(b), `"connected"`) {
				t.Fatalf("answer %s", b)
			}
		} else if e := refused(t, conn); e.Code != c.code || e.ProfileID != "" {
			t.Fatalf("%q: %+v", c.password, e)
		}
	}
	th.wantNoSecret(t, "right-pw", "wrong-pw-1", "PRIVATE KEY")
}

// TestPasswordHiddenHost: a folder-scoped member gets the answer of a missing
// host for one outside their folder.
func TestPasswordHiddenHost(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	ctx := t.Context()
	f, err := th.org.CreateFolder(ctx, "u-root", th.a.ID, org.NewFolder{Name: "FS"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := th.db.ExecContext(ctx, `INSERT INTO users (id, username) VALUES ('u-scoped', 'scoped')`); err != nil {
		t.Fatal(err)
	}
	if err := th.rbac.SetScopedMembership(ctx, "u-root", "u-scoped", th.a.ID, rbac.RoleNone); err != nil {
		t.Fatal(err)
	}
	if err := th.rbac.SetGrant(ctx, "u-root", "u-scoped", th.a.ID, f.ID, rbac.RoleOperator, false); err != nil {
		t.Fatal(err)
	}
	tok, _ := th.auth.newSession("scoped", false)
	send := func(host string) (int, string) {
		rec := th.do(t, req{method: "POST", path: "/api/workspaces/" + th.a.ID + "/hosts/" + host + "/endpoints/" + th.ep.ID + "/ssh-password", cookie: tok,
			body: `{"profileId":"p1","password":"login-pw"}`})
		return rec.Code, rec.Body.String()
	}
	code, body := send(th.host.ID)
	missing, same := send("no-such-host")
	if code != http.StatusNotFound || missing != code || same != body {
		t.Fatalf("hidden: %d %s, missing: %d %s", code, body, missing, same)
	}
}

func (th terminalHarness) typed(t *testing.T, cookie, password string) string {
	t.Helper()
	rec := th.do(t, req{method: "POST", path: th.hostPath() + "/endpoints/" + th.ep.ID + "/typed-login", cookie: cookie,
		body: jsonOf(t, map[string]string{"username": "root", "secret": password})})
	if rec.Code != http.StatusOK {
		t.Fatalf("typed login: %d %s", rec.Code, rec.Body)
	}
	return decodeInto[struct{ Ticket string }](t, rec.Body.Bytes()).Ticket
}

func (th terminalHarness) withLogin(cookie string, tickets ...string) dialOpts {
	o := th.opts(cookie)
	for _, v := range tickets {
		o.protocols = append(o.protocols, askedProtocol+v)
	}
	return o
}

// TestTypedLogin (T222): a login that nobody stored serves the one connection
// it was typed for, and is stored nowhere.
func TestTypedLogin(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	th.assign(t, nil)
	refusal := func(what string, o dialOpts, want string) {
		t.Helper()
		c, _, err := th.dial(t, o)
		if err != nil {
			t.Fatal(err)
		}
		if e := refused(t, c); e.Code != want {
			t.Fatalf("%s: %+v, want %s", what, e, want)
		}
	}
	refusal("nothing stored", th.opts(th.ops), "no_credential")
	if rec := th.do(t, req{method: "POST", path: th.hostPath() + "/endpoints/" + th.ep.ID + "/typed-login", cookie: th.viewer,
		body: `{"username":"root","secret":"right-pw"}`}); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer: %d", rec.Code)
	}

	v := th.typed(t, th.ops, "right-pw")
	refusal("another user's ticket", th.withLogin(th.root, v), "login_ticket")
	refusal("used up by that", th.withLogin(th.ops, v), "login_ticket")
	refusal("two tickets", th.withLogin(th.ops, th.typed(t, th.ops, "right-pw"), th.typed(t, th.ops, "right-pw")), "login_ticket")

	v = th.typed(t, th.ops, "right-pw")
	c, _, err := th.dial(t, th.withLogin(th.ops, v))
	if err != nil {
		t.Fatal(err)
	}
	if _, b := read(t, c); !strings.Contains(string(b), `"connected"`) {
		t.Fatalf("answer %s", b)
	}
	refusal("the next connection asks again", th.opts(th.ops), "no_credential")
	refusal("the ticket again", th.withLogin(th.ops, v), "login_ticket")

	typed := false
	for _, e := range th.events(t, sshx.ActionConnect) {
		typed = typed || strings.Contains(e.details, `"login":"typed"`) && strings.Contains(e.details, `"username":"root"`) && e.result == "success"
	}
	if !typed {
		t.Fatal("no event says that the login was typed")
	}
	for range refusedPerLogin {
		refusal("wrong", th.withLogin(th.ops, th.typed(t, th.ops, "wrong-pw-1")), "login_refused")
	}
	refusal("too many", th.withLogin(th.ops, th.typed(t, th.ops, "right-pw")), "login_limit")
	th.wantNoSecret(t, "right-pw", "wrong-pw-1")
	var stored int
	if err := th.db.QueryRowContext(t.Context(), `SELECT count(*) FROM credential_profiles`).Scan(&stored); err != nil || stored != 1 {
		t.Fatalf("%d profiles, %v", stored, err)
	}
}

func TestTypedLoginFiles(t *testing.T) {
	t.Parallel()
	fh := newFilesHarness(t, nil)
	fh.assign(t, nil)
	list := func(login string) sftpResult {
		t.Helper()
		return fh.send(t, "POST", fh.base(fh.a.ID)+"/list", "application/json", strings.NewReader(jsonOf(t, map[string]string{"path": "", "login": login})), fh.ops, nil)
	}
	if r := list(""); r.status != http.StatusConflict || r.code() != "no_credential" {
		t.Fatalf("nothing stored: %d %s", r.status, r.body)
	}
	if r := list(fh.typed(t, fh.ops, "wrong-pw-1")); r.status != http.StatusBadGateway || r.code() != "login_refused" {
		t.Fatalf("wrong: %d %s", r.status, r.body)
	}
	v := fh.typed(t, fh.ops, "right-pw")
	if r := list(v); r.status != http.StatusOK {
		t.Fatalf("right: %d %s", r.status, r.body)
	}
	// The open connection goes on without it.
	if r := list(""); r.status != http.StatusOK {
		t.Fatalf("next: %d %s", r.status, r.body)
	}
	if r := list(v); r.status != http.StatusConflict || r.code() != "login_ticket" {
		t.Fatalf("used ticket: %d %s", r.status, r.body)
	}
}

func TestAskedLoginsBounds(t *testing.T) {
	t.Parallel()
	l := newAskedLogins()
	mk := func(user, session string) *askedLogin {
		return &askedLogin{user: user, session: session, ws: "w", host: "h", ep: "e", login: credential.Credential{Secret: []byte("x1")}}
	}
	var kept []*askedLogin
	for range maxAskedPerUser {
		a := mk("u1", "s1")
		if _, err := l.issue(a); err != nil {
			t.Fatal(err)
		}
		kept = append(kept, a)
	}
	over := mk("u1", "s2")
	if _, err := l.issue(over); !errors.Is(err, errTooManyAsked) || string(over.login.Secret) == "x1" {
		t.Fatalf("over the limit: %v", err)
	}
	if _, err := l.issue(mk("u2", "s3")); err != nil {
		t.Fatal(err)
	}
	l.closeSession("s1")
	if len(l.pending) != 1 || string(kept[0].login.Secret) == "x1" {
		t.Fatalf("%d left", len(l.pending))
	}
}
