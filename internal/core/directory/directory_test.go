package directory

import (
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault/vaulttest"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

const (
	svcDN   = "cn=lumarack,ou=services,dc=corp,dc=test"
	svcPass = "service-password" // #nosec G101 -- test value
	aliceDN = "uid=alice,ou=people,dc=corp,dc=test"
	aliceID = "11111111-2222-3333-4444-555555555555"
	bobDN   = "uid=bob,ou=people,dc=corp,dc=test"
	bobID   = "21111111-2222-3333-4444-555555555555"
)

type env struct {
	*Service
	f     *fakeDir
	users *auth.Service
	authz *rbac.Service
	v     *vault.Service
	db    *store.DB
	clock time.Time
}

func groupID(n int) string { return fmt.Sprintf("99999999-0000-0000-0000-%012d", n) }

func newEnv(t *testing.T, f *fakeDir) *env {
	t.Helper()
	ctx := t.Context()
	db, err := store.Open(ctx, storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	log := audit.New(db.DB)
	v := vault.New(db.DB)
	if err := v.Initialize(ctx, vault.InitOptions{Passphrase: []byte("an unseal passphrase")}); err != nil {
		t.Fatal(err)
	}
	e := &env{f: f, v: v, db: db, users: auth.New(db.DB, nil, log, auth.WithVault(v)), authz: rbac.New(db.DB, log), clock: time.Now()}
	e.Service = New(Deps{DB: db.DB, Accounts: e.users, Groups: e.authz, Vault: v, Audit: log, Log: slog.New(slog.DiscardHandler)})
	e.now = func() time.Time { return e.clock }
	e.users.SetDirectoryVerifier(e.Verify)
	return e
}

// openLDAP is a directory of the other kind, with alice and bob.
func openLDAP(t *testing.T, direct bool, opts ...certOption) *fakeDir {
	f := newFake(t, direct, opts...)
	for _, dn := range []string{"dc=corp,dc=test", "ou=people,dc=corp,dc=test", "ou=groups,dc=corp,dc=test"} {
		f.add(dn, map[string][]string{})
	}
	f.pass[svcDN] = svcPass
	f.add(aliceDN, map[string][]string{"uid": {"alice"}, "entryUUID": {aliceID}, "cn": {"Alice Example"}})
	f.pass[aliceDN] = "alice-password"
	f.add(bobDN, map[string][]string{"uid": {"bob"}, "entryUUID": {bobID}, "cn": {"Bob"}})
	f.pass[bobDN] = "bob-password"
	return f
}

func (e *env) config() Change {
	return Change{Config: Config{Enabled: true, Name: "Corp", Kind: KindLDAP, Servers: []string{e.f.addr}, TLS: TLSDirect, CA: e.f.ca,
		Bind: BindService, BindDN: svcDN, BaseDN: "dc=corp,dc=test", Provision: true}, Secret: []byte(svcPass)}
}

func (e *env) configure(t *testing.T, change func(*Change)) {
	t.Helper()
	ch := e.config()
	if change != nil {
		change(&ch)
	}
	if err := e.Configure(t.Context(), "admin", ch); err != nil {
		t.Fatal(err)
	}
}

func (e *env) signIn(t *testing.T, name, password string) (auth.LoginResult, error) {
	t.Helper()
	return e.SignIn(t.Context(), name, []byte(password), "192.0.2.1")
}

// reason is the audited reason of a refusal, a problem's code, or "".
func reason(err error) string {
	var r *Refusal
	var p *Problem
	switch {
	case errors.As(err, &r):
		return r.Reason
	case errors.As(err, &p):
		return p.Code
	case err != nil:
		return err.Error()
	}
	return ""
}

func (e *env) want(t *testing.T, name, password, want string) {
	t.Helper()
	if _, err := e.signIn(t, name, password); reason(err) != want {
		t.Errorf("%q: %v, want %q", name, err, want)
	}
}

func TestSignIn(t *testing.T) {
	t.Parallel()
	for _, direct := range []bool{true, false} {
		e := newEnv(t, openLDAP(t, direct))
		e.configure(t, func(ch *Change) {
			if !direct {
				ch.TLS = TLSStart
			}
		})
		res, err := e.signIn(t, "ALICE", "alice-password")
		if err != nil || res.Session.User.Username != "alice" || res.Session.Via != auth.ViaDirectory {
			t.Fatalf("ldaps %t: %v, %+v", direct, err, res.Session)
		}
		again, err := e.signIn(t, "alice", "alice-password")
		if err != nil || again.Session.User.ID != res.Session.User.ID {
			t.Fatalf("second sign-in: %v", err)
		}
		e.want(t, "alice", "wrong", "wrong_password")
		e.want(t, "nobody", "x", "unknown_user")
		// Never a bind without a password, which the server would accept.
		before := len(e.f.binds)
		e.want(t, "alice", "", "wrong_password")
		e.want(t, "alice", "a\x00b", "wrong_password")
		e.want(t, "al*ce", "x", "wrong_password")
		if len(e.f.binds) != before {
			t.Error("a refused input reached the directory")
		}
	}
}

func TestNoDirectoryNoSignIn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	if _, err := e.signIn(t, "alice", "alice-password"); !errors.Is(err, ErrOff) {
		t.Errorf("not set up: %v", err)
	}
	e.configure(t, func(ch *Change) { ch.Enabled = false })
	if _, err := e.signIn(t, "alice", "alice-password"); !errors.Is(err, ErrOff) {
		t.Errorf("turned off: %v", err)
	}
	if _, on, err := e.Public(t.Context()); on || err != nil {
		t.Errorf("shown on the sign-in page: %v", err)
	}
	e.configure(t, nil)
	e.v.Seal()
	if _, err := e.signIn(t, "alice", "alice-password"); !errors.Is(err, vault.ErrSealed) {
		t.Errorf("sealed: %v", err)
	}
}

// Nothing but a verified TLS connection carries a password (T163).
func TestTLSOnly(t *testing.T) {
	t.Parallel()
	expired := func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }
	named := func(c *x509.Certificate) { c.IPAddresses = nil }
	for name, tc := range map[string]struct {
		direct bool
		opt    certOption
		change func(*Change)
		noTLS  bool
		want   string
	}{
		"unknown CA":            {direct: true, change: func(ch *Change) { ch.CA = "" }, want: CodeUntrusted},
		"unknown CA, starttls":  {change: func(ch *Change) { ch.CA = "" }, want: CodeUntrusted},
		"expired":               {direct: true, opt: expired, want: CodeExpired},
		"expired, starttls":     {opt: expired, want: CodeExpired},
		"other name":            {direct: true, opt: named, want: CodeWrongName},
		"other name, starttls":  {opt: named, want: CodeWrongName},
		"starttls refused":      {noTLS: true, want: CodeTLS},
		"ldaps to a plain port": {change: func(ch *Change) { ch.TLS = TLSDirect }, want: CodeTLS},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			opts := []certOption{}
			if tc.opt != nil {
				opts = append(opts, tc.opt)
			}
			e := newEnv(t, openLDAP(t, tc.direct, opts...))
			e.f.noTLS = tc.noTLS
			e.configure(t, func(ch *Change) {
				if !tc.direct {
					ch.TLS = TLSStart
				}
				if tc.change != nil {
					tc.change(ch)
				}
			})
			e.want(t, "alice", "alice-password", tc.want)
			if len(e.f.binds) != 0 {
				t.Errorf("a password was sent: %q", e.f.binds)
			}
		})
	}
}

// Wrong passwords stop here before the directory counts enough to lock the
// account, whatever form of the name is used (T166).
func TestFailuresPause(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	e.configure(t, nil)
	for _, name := range []string{"alice", "Alice", "ALICE"} {
		e.want(t, name, "wrong", "wrong_password")
	}
	e.want(t, "alice", "alice-password", "paused")
	if n := e.f.bindsAs(aliceDN); n != 3 {
		t.Errorf("%d binds as alice", n)
	}
	e.want(t, "bob", "bob-password", "")
	e.clock = e.clock.Add(31 * time.Minute)
	e.want(t, "alice", "alice-password", "")
	e.want(t, "alice", "wrong", "wrong_password")
	e.want(t, "alice", "alice-password", "")
	for range 3 {
		e.want(t, "alice", "wrong", "wrong_password") // the count began again
	}
}

// Every refusal costs one bind, so that it does not tell whether the name
// exists or is disabled.
func TestRefusalsLookAlike(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	e.configure(t, nil)
	e.f.set(bobDN, "pwdAccountLockedTime", "000001010000Z")
	for name, want := range map[string]string{"nobody": "unknown_user", "bob": "disabled", "alice": "wrong_password"} {
		before := len(e.f.binds)
		_, err := e.signIn(t, name, "wrong")
		if reason(err) != want || !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Errorf("%s: %v", name, err)
		}
		if n := len(e.f.binds) - before; n != 2 { // the service account's and one more
			t.Errorf("%s: %d binds", name, n)
		}
	}
	if e.f.bindsAs(bobDN) != 0 {
		t.Error("a bind as a disabled account")
	}
}

func TestAmbiguousName(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	e.configure(t, nil)
	e.f.add("uid=alice,ou=groups,dc=corp,dc=test", map[string][]string{"uid": {"alice"}, "entryUUID": {groupID(1)}})
	e.want(t, "alice", "alice-password", "unknown_user")
	e.configure(t, func(ch *Change) { ch.UserFilter = "(cn=Alice*)" })
	e.want(t, "alice", "alice-password", "")
	e.want(t, "bob", "bob-password", "unknown_user")
}

// Accounts are linked to the entry's ID. A name decides nothing (T168).
func TestIdentity(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	ctx := t.Context()
	if _, err := e.users.CreateUser(ctx, auth.NewUser{Username: "alice", Password: []byte("a-long-password-here"), InstanceAdmin: true}); err != nil {
		t.Fatal(err)
	}
	e.configure(t, nil)
	_, err := e.signIn(t, "alice", "alice-password")
	if reason(err) != "username_not_usable" || errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("a taken name: %v", err)
	}
	res, err := e.signIn(t, "bob", "bob-password")
	if err != nil {
		t.Fatal(err)
	}
	// Renamed in the directory: still the same account here.
	e.f.set(bobDN, "uid", "robert")
	again, err := e.signIn(t, "robert", "bob-password")
	if err != nil || again.Session.User.ID != res.Session.User.ID {
		t.Fatalf("renamed: %v", err)
	}
	// Deleted and created again with the same name: somebody else.
	e.f.set(bobDN, "uid", "bob")
	e.f.set(bobDN, "entryUUID", groupID(7))
	if _, err := e.signIn(t, "bob", "bob-password"); reason(err) != "username_not_usable" {
		t.Fatalf("created again: %v", err)
	}
	e.configure(t, func(ch *Change) { ch.Provision = false })
	if _, err := e.signIn(t, "bob", "bob-password"); reason(err) != "not_linked" {
		t.Fatalf("without provisioning: %v", err)
	}
	// A new configuration is another directory.
	e.f.set(bobDN, "entryUUID", bobID)
	if err := e.Remove(ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	e.configure(t, nil)
	if _, err := e.signIn(t, "bob", "bob-password"); reason(err) != "not_linked" && reason(err) != "username_not_usable" {
		t.Fatalf("after deleting the configuration: %v", err)
	}
}

func (e *env) alive(t *testing.T, res auth.LoginResult) bool {
	t.Helper()
	_, err := e.users.Check(t.Context(), res.Token)
	return err == nil
}

func (e *env) issuer(t *testing.T) string {
	t.Helper()
	v, err := e.Config(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return v.Issuer
}

func (e *env) fakeState(change func(f *fakeDir)) {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()
	change(e.f)
}

func (e *env) mapGroup(t *testing.T, key string, role rbac.Role) {
	t.Helper()
	if _, err := e.authz.CreateMapping(t.Context(), "admin", rbac.Mapping{Provider: auth.ProviderDirectory, Issuer: e.issuer(t), GroupKey: key, GroupName: key,
		WorkspaceID: "w", Role: role}); err != nil {
		t.Fatal(err)
	}
}

// Nested groups count, loops end, and what a group gave goes with it (T172).
func TestGroupsAndRecheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	ctx := t.Context()
	if _, err := e.db.ExecContext(ctx, `INSERT INTO workspaces (id, name) VALUES ('w', 'w')`); err != nil {
		t.Fatal(err)
	}
	e.configure(t, nil)
	g := func(n int, member ...string) string {
		dn := fmt.Sprintf("cn=g%d,ou=groups,dc=corp,dc=test", n)
		e.f.add(dn, map[string][]string{"cn": {fmt.Sprintf("g%d", n)}, "entryUUID": {groupID(n)}, "objectClass": {"groupOfNames"}, "member": member})
		return dn
	}
	// g1 (alice) in g2 in g3 in g1 again.
	g1 := g(1, aliceDN, "cn=g3,ou=groups,dc=corp,dc=test")
	g2 := g(2, g1)
	g(3, g2)
	e.mapGroup(t, groupID(3), rbac.RoleOperator)
	res, err := e.signIn(t, "alice", "alice-password")
	if err != nil {
		t.Fatal(err)
	}
	id := res.Session.User.ID
	may := func() bool { return e.authz.Authorize(ctx, id, rbac.PermConnect, "w") == nil }
	if !may() {
		t.Fatal("a nested group gives nothing")
	}
	bob, err := e.signIn(t, "bob", "bob-password")
	if err != nil || e.authz.Authorize(ctx, bob.Session.User.ID, rbac.PermView, "w") == nil {
		t.Fatalf("bob: %v", err)
	}
	// An answer without an ID is incomplete and changes nothing.
	e.f.set(g2, "entryUUID")
	e.Recheck(ctx)
	if !may() || !e.alive(t, res) || e.lastCheck.Load().Problem != CodeIncomplete || e.lastCheck.Load().Users != 1 {
		t.Fatalf("after an incomplete answer: %+v", e.lastCheck.Load())
	}
	e.f.set(g2, "entryUUID", groupID(2))
	e.f.set(g1, "member", bobDN)
	e.Recheck(ctx)
	if may() || !e.alive(t, res) {
		t.Fatal("the right outlives the group, or the session does not")
	}
	if e.authz.Authorize(ctx, bob.Session.User.ID, rbac.PermConnect, "w") != nil {
		t.Fatal("the recheck gives nothing new")
	}
	// Disabled, then deleted.
	e.f.set(bobDN, "nsAccountLock", "TRUE")
	e.f.remove(aliceDN)
	e.Recheck(ctx)
	if e.alive(t, bob) || e.alive(t, res) || e.authz.Authorize(ctx, bob.Session.User.ID, rbac.PermView, "w") == nil {
		t.Fatal("still signed in")
	}
	if c := e.lastCheck.Load(); c.Problem != "" || c.Users != 2 {
		t.Fatalf("check = %+v", c)
	}
}

// A directory that gives up has not said that anyone is gone (T172).
func TestSlowDirectoryEndsNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	ctx := t.Context()
	e.configure(t, nil)
	res, err := e.signIn(t, "alice", "alice-password")
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []int64{3, 11, 51} {
		e.fakeState(func(f *fakeDir) { f.code = code })
		e.Recheck(ctx)
		if c := e.lastCheck.Load(); !e.alive(t, res) || c.Problem != CodeSlow {
			t.Fatalf("result %d: alive %t, %+v", code, e.alive(t, res), c)
		}
		e.want(t, "alice", "alice-password", CodeSlow)
	}
}

// One user whose answer breaks the connection does not keep the others from
// being checked.
func TestRecheckGoesOn(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	e.configure(t, nil)
	alice, err := e.signIn(t, "alice", "alice-password")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := e.signIn(t, "bob", "bob-password")
	if err != nil {
		t.Fatal(err)
	}
	e.f.remove(bobDN)
	e.fakeState(func(f *fakeDir) { f.cut = aliceID })
	e.Recheck(t.Context())
	if !e.alive(t, alice) || e.alive(t, bob) {
		t.Fatalf("alice %t, bob %t, %+v", e.alive(t, alice), e.alive(t, bob), e.lastCheck.Load())
	}
}

// Rights through groups are kept current for someone who goes on with their
// Lumarack password, and those of an earlier configuration count no more.
func TestRecheckPasswordSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	ctx := t.Context()
	if _, err := e.db.ExecContext(ctx, `INSERT INTO workspaces (id, name) VALUES ('w', 'w')`); err != nil {
		t.Fatal(err)
	}
	e.configure(t, nil)
	e.f.add("cn=g1,ou=groups,dc=corp,dc=test", map[string][]string{"cn": {"g1"}, "entryUUID": {groupID(1)},
		"objectClass": {"groupOfNames"}, "member": {aliceDN}})
	e.mapGroup(t, groupID(1), rbac.RoleOperator)
	res, err := e.signIn(t, "alice", "alice-password")
	if err != nil {
		t.Fatal(err)
	}
	id := res.Session.User.ID
	may := func() bool { return e.authz.Authorize(ctx, id, rbac.PermConnect, "w") == nil }
	if _, err := e.db.ExecContext(ctx, `UPDATE sessions SET via = 'password', recheck_by = NULL`); err != nil || !may() {
		t.Fatal(err)
	}
	e.f.set("cn=g1,ou=groups,dc=corp,dc=test", "member", bobDN)
	e.Recheck(ctx)
	if may() || !e.alive(t, res) {
		t.Fatal("the right outlives the group, or the password session does not")
	}
	// Another configuration: its group may have the same key.
	e.f.set("cn=g1,ou=groups,dc=corp,dc=test", "member", aliceDN)
	if err := e.Remove(ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	e.configure(t, nil)
	if _, err := e.db.ExecContext(ctx, `UPDATE users SET external_issuer = ? WHERE id = ?`, e.issuer(t), id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.signIn(t, "alice", "alice-password"); err != nil || may() {
		t.Fatalf("a mapping of the earlier configuration counts: %v", err)
	}
}

func TestTurningOffEndsSessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	ctx := t.Context()
	off := func(ch *Change) { ch.Enabled = false }
	for name, end := range map[string]func() error{
		"off":     func() error { ch := e.config(); off(&ch); return e.Configure(ctx, "admin", ch) },
		"removed": func() error { return e.Remove(ctx, "admin") },
	} {
		e.configure(t, nil)
		res, err := e.signIn(t, "alice", "alice-password")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := end(); err != nil || e.alive(t, res) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := e.db.ExecContext(ctx, `DELETE FROM users`); err != nil {
			t.Fatal(err)
		}
	}
}

// The password goes only where it was entered for (T170).
func TestSecretStaysPut(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	ctx := t.Context()
	e.configure(t, nil)
	e.configure(t, func(ch *Change) { ch.Secret, ch.Name = nil, "Renamed" })
	e.want(t, "alice", "alice-password", "")
	vaulttest.Owns(t, e.db.DB, e.v, StoredSecrets, 1)
	_, otherCA := newCert(t)
	for name, change := range map[string]func(*Change){
		"server":  func(ch *Change) { ch.Servers = []string{"127.0.0.1:1"} },
		"tls":     func(ch *Change) { ch.TLS = TLSStart },
		"CA":      func(ch *Change) { ch.CA = otherCA },
		"account": func(ch *Change) { ch.BindDN = bobDN },
	} {
		ch := e.config()
		ch.Secret = nil
		change(&ch)
		if err := e.Configure(ctx, "admin", ch); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s changed: %v", name, err)
		}
		if _, err := e.Test(ctx, "admin", ch, "", nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s changed in a test: %v", name, err)
		}
	}
	e.want(t, "alice", "alice-password", "")
	// An edited row does not open the secret either.
	if _, err := e.db.ExecContext(ctx, `UPDATE directory_config SET config = replace(config, ?, ?)`, svcDN, bobDN); err != nil {
		t.Fatal(err)
	}
	if _, err := e.signIn(t, "alice", "alice-password"); err == nil {
		t.Error("an edited account gets the password")
	}
}

// A wrong password of the service account is not sent again and again.
func TestServiceAccountIsNotLocked(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	e.configure(t, nil)
	e.want(t, "alice", "alice-password", "")
	e.f.mu.Lock()
	e.f.pass[svcDN] = "changed"
	e.f.mu.Unlock()
	before := e.f.bindsAs(svcDN)
	for range 3 {
		e.want(t, "alice", "alice-password", CodeBind)
	}
	e.want(t, "alice", "alice-password", CodePaused)
	e.Recheck(t.Context())
	if n := e.f.bindsAs(svcDN) - before; n != 3 {
		t.Errorf("%d binds", n)
	}
	if c := e.lastCheck.Load(); c.Problem != CodePaused {
		t.Errorf("check = %+v", c)
	}
}

func TestVerifyAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	ctx := t.Context()
	e.configure(t, nil)
	res, err := e.signIn(t, "alice", "alice-password")
	if err != nil {
		t.Fatal(err)
	}
	u := res.Session.User
	if err := e.Verify(ctx, u, []byte("alice-password")); err != nil {
		t.Errorf("right: %v", err)
	}
	for _, p := range []string{"wrong", ""} {
		if err := e.Verify(ctx, u, []byte(p)); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Errorf("%q: %v", p, err)
		}
	}
	e.f.mu.Lock()
	e.f.answer = func(int64) []byte { return []byte("nonsense") }
	e.f.mu.Unlock()
	if err := e.Verify(ctx, u, []byte("alice-password")); !errors.Is(err, auth.ErrDirectoryUnavailable) {
		t.Errorf("no answer: %v", err)
	}
}

func TestReferralsAreNotFollowed(t *testing.T) {
	t.Parallel()
	other := openLDAP(t, true)
	e := newEnv(t, openLDAP(t, true))
	e.f.refs = []string{"ldaps://" + other.addr + "/dc=corp,dc=test"}
	e.configure(t, nil)
	e.want(t, "alice", "alice-password", "")
	if other.open != 0 {
		t.Error("the referral was followed")
	}
}

func TestSecondServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	e.configure(t, func(ch *Change) { ch.Servers = []string{"127.0.0.1:1", e.f.addr} })
	e.want(t, "alice", "alice-password", "")
	e.configure(t, func(ch *Change) { ch.Servers = []string{"169.254.169.254:636"} })
	e.want(t, "alice", "alice-password", CodeDenied)
}

func TestAdminTest(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	ctx := t.Context()
	run := func(change func(*Change), login, password string) string {
		t.Helper()
		ch := e.config()
		if change != nil {
			change(&ch)
		}
		res, err := e.Test(ctx, "admin", ch, login, []byte(password))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, s := range res.Steps {
			out = append(out, s.Name+":"+s.Problem)
		}
		return strings.Join(out, " ")
	}
	for _, tc := range []struct {
		change          func(*Change)
		login, password string
		want            string
	}{
		{nil, "", "", "connect: account: base:"},
		{nil, "alice", "", "connect: account: base: user: groups:"},
		{nil, "alice", "alice-password", "connect: account: base: user: password: groups:"},
		{nil, "alice", "no", "connect: account: base: user: password:wrong_password"},
		{nil, "nobody", "", "connect: account: base: user:unknown_user"},
		{func(ch *Change) { ch.BaseDN = "dc=other" }, "", "", "connect: account: base:base_not_found"},
		{func(ch *Change) { ch.GroupBase = "ou=nope,dc=corp,dc=test" }, "", "", "connect: account: base: base:base_not_found"},
		{func(ch *Change) { ch.Servers = []string{"127.0.0.1:1", e.f.addr} }, "", "", "connect:no_connection connect: account: base:"},
		{func(ch *Change) { ch.Secret = []byte("no") }, "", "", "connect: account:account_refused"},
	} {
		if got := run(tc.change, tc.login, tc.password); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.login, got, tc.want)
		}
	}
	// Tests saved nothing.
	if v, err := e.Config(ctx); err != nil || v.Configured {
		t.Errorf("config = %+v, %v", v, err)
	}
	if _, err := e.FindUser(ctx, "alice"); !errors.Is(err, ErrOff) {
		t.Errorf("without a configuration: %v", err)
	}
	e.configure(t, func(ch *Change) { ch.Enabled = false })
	if u, err := e.FindUser(ctx, "alice"); err != nil || u == nil || u.ID != aliceID || u.Name != "Alice Example" {
		t.Errorf("found %+v, %v", u, err)
	}
	e.f.add("cn=ops,ou=groups,dc=corp,dc=test", map[string][]string{"cn": {"Rack Ops"}, "entryUUID": {groupID(4)}, "objectClass": {"groupOfNames"}})
	if g, err := e.FindGroups(ctx, "ops"); err != nil || len(g) != 1 || g[0].Key != groupID(4) || g[0].Name != "Rack Ops" {
		t.Errorf("groups %+v, %v", g, err)
	}
}

func TestConfigRules(t *testing.T) {
	t.Parallel()
	e := &env{f: &fakeDir{addr: "dir.test:636"}}
	for name, change := range map[string]func(*Config){
		"no name":          func(c *Config) { c.Name = "" },
		"kind":             func(c *Config) { c.Kind = "nis" },
		"no server":        func(c *Config) { c.Servers = nil },
		"four servers":     func(c *Config) { c.Servers = []string{"a:1", "b:1", "c:1", "d:1"} },
		"twice":            func(c *Config) { c.Servers = []string{"a:1", "a:1"} },
		"no port":          func(c *Config) { c.Servers = []string{"dir.test"} },
		"a URL":            func(c *Config) { c.Servers = []string{"ldap://dir.test:389"} },
		"zone":             func(c *Config) { c.Servers = []string{"[fe80::1%eth0]:636"} },
		"plain":            func(c *Config) { c.TLS = "none" },
		"no TLS":           func(c *Config) { c.TLS = "" },
		"direct elsewhere": func(c *Config) { c.Bind, c.UPNSuffix = BindDirect, "corp.test" },
		"no account":       func(c *Config) { c.BindDN = "" },
		"base":             func(c *Config) { c.BaseDN = "not a dn" },
		"group base":       func(c *Config) { c.GroupBase = "nope" },
		"attribute":        func(c *Config) { c.LoginAttr = "uid)(x" },
		"open filter":      func(c *Config) { c.UserFilter = "(cn=a" },
		"two filters":      func(c *Config) { c.UserFilter = "(cn=a)(cn=b)" },
		"escaping filter":  func(c *Config) { c.UserFilter = "(cn=a))(|(cn=*)" },
		"CA":               func(c *Config) { c.CA = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----" },
		"failures":         func(c *Config) { c.MaxFailures = 11 },
	} {
		c := e.config().Config
		change(&c)
		if _, err := c.check(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c, err := e.config().check()
	if err != nil || c.LoginAttr != "uid" || c.MaxFailures != DefaultMaxFailures {
		t.Errorf("defaults = %+v, %v", c, err)
	}
}

// --- Active Directory ---

func sid(rid uint32) string {
	b := []byte{1, 5, 0, 0, 0, 0, 0, 5}
	for _, v := range []uint32{21, 1, 2, 3, rid} {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	return string(b)
}

func activeDirectory(t *testing.T) *fakeDir {
	f := newFake(t, true)
	f.add("dc=corp,dc=test", map[string][]string{})
	f.pass["svc@corp.test"] = svcPass
	user := func(dn, sam, upn string, n byte) {
		f.add(dn, map[string][]string{"objectCategory": {"person"}, "objectClass": {"user"}, "sAMAccountName": {sam}, "userPrincipalName": {upn},
			"objectGUID": {strings.Repeat(string([]byte{n}), 16)}, "userAccountControl": {"512"}, "accountExpires": {"9223372036854775807"},
			"displayName": {sam}, "tokenGroups": {sid(513), sid(1105)}})
		f.pass[strings.ToLower(dn)], f.pass[strings.ToLower(upn)] = sam+"-password", sam+"-password"
	}
	user("CN=Ann,DC=corp,DC=test", "ann", "ann@corp.test", 1)
	user("CN=Ben,DC=corp,DC=test", "ben", "ben@corp.test", 2)
	return f
}

func (e *env) adConfig(ch *Change) {
	ch.Kind, ch.BindDN, ch.Provision = KindAD, "svc@corp.test", true
}

func TestActiveDirectory(t *testing.T) {
	t.Parallel()
	e := newEnv(t, activeDirectory(t))
	ctx := t.Context()
	if _, err := e.db.ExecContext(ctx, `INSERT INTO workspaces (id, name) VALUES ('w', 'w')`); err != nil {
		t.Fatal(err)
	}
	e.configure(t, e.adConfig)
	e.mapGroup(t, "S-1-5-21-1-2-3-1105", rbac.RoleViewer)
	res, err := e.signIn(t, "ann", "ann-password")
	if err != nil || e.authz.Authorize(ctx, res.Session.User.ID, rbac.PermView, "w") != nil {
		t.Fatalf("by account name: %v", err)
	}
	again, err := e.signIn(t, "ann@corp.test", "ann-password")
	if err != nil || again.Session.User.ID != res.Session.User.ID {
		t.Fatalf("by principal name: %v", err)
	}
	const ann = "CN=Ann,DC=corp,DC=test"
	// Groups that cannot be read are no empty list.
	e.f.hide["tokenGroups"] = true
	e.want(t, "ann", "ann-password", CodeIncomplete)
	e.f.hide["tokenGroups"] = false
	e.f.hide["userAccountControl"] = true
	e.want(t, "ann", "ann-password", CodeIncomplete)
	e.f.hide["userAccountControl"] = false

	e.Recheck(ctx)
	if !e.alive(t, res) {
		t.Fatal("ended without a reason")
	}
	e.f.set(ann, "userAccountControl", "514")
	e.want(t, "ann", "ann-password", "disabled")
	e.Recheck(ctx)
	if e.alive(t, res) || e.authz.Authorize(ctx, res.Session.User.ID, rbac.PermView, "w") == nil {
		t.Fatal("a disabled user goes on")
	}
	e.f.set(ann, "userAccountControl", "512")
	e.f.set(ann, "accountExpires", "133000000000000000") // 2022
	e.want(t, "ann", "ann-password", "expired")
}

func TestDirectBind(t *testing.T) {
	t.Parallel()
	e := newEnv(t, activeDirectory(t))
	ctx := t.Context()
	e.configure(t, func(ch *Change) {
		e.adConfig(ch)
		ch.Bind, ch.UPNSuffix, ch.Secret = BindDirect, "corp.test", nil
	})
	res, err := e.signIn(t, "ann", "ann-password")
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(res.Session.ExpiresAt); left > directLife+time.Minute {
		t.Errorf("lasts %s", left)
	}
	e.want(t, "ann@other.test", "ann-password", "unknown_user")
	e.want(t, "ann", "wrong", "wrong_password")
	if err := e.Verify(ctx, res.Session.User, []byte("ann-password")); err != nil {
		t.Errorf("again: %v", err)
	}
	// Ben's account name is the first part of a principal name that signs
	// somebody else in: the second bind notices.
	e.f.mu.Lock()
	e.f.pass["carl@corp.test"] = "carl-password"
	e.f.mu.Unlock()
	e.f.set("CN=Ben,DC=corp,DC=test", "sAMAccountName", "carl")
	e.want(t, "carl", "carl-password", "unknown_user")
	// Each of the two names of an account gets half of the failures, whatever
	// the accents (T166).
	for _, name := range []string{"ann@CORP.test", "\u00e1nn"} {
		e.want(t, name, "wrong", "wrong_password")
	}
	e.want(t, "ANN", "ann-password", "paused")
	for _, name := range []string{"\u0410nn", "\u0133nn", "ann\u017f"} {
		e.want(t, name, "wrong", "name_not_supported")
	}
	e.want(t, "ann @corp.test", "wrong", "wrong_password") // not asked
	// The name kept is the directory's, not the Lumarack one.
	if _, err := e.db.ExecContext(ctx, `UPDATE users SET username = 'someone' WHERE id = ?`, res.Session.User.ID); err != nil {
		t.Fatal(err)
	}
	e.clock = e.clock.Add(failureWindow)
	again, err := e.signIn(t, "ann", "ann-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Verify(ctx, again.Session.User, []byte("ann-password")); err != nil {
		t.Errorf("after a rename here: %v", err)
	}
	if _, err := e.FindUser(ctx, "ann"); !errors.Is(err, ErrNeedsAccount) {
		t.Errorf("lookup: %v", err)
	}
}

func TestSIDAndGUID(t *testing.T) {
	t.Parallel()
	if s, err := formatSID([]byte(sid(500))); err != nil || s != "S-1-5-21-1-2-3-500" {
		t.Errorf("sid = %q, %v", s, err)
	}
	for _, b := range []string{"", "\x01", sid(1)[:20], sid(1) + "x", "\x02" + sid(1)[1:]} {
		if s, err := formatSID([]byte(b)); err == nil {
			t.Errorf("%x gives %q", b, s)
		}
	}
	id := [16]byte{0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	swapGUID(&id)
	if s := formatUUID(id); s != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Errorf("guid = %s", s)
	}
}

// Broken and hostile answers end in an error, soon.
func TestHostileAnswers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, openLDAP(t, true))
	e.configure(t, nil)
	huge := []byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff}
	for name, raw := range map[string][]byte{"text": []byte("HTTP/1.1 400 Bad Request\r\n\r\n"), "huge": huge,
		"deep": slices.Repeat([]byte{0x30, 0x80}, 5000)} {
		e.f.mu.Lock()
		e.f.answer = func(int64) []byte { return raw }
		e.f.mu.Unlock()
		start := time.Now()
		_, err := e.signIn(t, "alice", "alice-password")
		var p *Problem
		if !errors.As(err, &p) || strings.Contains(err.Error(), "words") {
			t.Errorf("%s: %v", name, err)
		}
		if d := time.Since(start); d > requestTimeout+5*time.Second {
			t.Errorf("%s: took %s", name, d)
		}
	}
}
