package loginaddress

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

type allowAll struct{}

func (allowAll) Authorize(context.Context, string, rbac.Permission, string) error { return nil }

type deny struct{}

func (deny) Authorize(context.Context, string, rbac.Permission, string) error {
	return rbac.ErrForbidden
}

type env struct {
	db    *store.DB
	s     *Service
	org   *org.Service
	inv   *inventory.Service
	creds *credential.Service
	ws    string
}

func newEnv(t *testing.T) env {
	t.Helper()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	v := vault.New(db.DB)
	if err := v.Initialize(t.Context(), vault.InitOptions{Key: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}
	log := audit.New(db.DB)
	e := env{db: db, org: org.New(db.DB, log, allowAll{}), inv: inventory.New(db.DB, log, allowAll{}), creds: credential.New(db.DB, log, v, allowAll{})}
	w, err := e.org.CreateWorkspace(t.Context(), "u", "A", "")
	if err != nil {
		t.Fatal(err)
	}
	e.ws = w.ID
	e.s = &Service{DB: db.DB, Audit: log, Authz: allowAll{}, Inventory: e.inv, Creds: e.creds}
	return e
}

func (e env) profile(t *testing.T, name string, k credential.Kind) string {
	t.Helper()
	in := credential.NewProfile{Name: name, Kind: k, SecretType: credential.SecretPassword, Secret: []byte("s3cret-pw")}
	if k != credential.KindVNC {
		in.Username = "root"
	}
	p, err := e.creds.CreateProfile(t.Context(), "u", e.ws, in)
	if err != nil {
		t.Fatal(err)
	}
	return p.ID
}

func (e env) host(t *testing.T, name, folder string, st *org.Settings, eps ...inventory.NewEndpoint) inventory.CreatedHost {
	t.Helper()
	h, err := e.inv.CreateHostSetup(t.Context(), "u", e.ws, inventory.HostSetup{Host: inventory.NewHost{Name: name, FolderID: folder}, Settings: st, Endpoints: eps})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (e env) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := e.db.ExecContext(t.Context(), q, args...); err != nil {
		t.Fatal(err)
	}
}

func (e env) pin(t *testing.T, endpoint, fp string) {
	e.exec(t, `INSERT INTO ssh_host_keys (endpoint_id, pinned_type, pinned_key, pinned_fingerprint, pinned_at, pinned_by)
		VALUES (?, 'ssh-ed25519', x'01', ?, '2026-01-01T00:00:00Z', 'u') ON CONFLICT (endpoint_id) DO UPDATE SET pinned_fingerprint = excluded.pinned_fingerprint`, endpoint, fp)
}

func (e env) waiting(t *testing.T) []Use {
	t.Helper()
	list, err := e.s.Waiting(t.Context(), "u", e.ws, nil)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func names(list []Use) string {
	var out []string
	for _, u := range list {
		out = append(out, u.HostName+"/"+u.Kind+">"+u.Address+" "+u.Key)
	}
	return strings.Join(out, ", ")
}

// TestWays: whatever way a password would go somewhere new, it waits: a
// folder's login, a changed address, a new key, a jump host, a VNC server
// behind SSH.
func TestWays(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	pw, screen := e.profile(t, "root", credential.KindSSH), e.profile(t, "screen", credential.KindVNC)
	f, err := e.org.CreateFolder(ctx, "u", e.ws, org.NewFolder{Name: "F"})
	if err != nil {
		t.Fatal(err)
	}
	old := e.host(t, "old", "", &org.Settings{SSHCredentialProfile: &pw}, inventory.NewEndpoint{Kind: "ssh", Address: "10.0.0.1"})
	ep := old.Endpoints[0].ID
	e.pin(t, ep, "SHA256:old")
	inFolder := e.host(t, "infolder", f.ID, nil, inventory.NewEndpoint{Kind: "ssh", Address: "10.0.0.2"},
		inventory.NewEndpoint{Kind: "vnc", Address: "127.0.0.1", Via: inventory.ViaSSH, Credential: screen})
	e.host(t, "unpinned", "", &org.Settings{SSHCredentialProfile: &pw}, inventory.NewEndpoint{Kind: "ssh", Address: "10.0.0.3"})

	// What was in use before counts as confirmed, once.
	if err := e.s.Seed(ctx); err != nil {
		t.Fatal(err)
	}
	if l := e.waiting(t); len(l) != 0 {
		t.Fatalf("after the takeover: %s", names(l))
	}
	e.pin(t, inFolder.Endpoints[0].ID, "SHA256:two")
	if l := names(e.waiting(t)); l != "infolder/vnc>127.0.0.1 ssh:SHA256:two" {
		t.Fatalf("a VNC server behind SSH: %s", l)
	}
	if err := e.s.Seed(ctx); err != nil || len(e.waiting(t)) != 1 {
		t.Fatalf("a second start took more over: %v", err)
	}
	if err := e.org.SetFolderSettings(ctx, "u", e.ws, f.ID, org.Settings{SSHCredentialProfile: &pw}); err != nil {
		t.Fatal(err)
	}
	if l := e.waiting(t); len(l) != 2 {
		t.Fatalf("a folder's login: %s", names(l))
	}
	e.pin(t, ep, "SHA256:other")
	if l := names(e.waiting(t)); !strings.Contains(l, "old/ssh>10.0.0.1 SHA256:other") {
		t.Fatalf("another key: %s", l)
	}
	e.pin(t, ep, "SHA256:old")
	address := "10.0.0.9"
	if _, err := e.inv.UpdateEndpoint(ctx, "u", e.ws, old.Host.ID, ep, inventory.EndpointUpdate{Address: &address}); err != nil {
		t.Fatal(err)
	}
	e.pin(t, ep, "SHA256:old")
	list := e.waiting(t)
	if l := names(list); len(list) != 3 || !strings.Contains(l, "old/ssh>10.0.0.9 SHA256:old") {
		t.Fatalf("another address: %s", l)
	}

	// Confirming: the right first, then the proof, then exactly what was seen.
	denied := *e.s
	denied.Authz = deny{}
	if _, err := denied.Confirm(ctx, "op", e.ws, list, credential.ConfirmedPassword); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("without the right: %v", err)
	}
	if _, err := e.s.Confirm(ctx, "u", e.ws, list, ""); !errors.Is(err, credential.ErrUnconfirmed) || len(e.waiting(t)) != 3 {
		t.Errorf("without a proof: %v", err)
	}
	stale := list[0]
	stale.Key = "SHA256:evil"
	if _, err := e.s.Confirm(ctx, "u", e.ws, []Use{stale}, credential.ConfirmedPassword); !errors.Is(err, ErrNothing) {
		t.Errorf("a key that is not there: %v", err)
	}
	if n, err := e.s.Confirm(ctx, "u", e.ws, append(list[:2:2], stale), credential.ConfirmedPassword); err != nil || n != 2 || len(e.waiting(t)) != 1 {
		t.Errorf("confirmed %d, %v", n, err)
	}
	var events int
	if err := e.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action = ? AND result = 'success' AND json_extract(details, '$.confirmed_by') = 'password'`,
		ActionConfirm).Scan(&events); err != nil || events != 2 {
		t.Errorf("%d events, %v", events, err)
	}
}

// TestTyped: a login typed for a host needs no proof there, and nowhere else.
func TestTyped(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	pw := e.profile(t, "root", credential.KindSSH)
	h := e.host(t, "new", "", &org.Settings{SSHCredentialProfile: &pw}, inventory.NewEndpoint{Kind: "ssh", Address: "New.example"})
	other := e.host(t, "other", "", &org.Settings{SSHCredentialProfile: &pw}, inventory.NewEndpoint{Kind: "ssh", Address: "other.example"})
	if err := e.s.Typed(t.Context(), "u", e.ws, h.Host.ID, pw); err != nil {
		t.Fatal(err)
	}
	e.pin(t, h.Endpoints[0].ID, "SHA256:one")
	e.pin(t, other.Endpoints[0].ID, "SHA256:two")
	if l := names(e.waiting(t)); l != "other/ssh>other.example SHA256:two" {
		t.Fatalf("waiting: %s", l)
	}
	// Looking binds nothing. The same address on another host, or behind a jump
	// host, is another server.
	var bound int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM login_addresses WHERE host_key LIKE 'SHA256:%'`).Scan(&bound); err != nil || bound != 0 {
		t.Errorf("reading the list bound %d keys, %v", bound, err)
	}
	twin := e.host(t, "twin", "", &org.Settings{SSHCredentialProfile: &pw}, inventory.NewEndpoint{Kind: "ssh", Address: "new.example"})
	e.pin(t, twin.Endpoints[0].ID, "SHA256:evil")
	if l := names(e.waiting(t)); !strings.Contains(l, "twin/ssh>new.example SHA256:evil") {
		t.Errorf("a typed login goes to another host's server: %s", l)
	}
	behind := e.host(t, "behind", "", &org.Settings{SSHCredentialProfile: &pw, JumpHost: &h.Host.ID}, inventory.NewEndpoint{Kind: "ssh", Address: "10.0.0.5"})
	if err := e.s.Typed(t.Context(), "u", e.ws, behind.Host.ID, pw); err != nil {
		t.Fatal(err)
	}
	e.pin(t, behind.Endpoints[0].ID, "SHA256:behind")
	if l := names(e.waiting(t)); !strings.Contains(l, "behind/ssh>10.0.0.5 SHA256:behind") {
		t.Errorf("behind a jump host without a proof: %s", l)
	}
	// Used once, the first key takes its place, with an event.
	if _, err := e.creds.UseForHost(t.Context(), "u", e.ws, h.Host.ID, pw, credential.KindSSH,
		credential.Address{Host: "new.example", Port: 22, Key: "SHA256:one", Endpoint: h.Endpoints[0].ID}); err != nil {
		t.Fatal(err)
	}
	e.pin(t, h.Endpoints[0].ID, "SHA256:three")
	if l := names(e.waiting(t)); !strings.Contains(l, "new/ssh>new.example SHA256:three") {
		t.Errorf("a second key passed: %s", l)
	}
}
