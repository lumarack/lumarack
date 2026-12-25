package credential

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/id"
)

// member adds a user with role in ws and returns its ID.
func (e env) member(t *testing.T, ws string, role rbac.Role) string {
	t.Helper()
	u := "u-" + id.New()
	e.exec(t, `INSERT INTO users (id, username) VALUES (?, ?)`, u, u)
	if err := e.rbac.SetMembership(t.Context(), "actor", u, ws, role); err != nil {
		t.Fatal(err)
	}
	return u
}

func (e env) mkProfile(t *testing.T, ws, name string, k Kind, secret string) Profile {
	t.Helper()
	p, err := e.s.CreateProfile(t.Context(), "actor", ws, NewProfile{Name: name, Kind: k,
		SecretType: SecretPassword, Username: "root", Secret: []byte(secret)})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReveal(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws, other := e.workspace(t, "A"), e.workspace(t, "B")
	admin, ops := e.member(t, ws, rbac.RoleAdmin), e.member(t, ws, rbac.RoleOperator)
	otherAdmin := e.member(t, other, rbac.RoleAdmin)
	p := e.mkProfile(t, ws, "DC1 iDRAC root", KindBMC, "calvin-Secret-77")

	got, err := e.s.Reveal(t.Context(), admin, ws, p.ID, ConfirmedPassword)
	if err != nil || string(got) != "calvin-Secret-77" {
		t.Fatalf("Reveal = %q, %v", got, err)
	}
	ev := e.wantEvent(t, ActionReveal, "success")
	if ev.details["name"] != "DC1 iDRAC root" || ev.details["kind"] != "bmc" || ev.details["username"] != "root" ||
		strings.Contains(ev.raw, "calvin") {
		t.Fatalf("event %s", ev.raw)
	}

	tests := []struct {
		name          string
		actor, ws, id string
		want          error
	}{
		{"operator", ops, ws, p.ID, rbac.ErrForbidden},
		{"non-member", otherAdmin, ws, p.ID, rbac.ErrNotMember},
		{"other workspace's path", otherAdmin, other, p.ID, ErrNotFound},
		{"missing", admin, ws, id.New(), ErrNotFound},
		{"no actor", "", ws, p.ID, rbac.ErrForbidden},
	}
	for _, tc := range tests {
		got, err := e.s.Reveal(t.Context(), tc.actor, tc.ws, tc.id, ConfirmedPassword)
		if !errors.Is(err, tc.want) || got != nil {
			t.Errorf("%s: %q, %v, want %v", tc.name, got, err, tc.want)
			continue
		}
		ev := e.wantEvent(t, ActionReveal, "failure")
		if ev.details["error"] != tc.want.Error() || strings.Contains(ev.raw, "calvin") {
			t.Errorf("%s: event %s", tc.name, ev.raw)
		}
	}

	e.vault.Seal()
	if got, err := e.s.Reveal(t.Context(), admin, ws, p.ID, ConfirmedPassword); !errors.Is(err, vault.ErrSealed) || got != nil {
		t.Fatalf("sealed: %q, %v", got, err)
	}
	if ev := e.wantEvent(t, ActionReveal, "failure"); ev.details["error"] != vault.ErrSealed.Error() {
		t.Fatalf("sealed event %s", ev.raw)
	}
}

// TestSecretBoundToProfile: a secret_ref moved to another profile, even in
// another workspace, a changed kind or a secret written before binding is
// refused rather than decrypted for the wrong owner (T8); replacing the
// secret binds it.
func TestSecretBoundToProfile(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws, other := e.workspace(t, "A"), e.workspace(t, "B")
	admin, ops := e.member(t, ws, rbac.RoleAdmin), e.member(t, ws, rbac.RoleOperator)
	a := e.mkProfile(t, ws, "a", KindSSH, "secret-a")
	b := e.mkProfile(t, ws, "b", KindSSH, "secret-b")
	foreign := e.mkProfile(t, other, "f", KindSSH, "secret-f")
	ref := func(p Profile) string {
		var r string
		if err := e.db.QueryRowContext(t.Context(), `SELECT secret_ref FROM credential_profiles WHERE id = ?`, p.ID).Scan(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	refA, refB, refF := ref(a), ref(b), ref(foreign)

	wantUnreadable := func(what string, p Profile, k Kind) {
		t.Helper()
		if got, err := e.s.Reveal(t.Context(), admin, ws, p.ID, ConfirmedPassword); !errors.Is(err, ErrUnreadable) || got != nil {
			t.Errorf("%s: reveal %q, %v", what, got, err)
		}
		if c, err := e.s.Use(t.Context(), ops, ws, p.ID, k, there); !errors.Is(err, ErrUnreadable) || c.Secret != nil {
			t.Errorf("%s: use %v, %v", what, c, err)
		}
	}
	// Swap a's and b's secrets.
	e.exec(t, `UPDATE credential_profiles SET secret_ref = NULL WHERE id IN (?, ?)`, a.ID, b.ID)
	e.exec(t, `UPDATE credential_profiles SET secret_ref = ? WHERE id = ?`, refB, a.ID)
	e.exec(t, `UPDATE credential_profiles SET secret_ref = ? WHERE id = ?`, refA, b.ID)
	wantUnreadable("swapped", a, KindSSH)
	// Another workspace's secret.
	e.exec(t, `UPDATE credential_profiles SET secret_ref = NULL WHERE id = ?`, foreign.ID)
	e.exec(t, `UPDATE credential_profiles SET secret_ref = ? WHERE id = ?`, refF, b.ID)
	wantUnreadable("foreign", b, KindSSH)
	// Own secret, but the kind was changed.
	e.exec(t, `UPDATE credential_profiles SET secret_ref = NULL WHERE id = ?`, b.ID)
	e.exec(t, `UPDATE credential_profiles SET secret_ref = ?, kind = 'bmc' WHERE id = ?`, refA, a.ID)
	wantUnreadable("kind changed", a, KindBMC)
	// A secret written before T2.3b, bound to its record ID only.
	legacy, err := e.vault.PutSecret(t.Context(), []byte("legacy-pass"))
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, `UPDATE credential_profiles SET secret_ref = ? WHERE id = ?`, legacy, b.ID)
	wantUnreadable("legacy", b, KindSSH)
	if ev := e.wantEvent(t, ActionReveal, "failure"); ev.details["error"] != ErrUnreadable.Error() {
		t.Fatalf("event %s", ev.raw)
	}
	if _, err := e.s.UpdateProfile(t.Context(), "actor", ws, b.ID, ProfileUpdate{Secret: []byte("new-pass")}); err != nil {
		t.Fatal(err)
	}
	if got, err := e.s.Reveal(t.Context(), admin, ws, b.ID, ConfirmedPassword); err != nil || string(got) != "new-pass" {
		t.Fatalf("after replace: %q, %v", got, err)
	}
}

// TestSecretBoundToWorkspaceAndType covers the binding fields that
// TestSecretBoundToProfile changes only together with others: a profile row
// moved to another workspace with its own ID and secret, and a changed secret
// type, each fail to decrypt (T8).
func TestSecretBoundToWorkspaceAndType(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws, other := e.workspace(t, "A"), e.workspace(t, "B")
	admin, otherAdmin := e.member(t, ws, rbac.RoleAdmin), e.member(t, other, rbac.RoleAdmin)
	ops := e.member(t, ws, rbac.RoleOperator)
	otherOps := e.member(t, other, rbac.RoleOperator)
	moved := e.mkProfile(t, ws, "moved", KindSSH, "secret-moved")
	typed := e.mkProfile(t, ws, "typed", KindSSH, "secret-typed")

	e.exec(t, `UPDATE credential_profiles SET workspace_id = ? WHERE id = ?`, other, moved.ID)
	if got, err := e.s.Reveal(t.Context(), otherAdmin, other, moved.ID, ConfirmedPassword); !errors.Is(err, ErrUnreadable) || got != nil {
		t.Errorf("moved workspace: reveal %q, %v", got, err)
	}
	if c, err := e.s.Use(t.Context(), otherOps, other, moved.ID, KindSSH, there); !errors.Is(err, ErrUnreadable) || c.Secret != nil {
		t.Errorf("moved workspace: use %v, %v", c, err)
	}

	e.exec(t, `UPDATE credential_profiles SET secret_type = 'private_key' WHERE id = ?`, typed.ID)
	if got, err := e.s.Reveal(t.Context(), admin, ws, typed.ID, ConfirmedPassword); !errors.Is(err, ErrUnreadable) || got != nil {
		t.Errorf("type changed: reveal %q, %v", got, err)
	}
	if c, err := e.s.Use(t.Context(), ops, ws, typed.ID, KindSSH, there); !errors.Is(err, ErrUnreadable) || c.Secret != nil {
		t.Errorf("type changed: use %v, %v", c, err)
	}
}

func TestUse(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws, other := e.workspace(t, "A"), e.workspace(t, "B")
	ops, viewer := e.member(t, ws, rbac.RoleOperator), e.member(t, ws, rbac.RoleViewer)
	otherOps := e.member(t, other, rbac.RoleOperator)
	p := e.mkProfile(t, ws, "web", KindSSH, "use-Secret-42")
	events := e.count(t, `SELECT count(*) FROM audit_events`)

	c, err := e.s.Use(t.Context(), ops, ws, p.ID, KindSSH, there)
	if err != nil || string(c.Secret) != "use-Secret-42" || c.Username != "root" || c.SecretType != SecretPassword || c.ProfileID != p.ID {
		t.Fatalf("Use = %v, %v", c, err)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events`); n != events {
		t.Fatalf("Use wrote %d events", n-events)
	}

	// The credential never formats, logs or marshals its secret.
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("x", "cred", c)
	js, _ := json.Marshal(c)
	for _, out := range []string{fmt.Sprint(c), fmt.Sprintf("%+v %#v %s %q", c, c, c, c), logs.String(), string(js)} {
		if strings.Contains(out, "use-Secret-42") || !strings.Contains(out, "REDACTED") {
			t.Fatalf("credential shows its secret: %s", out)
		}
	}
	c.Clear()
	if !bytes.Equal(c.Secret, make([]byte, len("use-Secret-42"))) {
		t.Fatal("Clear left the secret")
	}

	tests := []struct {
		name          string
		actor, ws, id string
		kind          Kind
		want          error
	}{
		{"viewer", viewer, ws, p.ID, KindSSH, rbac.ErrForbidden},
		{"non-member", otherOps, ws, p.ID, KindSSH, rbac.ErrNotMember},
		{"other workspace's path", otherOps, other, p.ID, KindSSH, ErrNotFound},
		{"wrong kind", ops, ws, p.ID, KindBMC, ErrWrongKind},
		{"missing", ops, ws, id.New(), KindSSH, ErrNotFound},
	}
	for _, tc := range tests {
		if c, err := e.s.Use(t.Context(), tc.actor, tc.ws, tc.id, tc.kind, there); !errors.Is(err, tc.want) || c.Secret != nil {
			t.Errorf("%s: %v, %v, want %v", tc.name, c, err, tc.want)
		}
	}
	e.vault.Seal()
	if c, err := e.s.Use(t.Context(), ops, ws, p.ID, KindSSH, there); !errors.Is(err, vault.ErrSealed) || c.Secret != nil {
		t.Fatalf("sealed: %v, %v", c, err)
	}
}

// TestUseForHost: the credential is used on connect on the host the user
// connects to (T10.1b2): a folder-scoped operator inside their grant gets
// it, outside it or for a missing host gets rbac.ErrNotVisible, a viewer
// grant gets rbac.ErrForbidden; workspace members get Authorize's answer.
// there is where these tests send secrets; newEnv trusts every address.
var there = Address{Host: "192.0.2.1", Port: 22, Key: "SHA256:x"}

func TestUseForHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	ops, viewer := e.member(t, ws, rbac.RoleOperator), e.member(t, ws, rbac.RoleViewer)
	fa, err := e.org.CreateFolder(t.Context(), "actor", ws, org.NewFolder{Name: "FA"})
	if err != nil {
		t.Fatal(err)
	}
	fb, err := e.org.CreateFolder(t.Context(), "actor", ws, org.NewFolder{Name: "FB"})
	if err != nil {
		t.Fatal(err)
	}
	ha, hb := id.New(), id.New()
	e.exec(t, `INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES (?, ?, ?, 'a'), (?, ?, ?, 'b')`,
		ha, ws, fa.ID, hb, ws, fb.ID)
	scoped, scopedViewer := e.member(t, ws, rbac.RoleViewer), e.member(t, ws, rbac.RoleViewer)
	for _, u := range []struct {
		id   string
		role rbac.Role
	}{{scoped, rbac.RoleOperator}, {scopedViewer, rbac.RoleViewer}} {
		if err := e.rbac.SetScopedMembership(t.Context(), "actor", u.id, ws, rbac.RoleNone); err != nil {
			t.Fatal(err)
		}
		if err := e.rbac.SetGrant(t.Context(), "actor", u.id, ws, fa.ID, u.role, false); err != nil {
			t.Fatal(err)
		}
	}
	p := e.mkProfile(t, ws, "web", KindSSH, "host-Secret-7")

	if c, err := e.s.UseForHost(t.Context(), scoped, ws, ha, p.ID, KindSSH, there); err != nil || string(c.Secret) != "host-Secret-7" {
		t.Fatalf("scoped operator inside the grant: %v, %v", c, err)
	}
	if c, err := e.s.UseForHost(t.Context(), ops, ws, hb, p.ID, KindSSH, there); err != nil || c.Secret == nil {
		t.Fatalf("workspace operator: %v, %v", c, err)
	}
	tests := []struct {
		name         string
		actor, host  string
		want         error
		wantNotVisib bool
	}{
		{"scoped outside the grant", scoped, hb, rbac.ErrNotVisible, true},
		{"scoped, missing host", scoped, id.New(), rbac.ErrNotVisible, true},
		{"scoped viewer grant", scopedViewer, ha, rbac.ErrForbidden, false},
		{"workspace viewer", viewer, ha, rbac.ErrForbidden, false},
	}
	for _, tc := range tests {
		c, err := e.s.UseForHost(t.Context(), tc.actor, ws, tc.host, p.ID, KindSSH, there)
		if !errors.Is(err, tc.want) || errors.Is(err, rbac.ErrNotVisible) != tc.wantNotVisib || c.Secret != nil {
			t.Errorf("%s: %v, %v, want %v", tc.name, c, err, tc.want)
		}
	}
	// The workspace-wide Use still refuses folder-scoped members (ErrScoped).
	if c, err := e.s.Use(t.Context(), scoped, ws, p.ID, KindSSH, there); !errors.Is(err, rbac.ErrScoped) || c.Secret != nil {
		t.Fatalf("Use for a scoped member: %v, %v", c, err)
	}
	e.vault.Seal()
	if c, err := e.s.UseForHost(t.Context(), scoped, ws, ha, p.ID, KindSSH, there); !errors.Is(err, vault.ErrSealed) || c.Secret != nil {
		t.Fatalf("sealed: %v, %v", c, err)
	}
}

// TestUseUnattended: no user, but the workspace, kind and seal still hold.
func TestUseUnattended(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws, other := e.workspace(t, "A"), e.workspace(t, "B")
	p := e.mkProfile(t, ws, "bmc", KindBMC, "unattended-Secret-7")
	events := e.count(t, `SELECT count(*) FROM audit_events`)
	c, err := e.s.UseUnattended(t.Context(), ws, p.ID, KindBMC, there)
	if err != nil || string(c.Secret) != "unattended-Secret-7" || c.ProfileID != p.ID {
		t.Fatalf("UseUnattended = %v, %v", c, err)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_events`); n != events {
		t.Fatalf("UseUnattended wrote %d events", n-events)
	}
	for _, tc := range []struct {
		name, ws, id string
		kind         Kind
		want         error
	}{
		{"other workspace", other, p.ID, KindBMC, ErrNotFound},
		{"wrong kind", ws, p.ID, KindSSH, ErrWrongKind},
		{"missing", ws, id.New(), KindBMC, ErrNotFound},
	} {
		if c, err := e.s.UseUnattended(t.Context(), tc.ws, tc.id, tc.kind, there); !errors.Is(err, tc.want) || c.Secret != nil {
			t.Errorf("%s: %v, %v, want %v", tc.name, c, err, tc.want)
		}
	}
	e.vault.Seal()
	if c, err := e.s.UseUnattended(t.Context(), ws, p.ID, KindBMC, there); !errors.Is(err, vault.ErrSealed) || c.Secret != nil {
		t.Fatalf("sealed: %v, %v", c, err)
	}
}

func TestProfileNamesAndUsage(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws, other := e.workspace(t, "A"), e.workspace(t, "B")
	p := e.mkProfile(t, ws, "DC1", KindBMC, "pass-1234")
	q := e.mkProfile(t, ws, "unused", KindBMC, "pass-1234")
	foreign := e.mkProfile(t, other, "F", KindBMC, "pass-1234")

	names, err := e.s.ProfileNames(t.Context(), ws, p.ID, foreign.ID, p.ID, "", id.New())
	if err != nil || len(names) != 1 || names[p.ID] != "DC1" {
		t.Fatalf("ProfileNames = %v, %v", names, err)
	}

	for _, name := range []string{"rack 2", "Rack 1"} {
		f, err := e.org.CreateFolder(t.Context(), "actor", ws, org.NewFolder{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.org.SetFolderSettings(t.Context(), "actor", ws, f.ID, org.Settings{BMCCredentialProfile: &p.ID}); err != nil {
			t.Fatal(err)
		}
	}
	hostID := id.New()
	e.exec(t, `INSERT INTO hosts (id, workspace_id, name, setting_overrides) VALUES (?, ?, 'h1', json_object('bmc_credential_profile', ?))`,
		hostID, ws, p.ID)
	// Another workspace's host naming p is not usage of p.
	e.exec(t, `INSERT INTO hosts (id, workspace_id, name, setting_overrides) VALUES (?, ?, 'x', json_object('bmc_credential_profile', ?))`,
		id.New(), other, p.ID)

	u, err := e.s.Usage(t.Context(), ws, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u.FolderTotal != 2 || u.HostTotal != 1 || len(u.Folders) != 2 || u.Folders[0].Name != "Rack 1" ||
		len(u.Hosts) != 1 || u.Hosts[0] != (UsageItem{ID: hostID, Name: "h1"}) {
		t.Fatalf("usage %+v", u)
	}
	if u, err := e.s.Usage(t.Context(), ws, q.ID); err != nil || u.FolderTotal != 0 || len(u.Folders) != 0 || u.Hosts == nil {
		t.Fatalf("unused %+v, %v", u, err)
	}
	if _, err := e.s.Usage(t.Context(), ws, foreign.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other workspace's profile: %v", err)
	}
}

// A host is in use once, whether a setting, a remote endpoint or both name
// the profile.
func TestUsageCountsRemoteEndpoints(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	p := e.mkProfile(t, ws, "screen", KindVNC, "pass-1234")
	hostID := id.New()
	e.exec(t, `INSERT INTO hosts (id, workspace_id, name) VALUES (?, ?, 'h1')`, hostID, ws)
	e.exec(t, `INSERT INTO remote_endpoints (id, workspace_id, host_id, kind, address, port, credential_profile)
		VALUES (?, ?, ?, 'vnc', '192.0.2.1', 5900, ?)`, id.New(), ws, hostID, p.ID)
	u, err := e.s.Usage(t.Context(), ws, p.ID)
	if err != nil || u.HostTotal != 1 || len(u.Hosts) != 1 || u.Hosts[0].ID != hostID {
		t.Fatalf("%+v, %v", u, err)
	}
}
