package inventory

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// admins is a test Authorizer: the listed users hold manage_credentials,
// everyone else is refused it. Every user is a workspace-wide member who
// may view, connect and edit, as the router already checked for the
// routes that call these writes (T10.1b1b asks again in the service).
type admins map[string]bool

func (a admins) Authorize(_ context.Context, userID string, perm rbac.Permission, workspaceID string) error {
	if workspaceID == "" {
		return fmt.Errorf("unexpected check %s in %q", perm, workspaceID)
	}
	switch perm {
	case rbac.PermView, rbac.PermConnect, rbac.PermEdit:
		return nil
	case rbac.PermManageCredentials:
	default:
		return fmt.Errorf("unexpected check %s in %q", perm, workspaceID)
	}
	if !a[userID] {
		return rbac.ErrForbidden
	}
	return nil
}

func (e env) wantRefused(t *testing.T, err error, action, keys string) {
	t.Helper()
	if !errors.Is(err, org.ErrProfileAssignment) {
		t.Fatalf("err %v, want ErrProfileAssignment", err)
	}
	ev := e.wantEvent(t, action, "failure")
	if fmt.Sprint(ev.details["profile_keys"]) != keys || ev.details["error"] != err.Error() {
		t.Fatalf("event %+v", ev)
	}
}

func (e env) profile(t *testing.T, ws, kind string) string {
	t.Helper()
	p := id.New()
	e.exec(t, `INSERT INTO credential_profiles (id, workspace_id, name, kind) VALUES (?, ?, ?, ?)`, p, ws, p, kind)
	return p
}

// TestHostSettingsAssignment (T45): changing or clearing a host's profile
// override needs manage_credentials; other overrides do not.
func TestHostSettingsAssignment(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	h := e.host(t, ws, "", "h")
	ssh := e.profile(t, ws, "ssh")

	err := e.s.SetHostSettings(t.Context(), "op", ws, h.ID, org.Settings{SSHCredentialProfile: &ssh})
	e.wantRefused(t, err, ActionHostSettings, "[ssh_credential_profile]")
	if err := e.s.SetHostSettings(t.Context(), "u", ws, h.ID, org.Settings{SSHCredentialProfile: &ssh}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetHostSettings(t.Context(), "op", ws, h.ID,
		org.Settings{SSHCredentialProfile: &ssh, SSHUser: ptr("root")}); err != nil {
		t.Fatal(err)
	}
	err = e.s.SetHostSettings(t.Context(), "op", ws, h.ID, org.Settings{SSHUser: ptr("root")})
	e.wantRefused(t, err, ActionHostSettings, "[ssh_credential_profile]")
	if own, _, err := e.s.HostSettings(t.Context(), ws, h.ID); err != nil || own.SSHCredentialProfile == nil {
		t.Fatalf("overrides changed: %+v %v", own, err)
	}
}

// TestMoveHostAssignment (T45): moving a host between folders with the same
// profiles is allowed; a move that changes its resolved profile is not,
// unless the host overrides it.
func TestMoveHostAssignment(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	x, y := e.profile(t, ws, "bmc"), e.profile(t, ws, "bmc")
	fx1 := e.folder(t, ws, "", "X1", org.Settings{BMCCredentialProfile: &x})
	fx2 := e.folder(t, ws, "", "X2", org.Settings{BMCCredentialProfile: &x})
	fy := e.folder(t, ws, "", "Y", org.Settings{BMCCredentialProfile: &y})
	nested := e.folder(t, ws, fy, "Nested", org.Settings{})
	h := e.host(t, ws, fx1, "h")

	if _, err := e.s.MoveHost(t.Context(), "op", ws, h.ID, fx2); err != nil {
		t.Fatal(err)
	}
	for _, dest := range []string{fy, nested, ""} {
		_, err := e.s.MoveHost(t.Context(), "op", ws, h.ID, dest)
		e.wantRefused(t, err, ActionHostMove, "[bmc_credential_profile]")
	}
	if got, _, err := host(t.Context(), e.db, ws, h.ID); err != nil || got.FolderID != fx2 {
		t.Fatalf("host in %q: %v", got.FolderID, err)
	}
	if _, err := e.s.MoveHost(t.Context(), "u", ws, h.ID, nested); err != nil {
		t.Fatal(err)
	}

	// A host that overrides the profile keeps it wherever it goes.
	pinned := e.host(t, ws, fx1, "pinned")
	if err := e.s.SetHostSettings(t.Context(), "u", ws, pinned.ID, org.Settings{BMCCredentialProfile: &x}); err != nil {
		t.Fatal(err)
	}
	for _, dest := range []string{fy, ""} {
		if _, err := e.s.MoveHost(t.Context(), "op", ws, pinned.ID, dest); err != nil {
			t.Fatal(err)
		}
	}

	// Corrupt overrides make the change unknown, which counts as a profile
	// change.
	e.exec(t, `UPDATE hosts SET setting_overrides = '{"ssh_port": 0}' WHERE id = ?`, pinned.ID)
	_, err := e.s.MoveHost(t.Context(), "op", ws, pinned.ID, fx1)
	e.wantRefused(t, err, ActionHostMove, "[bmc_actions bmc_credential_profile ssh_credential_profile]")
}

// fixed is an Authorizer that returns err for manage_credentials; the
// router and the folder checks (T10.1b1b) see a workspace-wide editor.
type fixed struct{ err error }

func (f fixed) Authorize(_ context.Context, _ string, perm rbac.Permission, _ string) error {
	if perm != rbac.PermManageCredentials {
		return nil
	}
	return f.err
}

// TestHostAssignmentRefusals: a refused user gets ErrProfileAssignment
// whether or not the named profile exists, a non-member is refused the
// same way, and an authorizer fault is internal, not a refusal.
func TestHostAssignmentRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	h := e.host(t, ws, "", "h")
	f := e.folder(t, ws, "", "F", org.Settings{})

	err := e.s.SetHostSettings(t.Context(), "op", ws, h.ID, org.Settings{SSHCredentialProfile: ptr(id.New())})
	e.wantRefused(t, err, ActionHostSettings, "[ssh_credential_profile]")

	notMember := New(e.db.DB, e.s.audit, fixed{rbac.ErrNotMember})
	err = notMember.SetHostSettings(t.Context(), "op", ws, h.ID, org.Settings{SSHCredentialProfile: ptr(id.New())})
	e.wantRefused(t, err, ActionHostSettings, "[ssh_credential_profile]")

	broken := New(e.db.DB, e.s.audit, fixed{errors.New("database is gone")})
	bmc := e.profile(t, ws, "bmc")
	if err := e.s.SetHostSettings(t.Context(), "u", ws, h.ID, org.Settings{BMCCredentialProfile: &bmc}); err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func() error{
		"settings": func() error { return broken.SetHostSettings(t.Context(), "u", ws, h.ID, org.Settings{}) },
		"move": func() error {
			_, err := broken.MoveHost(t.Context(), "u", ws, e.host(t, ws, "", "m").ID, f)
			return err
		},
	} {
		// The move: no folder sets a profile, so nothing changes and no
		// check runs; give the folder a profile first.
		if name == "move" {
			if err := e.org.SetFolderSettings(t.Context(), "u", ws, f, org.Settings{BMCCredentialProfile: &bmc}); err != nil {
				t.Fatal(err)
			}
		}
		err := run()
		if err == nil || errors.Is(err, org.ErrProfileAssignment) {
			t.Fatalf("%s: %v", name, err)
		}
		if ev := e.lastEvent(t); ev.result != "failure" || ev.details["error"] != "internal" {
			t.Fatalf("%s event %+v", name, ev)
		}
	}
}
