package org

import (
	"context"
	"errors"
	"fmt"
	"testing"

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

// wantRefused checks that err is a refused assignment of keys, audited as
// a failure of action naming them.
func (e env) wantRefused(t *testing.T, err error, action, keys string) {
	t.Helper()
	if !errors.Is(err, ErrProfileAssignment) {
		t.Fatalf("err %v, want ErrProfileAssignment", err)
	}
	ev := e.lastEvent(t)
	if ev.action != action || ev.result != "failure" || ev.user != "op" ||
		fmt.Sprint(ev.details["profile_keys"]) != keys || ev.details["error"] != err.Error() {
		t.Fatalf("event %+v", ev)
	}
}

func (e env) profile(t *testing.T, ws, kind string) string {
	t.Helper()
	p := id.New()
	e.exec(t, `INSERT INTO credential_profiles (id, workspace_id, name, kind) VALUES (?, ?, ?, ?)`, p, ws, p, kind)
	return p
}

// TestFolderSettingsAssignment (T45): changing or clearing a folder's
// profile needs manage_credentials; other settings do not.
func TestFolderSettingsAssignment(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A").ID
	f := e.folder(t, ws, "", "F")
	bmc, ssh := e.profile(t, ws, "bmc"), e.profile(t, ws, "ssh")

	err := e.s.SetFolderSettings(t.Context(), "op", ws, f.ID, Settings{BMCCredentialProfile: &bmc})
	e.wantRefused(t, err, ActionFolderSettings, "[bmc_credential_profile]")
	// A refused user learns nothing about the IDs they name.
	err = e.s.SetFolderSettings(t.Context(), "op", ws, f.ID, Settings{SSHCredentialProfile: ptr(id.New())})
	e.wantRefused(t, err, ActionFolderSettings, "[ssh_credential_profile]")

	e.setSettings(t, ws, f.ID, Settings{BMCCredentialProfile: &bmc, SSHCredentialProfile: &ssh})
	// Other settings change freely while the profiles stay.
	if err := e.s.SetFolderSettings(t.Context(), "op", ws, f.ID,
		Settings{BMCCredentialProfile: &bmc, SSHCredentialProfile: &ssh, Environment: ptr("lab")}); err != nil {
		t.Fatal(err)
	}
	for name, st := range map[string]Settings{
		"clear both": {Environment: ptr("lab")},
		"clear one":  {BMCCredentialProfile: &bmc, Environment: ptr("lab")},
	} {
		err := e.s.SetFolderSettings(t.Context(), "op", ws, f.ID, st)
		want := map[string]string{"clear both": "[bmc_credential_profile ssh_credential_profile]",
			"clear one": "[ssh_credential_profile]"}[name]
		e.wantRefused(t, err, ActionFolderSettings, want)
	}
	if own, _, err := e.s.FolderSettings(t.Context(), ws, f.ID); err != nil || own.SSHCredentialProfile == nil {
		t.Fatalf("settings changed: %+v %v", own, err)
	}

	// Corrupt stored settings count as changing every key.
	e.exec(t, `UPDATE folders SET settings = '{"ssh_port": 0}' WHERE id = ?`, f.ID)
	err = e.s.SetFolderSettings(t.Context(), "op", ws, f.ID, Settings{})
	e.wantRefused(t, err, ActionFolderSettings, "[bmc_actions bmc_credential_profile ssh_credential_profile]")
	e.setSettings(t, ws, f.ID, Settings{})
}

// TestMoveFolderAssignment (T45): a move that keeps the profile the folder,
// and so its subtree, resolves is allowed; one that changes it is not.
func TestMoveFolderAssignment(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A").ID
	x, y := e.profile(t, ws, "bmc"), e.profile(t, ws, "bmc")
	p1, p2, p3 := e.folder(t, ws, "", "P1"), e.folder(t, ws, "", "P2"), e.folder(t, ws, "", "P3")
	e.setSettings(t, ws, p1.ID, Settings{BMCCredentialProfile: &x, Environment: ptr("prod")})
	e.setSettings(t, ws, p2.ID, Settings{BMCCredentialProfile: &x, Environment: ptr("lab")})
	e.setSettings(t, ws, p3.ID, Settings{BMCCredentialProfile: &y})
	sub := e.folder(t, ws, p1.ID, "Sub")
	e.folder(t, ws, sub.ID, "Leaf")
	own := e.folder(t, ws, p1.ID, "Own")
	e.setSettings(t, ws, own.ID, Settings{BMCCredentialProfile: &x})

	// Same profile, other environment: allowed.
	if _, err := e.s.MoveFolder(t.Context(), "op", ws, sub.ID, p2.ID, nil); err != nil {
		t.Fatal(err)
	}
	if ev := e.lastEvent(t); ev.result != "success" || fmt.Sprint(ev.details["inherited_changed"]) != "[environment]" {
		t.Fatalf("event %+v", ev)
	}
	// A folder that sets its own profile keeps it wherever it goes.
	if _, err := e.s.MoveFolder(t.Context(), "op", ws, own.ID, p3.ID, nil); err != nil {
		t.Fatal(err)
	}
	// The subtree would inherit another profile, or none at the top level.
	for _, parent := range []string{p3.ID, ""} {
		_, err := e.s.MoveFolder(t.Context(), "op", ws, sub.ID, parent, nil)
		e.wantRefused(t, err, ActionFolderMove, "[bmc_credential_profile]")
	}
	if got, _ := folder(t.Context(), e.db, ws, sub.ID); got.ParentID != p2.ID {
		t.Fatalf("moved to %q", got.ParentID)
	}
	if _, err := e.s.MoveFolder(t.Context(), "actor", ws, sub.ID, p3.ID, nil); err != nil {
		t.Fatal(err)
	}

	// Corrupt settings make the change unknown, which counts as a profile
	// change.
	e.exec(t, `UPDATE folders SET settings = '{"ssh_port": 0}' WHERE id = ?`, p1.ID)
	_, err := e.s.MoveFolder(t.Context(), "op", ws, sub.ID, p1.ID, nil)
	e.wantRefused(t, err, ActionFolderMove, "[bmc_actions bmc_credential_profile ssh_credential_profile]")
	if _, err := e.s.MoveFolder(t.Context(), "actor", ws, sub.ID, p1.ID, nil); err != nil {
		t.Fatal(err)
	}
}

// failing is an Authorizer that cannot decide about manage_credentials;
// the folder checks (T10.1b1b) see a workspace-wide editor.
type failing struct{}

func (failing) Authorize(_ context.Context, _ string, perm rbac.Permission, _ string) error {
	if perm != rbac.PermManageCredentials {
		return nil
	}
	return errors.New("database is gone")
}

// TestAssignmentAuthorizerError: an authorizer fault refuses the write as
// internal, not as a refusal with its text.
func TestAssignmentAuthorizerError(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A").ID
	f := e.folder(t, ws, "", "F")
	bmc := e.profile(t, ws, "bmc")
	s := New(e.db.DB, e.s.audit, failing{})
	err := s.SetFolderSettings(t.Context(), "actor", ws, f.ID, Settings{BMCCredentialProfile: &bmc})
	if err == nil || errors.Is(err, ErrProfileAssignment) {
		t.Fatalf("err %v", err)
	}
	if ev := e.lastEvent(t); ev.result != "failure" || ev.details["error"] != "internal" {
		t.Fatalf("event %+v", ev)
	}
	// No profile change, no check.
	if err := s.SetFolderSettings(t.Context(), "actor", ws, f.ID, Settings{Environment: ptr("lab")}); err != nil {
		t.Fatal(err)
	}
}

// rbac walks the folder tree for folder grants with its own query (T10.1)
// and must stop at the same depth as ancestorChain.
func TestFolderDepthMatchesRBAC(t *testing.T) {
	t.Parallel()
	if MaxDepth != rbac.MaxFolderDepth {
		t.Fatalf("org.MaxDepth %d, rbac.MaxFolderDepth %d", MaxDepth, rbac.MaxFolderDepth)
	}
}

// TestBMCActions (T219): off unless the workspace, a folder or the host turns
// them on, the nearest level wins, and only an admin changes what applies:
// not a setting, and not a move into a folder where they are on.
func TestBMCActions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws, other := e.workspace(t, "A").ID, e.workspace(t, "B").ID
	on, off := e.folder(t, ws, "", "On"), e.folder(t, ws, "", "Off")
	sub := e.folder(t, ws, off.ID, "Sub")
	resolved := func(folderID string, own Settings) (bool, SourceKind) {
		t.Helper()
		r, err := ResolveIn(t.Context(), e.db, ws, folderID, own)
		if err != nil {
			t.Fatal(err)
		}
		return r.BMCActionsOn(), r.BMCActions.Source.Kind
	}
	if got, src := resolved(sub.ID, Settings{}); got || src != SourceDefault {
		t.Fatalf("new workspace: %v from %s", got, src)
	}

	err := e.s.SetFolderSettings(t.Context(), "op", ws, on.ID, Settings{BMCActions: ptr(true)})
	e.wantRefused(t, err, ActionFolderSettings, "[bmc_actions]")
	e.setSettings(t, ws, on.ID, Settings{BMCActions: ptr(true)})
	if got, src := resolved(on.ID, Settings{}); !got || src != SourceFolder {
		t.Fatalf("folder: %v from %s", got, src)
	}
	if got, src := resolved(on.ID, Settings{BMCActions: ptr(false)}); got || src != SourceHost {
		t.Fatalf("host: %v from %s", got, src)
	}
	_, err = e.s.MoveFolder(t.Context(), "op", ws, sub.ID, on.ID, nil)
	e.wantRefused(t, err, ActionFolderMove, "[bmc_actions]")

	if err := e.s.SetBMCActions(t.Context(), "actor", ws, true); err != nil {
		t.Fatal(err)
	}
	if ev := e.lastEvent(t); ev.action != ActionBMCActions || ev.result != "success" || ev.details["on"] != true || ev.details["previous"] != false {
		t.Fatalf("event %+v", ev)
	}
	if got, src := resolved(sub.ID, Settings{}); !got || src != SourceWorkspace {
		t.Fatalf("workspace: %v from %s", got, src)
	}
	if got, err := e.s.BMCActions(t.Context(), other); err != nil || got {
		t.Fatalf("other workspace: %v, %v", got, err)
	}
	// Where the same applies on both sides, a move needs no admin.
	if _, err := e.s.MoveFolder(t.Context(), "op", ws, sub.ID, on.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetBMCActions(t.Context(), "actor", id.New(), true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown workspace: %v", err)
	}
}
