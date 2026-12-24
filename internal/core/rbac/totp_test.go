package rbac

import (
	"errors"
	"strings"
	"testing"
)

// TestRequireTOTP: the requirement holds in every decision for a password
// account without a second factor, and for no other.
func TestRequireTOTP(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.workspace(t, "w")
	e.workspace(t, "free")
	e.tree(t, "w")
	for _, u := range []string{"bare", "enrolled", "sso", "scoped", "actor", "boss"} {
		e.user(t, u, false)
	}
	for _, u := range []string{"bare", "enrolled", "scoped"} {
		e.exec(t, `UPDATE users SET password_hash = 'x' WHERE id = ?`, u)
	}
	e.exec(t, `INSERT INTO secrets (id, ciphertext, nonce, created_at) VALUES ('s', x'00', zeroblob(12), 't')`)
	e.exec(t, `UPDATE users SET totp_secret_ref = 's' WHERE id = 'enrolled'`)
	for _, u := range []string{"bare", "enrolled", "sso"} {
		e.member(t, u, "w", RoleAdmin)
		e.member(t, u, "free", RoleAdmin)
	}
	e.scoped(t, "scoped", "w", RoleNone, Grant{FolderID: "w-A", Role: RoleOperator})

	if err := e.s.SetRequireTOTP(ctx, "bare", "w", true); !errors.Is(err, ErrEnrolFirst) {
		t.Fatalf("self-lockout: %v", err)
	}
	if on, err := e.s.RequireTOTP(ctx, "w"); err != nil || on {
		t.Fatalf("on=%t %v", on, err)
	}
	if err := e.s.SetRequireTOTP(ctx, "enrolled", "w", true); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetRequireTOTP(ctx, "enrolled", "nope", true); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown workspace: %v", err)
	}

	checks := func(user, ws string) []error {
		_, visible := e.s.Visible(ctx, user, ws)
		return []error{
			e.s.Authorize(ctx, user, PermView, ws),
			e.s.AuthorizeHost(ctx, user, PermView, ws, "w-h-A"),
			e.s.AuthorizeFolder(ctx, user, PermView, ws, "w-A"),
			e.s.AuthorizeSomeHost(ctx, user, PermView, ws),
			visible,
		}
	}
	for i, err := range checks("bare", "w") {
		if !errors.Is(err, ErrTOTPRequired) || !errors.Is(err, ErrForbidden) {
			t.Errorf("bare, check %d: %v", i, err)
		}
	}
	for i, err := range checks("scoped", "w") {
		if !errors.Is(err, ErrTOTPRequired) {
			t.Errorf("scoped, check %d: %v", i, err)
		}
	}
	for _, user := range []string{"enrolled", "sso"} {
		for i, err := range checks(user, "w") {
			if err != nil {
				t.Errorf("%s, check %d: %v", user, i, err)
			}
		}
	}
	if err := e.s.Authorize(ctx, "bare", PermView, "free"); err != nil {
		t.Errorf("another workspace: %v", err)
	}
	// A stranger learns nothing.
	if err := e.s.Authorize(ctx, "boss", PermView, "w"); !errors.Is(err, ErrNotMember) {
		t.Errorf("stranger: %v", err)
	}
	list, err := e.s.TOTPRequiredBy(ctx, "bare")
	if err != nil || len(list) != 1 || list[0].ID != "w" {
		t.Errorf("required by %v %v", list, err)
	}
	if err := e.s.SetRequireTOTP(ctx, "bare", "w", false); err != nil {
		t.Fatalf("off: %v", err)
	}
	if err := e.s.Authorize(ctx, "bare", PermView, "w"); err != nil {
		t.Errorf("after off: %v", err)
	}
	log := strings.Join(e.events(t, ActionRequireTOTP), "\n")
	if strings.Count(log, "success") != 2 || strings.Count(log, "failure") != 2 {
		t.Errorf("events:\n%s", log)
	}
}

// TestInstanceAuditTOTP: the log of every workspace needs what the strictest
// of them needs; the other instance rights do not (T177).
func TestInstanceAuditTOTP(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.workspace(t, "w")
	e.user(t, "bare", true)
	e.user(t, "sso", true)
	e.exec(t, `UPDATE users SET password_hash = 'x' WHERE id = 'bare'`)
	if err := e.s.Authorize(t.Context(), "bare", PermViewInstanceAudit, ""); err != nil {
		t.Fatalf("no workspace requires it: %v", err)
	}
	e.exec(t, `UPDATE workspaces SET require_totp = 1 WHERE id = 'w'`)
	if err := e.s.Authorize(t.Context(), "bare", PermViewInstanceAudit, ""); !errors.Is(err, ErrTOTPRequired) {
		t.Errorf("without a second factor: %v", err)
	}
	if err := e.s.Authorize(t.Context(), "sso", PermViewInstanceAudit, ""); err != nil {
		t.Errorf("single sign-on: %v", err)
	}
	if err := e.s.Authorize(t.Context(), "bare", PermManageWorkspaces, ""); err != nil {
		t.Errorf("another instance right: %v", err)
	}
}
