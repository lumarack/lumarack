package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// Role is a workspace role.
type Role string

// The workspace roles.
const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleViewer   Role = "viewer"
)

// Valid reports whether r is one of the three roles.
func (r Role) Valid() bool {
	_, ok := rolePermissions[r]
	return ok
}

// Permission is one thing a user may be allowed to do.
type Permission string

// Workspace permissions, granted by a membership role (see rolePermissions).
const (
	// PermView: view inventory and Redfish status.
	PermView Permission = "view"
	// PermConnect: connect via SSH, SFTP, BMC panel and KVM.
	PermConnect Permission = "connect"
	// PermPower: power actions and virtual media.
	PermPower Permission = "power"
	// PermEdit: edit hosts and folders, run discovery.
	PermEdit Permission = "edit"
	// PermViewCredentials: view or export credential contents.
	PermViewCredentials Permission = "view_credentials"
	// PermManageWorkspace: manage the workspace's members and roles.
	PermManageWorkspace Permission = "manage_workspace"
)

// Instance permissions, granted only to instance admins.
const (
	PermManageUsers      Permission = "manage_users"
	PermManageVault      Permission = "manage_vault"
	PermManageWorkspaces Permission = "manage_workspaces"
	PermManageSettings   Permission = "manage_settings"
)

// rolePermissions is the roles table of docs/PLAN.md.
var rolePermissions = map[Role]map[Permission]bool{
	RoleAdmin: {PermView: true, PermConnect: true, PermPower: true, PermEdit: true,
		PermViewCredentials: true, PermManageWorkspace: true},
	RoleOperator: {PermView: true, PermConnect: true, PermPower: true, PermEdit: true},
	RoleViewer:   {PermView: true},
}

var instancePermissions = map[Permission]bool{
	PermManageUsers: true, PermManageVault: true, PermManageWorkspaces: true, PermManageSettings: true,
}

// IsInstance reports whether p is an instance permission.
func (p Permission) IsInstance() bool { return instancePermissions[p] }

// IsWorkspace reports whether p is a workspace permission.
func (p Permission) IsWorkspace() bool { return rolePermissions[RoleAdmin][p] }

// Errors returned by Authorize and the membership functions.
var (
	// ErrForbidden: the user may not do this.
	ErrForbidden = errors.New("permission denied")
	// ErrNotMember: the user has no membership in the workspace, or the
	// workspace does not exist.
	ErrNotMember   = errors.New("not a member of the workspace")
	ErrInvalidRole = errors.New("role must be admin, operator or viewer")
	ErrNotFound    = errors.New("user, workspace or membership not found")
)

// Service decides permissions and stores memberships.
type Service struct {
	db    *sql.DB
	audit *audit.Log
}

// New returns a service on db that writes membership changes to log.
func New(db *sql.DB, log *audit.Log) *Service { return &Service{db: db, audit: log} }

// Authorize is the single permission check. It returns nil if the user may
// use perm: in workspaceID for a workspace permission, or instance-wide (with
// an empty workspaceID) for an instance permission. It reads the user and the
// membership on every call; nothing is cached, so a role change takes effect
// on the next request.
//
// Instance admins have no implicit workspace access: a workspace permission
// needs a membership for every user.
func (s *Service) Authorize(ctx context.Context, userID string, perm Permission, workspaceID string) error {
	if userID == "" {
		return ErrForbidden
	}
	switch {
	case perm.IsInstance():
		if workspaceID != "" {
			return ErrForbidden
		}
		var admin int
		err := s.db.QueryRowContext(ctx, `SELECT instance_admin FROM users WHERE id = ?`, userID).Scan(&admin)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrForbidden
		}
		if err != nil {
			return fmt.Errorf("reading user: %w", err)
		}
		if admin != 1 {
			return ErrForbidden
		}
		return nil
	case perm.IsWorkspace():
		if workspaceID == "" {
			return ErrForbidden
		}
		var role Role
		err := s.db.QueryRowContext(ctx,
			`SELECT role FROM memberships WHERE user_id = ? AND workspace_id = ?`, userID, workspaceID,
		).Scan(&role)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotMember
		}
		if err != nil {
			return fmt.Errorf("reading membership: %w", err)
		}
		if !rolePermissions[role][perm] {
			return ErrForbidden
		}
		return nil
	default:
		return ErrForbidden
	}
}

// Membership is a user's role in a workspace.
type Membership struct {
	UserID      string
	WorkspaceID string
	Role        Role
}

// Audit actions for membership changes.
const (
	ActionMembershipSet    = "membership.set"
	ActionMembershipRemove = "membership.remove"
)

// SetMembership gives the user role in the workspace, replacing an existing
// role. The user and the workspace must exist. actorID is the user making
// the change; the change and its audit event commit together, and a refused
// change is audited as a failure.
func (s *Service) SetMembership(ctx context.Context, actorID, userID, workspaceID string, role Role) error {
	ev := membershipEvent(ActionMembershipSet, actorID, userID, workspaceID)
	ev.Details["role"] = auditValue(string(role), 32)
	if actorID != "" && actorID == userID {
		// T1.3: instance admins may add themselves to a workspace.
		ev.Details["self"] = true
	}
	if !role.Valid() {
		return s.auditFailure(ctx, ev, ErrInvalidRole)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var n int
	if err := tx.QueryRowContext(ctx,
		`SELECT (SELECT count(*) FROM users WHERE id = ?) + (SELECT count(*) FROM workspaces WHERE id = ?)`,
		userID, workspaceID).Scan(&n); err != nil {
		return fmt.Errorf("checking user and workspace: %w", err)
	}
	if n != 2 {
		_ = tx.Rollback()
		return s.auditFailure(ctx, ev, ErrNotFound)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO memberships (user_id, workspace_id, role) VALUES (?, ?, ?)
		ON CONFLICT (user_id, workspace_id) DO UPDATE SET role = excluded.role`,
		userID, workspaceID, string(role)); err != nil {
		return fmt.Errorf("storing membership: %w", err)
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storing membership: %w", err)
	}
	return nil
}

// RemoveMembership removes the user from the workspace. actorID is the user
// making the change; it is audited like SetMembership.
func (s *Service) RemoveMembership(ctx context.Context, actorID, userID, workspaceID string) error {
	ev := membershipEvent(ActionMembershipRemove, actorID, userID, workspaceID)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx,
		`DELETE FROM memberships WHERE user_id = ? AND workspace_id = ?`, userID, workspaceID)
	if err != nil {
		return fmt.Errorf("removing membership: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("removing membership: %w", err)
	}
	if n == 0 {
		_ = tx.Rollback()
		return s.auditFailure(ctx, ev, ErrNotFound)
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("removing membership: %w", err)
	}
	return nil
}

// maxAuditID is the longest ID the audit log accepts.
const maxAuditID = 64

// membershipEvent builds the event for a membership change. Values the
// audit log would reject (too long, not UTF-8) are replaced by "invalid",
// so that even a refused change with bad input is recorded.
func membershipEvent(action, actorID, userID, workspaceID string) audit.Event {
	return audit.Event{
		UserID:      auditID(actorID),
		WorkspaceID: auditID(workspaceID),
		Target:      "user:" + auditID(userID),
		Action:      action,
		Result:      "success",
		Details:     map[string]any{},
	}
}

func auditID(v string) string {
	if len(v) > maxAuditID || !utf8.ValidString(v) {
		return "invalid"
	}
	return v
}

// auditValue returns v, or "invalid" if it is longer than n bytes or not
// UTF-8.
func auditValue(v string, n int) string {
	if len(v) > n || !utf8.ValidString(v) {
		return "invalid"
	}
	return v
}

// auditFailure records a refused change and returns cause, joined with the
// audit error if the event could not be written.
func (s *Service) auditFailure(ctx context.Context, ev audit.Event, cause error) error {
	ev.Result = "failure"
	ev.Details["error"] = cause.Error()
	if err := s.audit.Append(ctx, ev); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

// Memberships returns the user's memberships, ordered by workspace ID.
func (s *Service) Memberships(ctx context.Context, userID string) ([]Membership, error) {
	return s.list(ctx, `SELECT user_id, workspace_id, role FROM memberships
		WHERE user_id = ? ORDER BY workspace_id`, userID)
}

// Members returns the workspace's memberships, ordered by user ID.
func (s *Service) Members(ctx context.Context, workspaceID string) ([]Membership, error) {
	return s.list(ctx, `SELECT user_id, workspace_id, role FROM memberships
		WHERE workspace_id = ? ORDER BY user_id`, workspaceID)
}

func (s *Service) list(ctx context.Context, query, arg string) ([]Membership, error) {
	rows, err := s.db.QueryContext(ctx, query, arg)
	if err != nil {
		return nil, fmt.Errorf("listing memberships: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Membership
	for rows.Next() {
		var m Membership
		if err := rows.Scan(&m.UserID, &m.WorkspaceID, &m.Role); err != nil {
			return nil, fmt.Errorf("listing memberships: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing memberships: %w", err)
	}
	return out, nil
}
