package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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
	db *sql.DB
}

// New returns a service on db.
func New(db *sql.DB) *Service { return &Service{db: db} }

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

// SetMembership gives the user role in the workspace, replacing an existing
// role. The user and the workspace must exist.
func (s *Service) SetMembership(ctx context.Context, userID, workspaceID string, role Role) error {
	if !role.Valid() {
		return ErrInvalidRole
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
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO memberships (user_id, workspace_id, role) VALUES (?, ?, ?)
		ON CONFLICT (user_id, workspace_id) DO UPDATE SET role = excluded.role`,
		userID, workspaceID, string(role)); err != nil {
		return fmt.Errorf("storing membership: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storing membership: %w", err)
	}
	return nil
}

// RemoveMembership removes the user from the workspace.
func (s *Service) RemoveMembership(ctx context.Context, userID, workspaceID string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM memberships WHERE user_id = ? AND workspace_id = ?`, userID, workspaceID)
	if err != nil {
		return fmt.Errorf("removing membership: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("removing membership: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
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
