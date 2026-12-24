package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"time"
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
	// PermManageCredentials: create, change and delete credential profiles,
	// and choose which profile hosts resolve (T45). Part of the plan's
	// "manage ... vault" row.
	PermManageCredentials Permission = "manage_credentials" //nolint:gosec // a permission name, not a credential
	// PermTrustHostKeys: confirm, replace and reset the pinned SSH host
	// keys and TLS certificates of endpoints, before which no credential is
	// sent to them (T44).
	// Part of the plan's "manage ... vault" row.
	PermTrustHostKeys Permission = "trust_host_keys"
	// PermViewRecordings: list, play and download every terminal recording
	// in the workspace; without it a member sees only their own (T8.D3).
	PermViewRecordings Permission = "view_recordings"
	// PermRunFleet: run one command on many hosts (Run Command, MultiExec;
	// T9.3, T73). Admins hold it by role; an operator holds it only while
	// a workspace admin's grant is set on the membership (Membership.Fleet);
	// viewers never do.
	PermRunFleet Permission = "run_fleet"
	// PermViewAudit: read and export the audit events of the workspace, and
	// the reports made from them (R0.14, T177).
	PermViewAudit Permission = "view_audit"
	// PermViewServerTools: see a host's containers, services, cron jobs and
	// their logs (R0.15, T184, T185). Logs can hold secrets, so it goes to
	// those who could read them in a terminal: admins and operators.
	PermViewServerTools Permission = "view_server_tools"
	// PermChangeServerTools: start, stop and restart containers and services,
	// and change the login's own crontab. Both also need the workspace's
	// server tools policy.
	PermChangeServerTools Permission = "change_server_tools"
	// PermUseSudo: type a sudo password for the server tools of a host where a
	// workspace admin allows it (R0.16, T195).
	PermUseSudo Permission = "use_sudo"
)

// Instance permissions, granted only to instance admins.
const (
	PermManageUsers      Permission = "manage_users"
	PermManageVault      Permission = "manage_vault"
	PermManageWorkspaces Permission = "manage_workspaces"
	PermManageSettings   Permission = "manage_settings"
	// PermViewInstanceAudit: read and export every audit event, those of
	// workspaces the admin is no member of included (R0.14, T177).
	PermViewInstanceAudit Permission = "view_instance_audit"
)

// rolePermissions is the roles table of docs/PLAN.md.
var rolePermissions = map[Role]map[Permission]bool{
	RoleAdmin: {PermView: true, PermConnect: true, PermPower: true, PermEdit: true,
		PermViewCredentials: true, PermManageWorkspace: true, PermManageCredentials: true,
		PermTrustHostKeys: true, PermViewRecordings: true, PermRunFleet: true, PermViewAudit: true,
		PermViewServerTools: true, PermChangeServerTools: true, PermUseSudo: true},
	RoleOperator: {PermView: true, PermConnect: true, PermPower: true, PermEdit: true, PermViewServerTools: true,
		PermChangeServerTools: true, PermUseSudo: true},
	RoleViewer: {PermView: true},
}

var instancePermissions = map[Permission]bool{
	PermManageUsers: true, PermManageVault: true, PermManageWorkspaces: true, PermManageSettings: true,
	PermViewInstanceAudit: true,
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
	// ErrFleetRole: the run_fleet grant was asked for on a membership whose
	// role is not operator.
	ErrFleetRole = errors.New("only operators can be granted run_fleet")
	ErrNotFound  = errors.New("user, workspace or membership not found")
	// ErrNotAudited is joined to a refusal whose failure event could not
	// be written; callers log it.
	ErrNotAudited = errors.New("failure event not written")
)

// failureAuditTimeout bounds writing a failure event after the request is
// gone.
const failureAuditTimeout = 5 * time.Second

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
//
// A folder-scoped member (T10.1) gets ErrScoped for every workspace
// permission, view included: Authorize asks about the whole workspace,
// which such a member never holds. Callers that serve them use
// AuthorizeHost, AuthorizeFolder or Visible instead, so that a call site
// not yet adapted refuses rather than over-grants.
func (s *Service) Authorize(ctx context.Context, userID string, perm Permission, workspaceID string) error {
	if userID == "" {
		return ErrForbidden
	}
	switch {
	case perm.IsInstance():
		if workspaceID != "" {
			return ErrForbidden
		}
		// By hand or through a group mapped to it (T171).
		var admin int
		err := s.db.QueryRowContext(ctx, `SELECT 1 FROM effective_instance_admins WHERE user_id = ?`, userID).Scan(&admin)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrForbidden
		}
		if err != nil {
			return fmt.Errorf("reading user: %w", err)
		}
		if admin != 1 {
			return ErrForbidden
		}
		if perm == PermViewInstanceAudit {
			return s.anySecondFactor(ctx, userID)
		}
		return nil
	case perm.IsWorkspace():
		if workspaceID == "" {
			return ErrForbidden
		}
		var role Role
		var fleet int
		var scope Scope
		err := s.db.QueryRowContext(ctx,
			`SELECT role, fleet, scope FROM effective_memberships WHERE user_id = ? AND workspace_id = ?`, userID, workspaceID,
		).Scan(&role, &fleet, &scope)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotMember
		}
		if err != nil {
			return fmt.Errorf("reading membership: %w", err)
		}
		// Before the scope, so that a scoped route refuses as well.
		if err := s.secondFactor(ctx, userID, workspaceID); err != nil {
			return err
		}
		if scope != ScopeWorkspace {
			return ErrScoped
		}
		if workspaceAllows(role, fleet == 1, perm) {
			return nil
		}
		return ErrForbidden
	default:
		return ErrForbidden
	}
}

// Membership is a user's role in a workspace.
type Membership struct {
	UserID      string
	Username    string
	WorkspaceID string
	Role        Role
	// Fleet is the run_fleet grant. It is set only on operators; admins
	// hold run_fleet by role, so it is false for them.
	Fleet bool
	// Scoped marks a folder-scoped member (ScopeFolders), whose Role is
	// the base role, none or viewer (T10.1). It is false for every
	// workspace-wide membership.
	Scoped bool
	// ExternalProvider is the single sign-on provider the user is linked to
	// or was provisioned from, empty for a local account. A provisioned
	// username comes from a claim the user may be able to edit, so a member
	// list shows it (T10.3 review M3).
	ExternalProvider string
	// Groups are the rights the member has through groups, besides the
	// role above, which is given by hand. A member only through groups has
	// no role above.
	Groups []GroupRight
}

// Audit actions for membership changes.
const (
	ActionMembershipSet    = "membership.set"
	ActionMembershipRemove = "membership.remove"
)

// SetMembership gives the user role in the workspace, replacing an existing
// role. The user and the workspace must exist. actorID is the user making
// the change; the change and its audit event commit together, and a refused
// change is audited as a failure, a database error as "internal" without
// its text. An operator's run_fleet grant is kept; any other role clears it.
func (s *Service) SetMembership(ctx context.Context, actorID, userID, workspaceID string, role Role) error {
	return s.SetMembershipFleet(ctx, actorID, userID, workspaceID, role, nil)
}

// SetMembershipFleet is SetMembership that also sets the run_fleet grant
// when fleet is not nil (T9.3a). A grant (true) is refused with
// ErrFleetRole unless role is operator; false is accepted for any role.
// With fleet nil an operator's grant stays as it is. Whatever fleet says,
// a role other than operator always leaves the grant cleared, so that a
// demotion and a later promotion back to operator never bring it back.
// The event carries "fleet" when it was given, "fleet_granted" when the
// change added the grant, and "fleet_cleared" when it removed one.
//
// The membership becomes workspace-wide: a folder-scoped one loses its
// folder grants in the same transaction, and the event then carries
// "scope": "workspace", "previous_role", "previous_scope" and
// "grants_cleared" with their number (T10.1).
func (s *Service) SetMembershipFleet(ctx context.Context, actorID, userID, workspaceID string, role Role, fleet *bool) error {
	ev := membershipEvent(ActionMembershipSet, actorID, userID, workspaceID)
	ev.Details["role"] = auditValue(string(role), 32)
	if fleet != nil {
		ev.Details["fleet"] = *fleet
	}
	if actorID != "" && actorID == userID {
		// T1.3: instance admins may add themselves to a workspace.
		ev.Details["self"] = true
	}
	if !role.Valid() {
		return s.auditFailure(ctx, ev, ErrInvalidRole)
	}
	if fleet != nil && *fleet && role != RoleOperator {
		return s.auditFailure(ctx, ev, ErrFleetRole)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return s.auditFailure(ctx, ev, fmt.Errorf("starting transaction: %w", err))
	}
	defer func() { _ = tx.Rollback() }()
	// fail ends the transaction first: the failure event needs the write
	// lock it holds.
	fail := func(err error) error {
		_ = tx.Rollback()
		return s.auditFailure(ctx, ev, err)
	}

	var n int
	if err := tx.QueryRowContext(ctx,
		`SELECT (SELECT count(*) FROM users WHERE id = ?) + (SELECT count(*) FROM workspaces WHERE id = ?)`,
		userID, workspaceID).Scan(&n); err != nil {
		return fail(fmt.Errorf("checking user and workspace: %w", err))
	}
	if n != 2 {
		return fail(ErrNotFound)
	}
	var had int
	var hadScope Scope
	var hadRole string
	err = tx.QueryRowContext(ctx,
		`SELECT fleet, scope, role FROM memberships WHERE user_id = ? AND workspace_id = ?`, userID, workspaceID).Scan(&had, &hadScope, &hadRole)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fail(fmt.Errorf("reading membership: %w", err))
	}
	if err == nil && hadScope != ScopeWorkspace {
		res, err := tx.ExecContext(ctx, `DELETE FROM folder_grants WHERE user_id = ? AND workspace_id = ?`, userID, workspaceID)
		if err != nil {
			return fail(fmt.Errorf("removing folder grants: %w", err))
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fail(fmt.Errorf("removing folder grants: %w", err))
		}
		ev.Details["scope"] = string(ScopeWorkspace)
		ev.Details["previous_role"] = auditValue(hadRole, 32)
		ev.Details["previous_scope"] = auditValue(string(hadScope), 32)
		ev.Details["grants_cleared"] = n
	}
	// want is the grant after the change: cleared unless operator, and
	// otherwise the given value or the one stored.
	want := 0
	if role == RoleOperator {
		want = had
		if fleet != nil {
			want = 0
			if *fleet {
				want = 1
			}
		}
	}
	switch {
	case had == 1 && want == 0:
		ev.Details["fleet_cleared"] = true
	case had == 0 && want == 1:
		ev.Details["fleet_granted"] = true
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO memberships (user_id, workspace_id, role, fleet, scope) VALUES (?, ?, ?, ?, 'workspace')
		ON CONFLICT (user_id, workspace_id) DO UPDATE SET role = excluded.role, fleet = excluded.fleet, scope = 'workspace'`,
		userID, workspaceID, string(role), want); err != nil {
		return fail(fmt.Errorf("storing membership: %w", err))
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return s.auditFailure(ctx, ev, fmt.Errorf("storing membership: %w", err))
	}
	return nil
}

// RemoveMembership removes the user from the workspace. actorID is the user
// making the change; it is audited like SetMembership.
func (s *Service) RemoveMembership(ctx context.Context, actorID, userID, workspaceID string) error {
	ev := membershipEvent(ActionMembershipRemove, actorID, userID, workspaceID)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return s.auditFailure(ctx, ev, fmt.Errorf("starting transaction: %w", err))
	}
	defer func() { _ = tx.Rollback() }()
	fail := func(err error) error {
		_ = tx.Rollback()
		return s.auditFailure(ctx, ev, err)
	}
	// The folder grants end with the membership (by the foreign key); the
	// event records how many (T10.1).
	var grants int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM folder_grants WHERE user_id = ? AND workspace_id = ?`,
		userID, workspaceID).Scan(&grants); err != nil {
		return fail(fmt.Errorf("counting folder grants: %w", err))
	}
	if grants > 0 {
		ev.Details["grants_cleared"] = grants
	}
	// RETURNING fleet, so that the event records a run_fleet grant that
	// ends with the membership (T9.3a).
	var had int
	err = tx.QueryRowContext(ctx,
		`DELETE FROM memberships WHERE user_id = ? AND workspace_id = ? RETURNING fleet`, userID, workspaceID).Scan(&had)
	if errors.Is(err, sql.ErrNoRows) {
		return fail(ErrNotFound)
	}
	if err != nil {
		return fail(fmt.Errorf("removing membership: %w", err))
	}
	if had == 1 {
		ev.Details["fleet_cleared"] = true
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return s.auditFailure(ctx, ev, fmt.Errorf("removing membership: %w", err))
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
	ev.Details["error"] = "internal"
	if errors.Is(cause, ErrInvalidRole) || errors.Is(cause, ErrNotFound) || errors.Is(cause, ErrFleetRole) ||
		errors.Is(cause, ErrBaseRole) || errors.Is(cause, ErrGrantRole) || errors.Is(cause, ErrNotScoped) ||
		errors.Is(cause, ErrTooManyGrants) || errors.Is(cause, ErrFolderNotFound) || errors.Is(cause, ErrGrantNotFound) ||
		errors.Is(cause, ErrEnrolFirst) || errors.Is(cause, ErrInvalidMapping) || errors.Is(cause, ErrMappingExists) ||
		errors.Is(cause, ErrTooManyMappings) {
		ev.Details["error"] = cause.Error()
	}
	// Written even if the request is cancelled, so that a client cannot
	// drop the event by disconnecting.
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if errors.Is(cause, ErrNotFound) && ev.WorkspaceID != "" {
		// A workspace that does not exist is only a requested one, as in
		// the router's denials, never the event's workspace.
		var n int
		if err := s.db.QueryRowContext(actx, `SELECT count(*) FROM workspaces WHERE id = ?`, ev.WorkspaceID).Scan(&n); err != nil || n == 0 {
			ev.Details["requested_workspace"], ev.WorkspaceID = ev.WorkspaceID, ""
		}
	}
	if err := s.audit.Append(actx, ev); err != nil {
		return errors.Join(cause, ErrNotAudited, err)
	}
	return cause
}

// Memberships returns the memberships the user was given by hand, ordered
// by workspace ID.
func (s *Service) Memberships(ctx context.Context, userID string) ([]Membership, error) {
	return s.list(ctx, `SELECT m.user_id, u.username, m.workspace_id, m.role, m.fleet, m.scope, COALESCE(u.external_provider, '') FROM memberships m
		JOIN users u ON u.id = m.user_id WHERE m.user_id = ? ORDER BY m.workspace_id`, userID)
}

// Members returns the workspace's members, by hand and through groups,
// ordered by username, or
// ErrNotFound if the workspace does not exist. WorkspaceGrants has the
// folder grants of its scoped members.
func (s *Service) Members(ctx context.Context, workspaceID string) ([]Membership, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM workspaces WHERE id = ?`, workspaceID).Scan(&n); err != nil {
		return nil, fmt.Errorf("reading workspace: %w", err)
	}
	if n == 0 {
		return nil, ErrNotFound
	}
	list, err := s.list(ctx, `SELECT m.user_id, u.username, m.workspace_id, m.role, m.fleet, m.scope, COALESCE(u.external_provider, '') FROM memberships m
		JOIN users u ON u.id = m.user_id WHERE m.workspace_id = ? ORDER BY u.username`, workspaceID)
	if err != nil {
		return nil, err
	}
	return s.addGroupRights(ctx, workspaceID, list)
}

// usernamePattern is the auth package's username rule. A refused username
// outside it is audited as "invalid", never as typed.
var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// SetMember is SetMembershipFleet for the user with this exact username
// (case-insensitive, as usernames are unique), so that a workspace admin
// can add someone without listing every user. An unknown username is
// audited as a failure and returns ErrNotFound.
func (s *Service) SetMember(ctx context.Context, actorID, workspaceID, username string, role Role, fleet *bool) error {
	invalid := ErrInvalidRole
	if role.Valid() {
		invalid = nil
		if fleet != nil && *fleet && role != RoleOperator {
			invalid = ErrFleetRole
		}
	}
	if invalid != nil {
		// Refused before the lookup, so that the answer does not tell
		// whether the username exists.
		ev := membershipEvent(ActionMembershipSet, actorID, "", workspaceID)
		ev.Target = "user"
		ev.Details["role"] = auditValue(string(role), 32)
		if fleet != nil {
			ev.Details["fleet"] = *fleet
		}
		ev.Details["username"] = auditUsername(username)
		return s.auditFailure(ctx, ev, invalid)
	}
	userID, err := s.userID(ctx, actorID, workspaceID, username, ActionMembershipSet)
	if err != nil {
		return err
	}
	return s.SetMembershipFleet(ctx, actorID, userID, workspaceID, role, fleet)
}

// RemoveMember is RemoveMembership for the user with this username.
func (s *Service) RemoveMember(ctx context.Context, actorID, workspaceID, username string) error {
	userID, err := s.userID(ctx, actorID, workspaceID, username, ActionMembershipRemove)
	if err != nil {
		return err
	}
	return s.RemoveMembership(ctx, actorID, userID, workspaceID)
}

// userID resolves username, auditing an unknown one as a failed action.
func (s *Service) userID(ctx context.Context, actorID, workspaceID, username, action string) (string, error) {
	var userID string
	err := sql.ErrNoRows
	if usernamePattern.MatchString(username) {
		err = s.db.QueryRowContext(ctx, `SELECT id FROM users WHERE username = ?`, username).Scan(&userID)
	}
	if err == nil {
		return userID, nil
	}
	ev := membershipEvent(action, actorID, "", workspaceID)
	ev.Target = "user"
	ev.Details["username"] = auditUsername(username)
	if errors.Is(err, sql.ErrNoRows) {
		return "", s.auditFailure(ctx, ev, ErrNotFound)
	}
	return "", s.auditFailure(ctx, ev, fmt.Errorf("reading user: %w", err))
}

// auditUsername returns username, or "invalid" if it is not a valid one.
func auditUsername(username string) string {
	if !usernamePattern.MatchString(username) {
		return "invalid"
	}
	return username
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
		var fleet int
		var scope Scope
		if err := rows.Scan(&m.UserID, &m.Username, &m.WorkspaceID, &m.Role, &fleet, &scope, &m.ExternalProvider); err != nil {
			return nil, fmt.Errorf("listing memberships: %w", err)
		}
		m.Fleet = fleet == 1
		m.Scoped = scope != ScopeWorkspace
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing memberships: %w", err)
	}
	return out, nil
}
