package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
)

// Scope says how far a membership's role reaches (T10.1).
type Scope string

// The membership scopes.
const (
	// ScopeWorkspace: the role applies to the whole workspace. Every
	// membership before T10.1 has it, and it is the default.
	ScopeWorkspace Scope = "workspace"
	// ScopeFolders: the member has a workspace-wide base role of none or
	// viewer, and folder grants that add viewer or operator on subtrees.
	ScopeFolders Scope = "folders"
)

// RoleNone is the base role of a folder-scoped member who sees nothing
// outside their grants. It is never a workspace role: Role.Valid is false
// for it.
const RoleNone Role = "none"

// MaxFolderDepth bounds every walk up the folder tree. It equals
// org.MaxDepth (checked by a test in org), which rbac does not import.
const MaxFolderDepth = 32

// MaxGrants is the most folder grants one membership may hold.
const MaxGrants = 200

// Errors of the folder model. ErrScoped and ErrNotVisible wrap
// ErrForbidden, so that every caller that refuses on ErrForbidden refuses
// them too.
var (
	// ErrScoped: the member is folder-scoped, and a workspace-wide check
	// (Authorize) cannot answer for them. Callers that have not been
	// adapted to AuthorizeHost, AuthorizeFolder or Visible therefore refuse
	// scoped members for every permission, view included.
	ErrScoped = fmt.Errorf("folder-scoped membership: %w", ErrForbidden)
	// ErrNotVisible: a scoped member asked about a host or folder outside
	// their grants, or one that does not exist; the two are not told
	// apart. Callers answer it as they answer a missing ID.
	ErrNotVisible = fmt.Errorf("not visible to the member: %w", ErrForbidden)
	// ErrBaseRole: a folder-scoped membership's base role must be none or
	// viewer.
	ErrBaseRole = errors.New("a folder-scoped membership's base role must be none or viewer")
	// ErrGrantRole: a folder grant's role must be viewer or operator.
	ErrGrantRole = errors.New("a folder grant's role must be viewer or operator")
	// ErrNotScoped: a folder grant was asked for on a workspace-wide
	// membership.
	ErrNotScoped = errors.New("the membership is not folder-scoped")
	// ErrTooManyGrants: the membership already holds MaxGrants grants.
	ErrTooManyGrants = errors.New("too many folder grants on the membership")
	// ErrFolderNotFound: no such folder in the workspace.
	ErrFolderNotFound = errors.New("folder not found")
	// ErrGrantNotFound: the member has no grant on the folder.
	ErrGrantNotFound = errors.New("folder grant not found")
	// errCorrupt: the folder tree loops or is deeper than MaxFolderDepth.
	errCorrupt = errors.New("folder tree is corrupt")
)

// Grant is a folder grant: Role on FolderID and everything below it.
type Grant struct {
	FolderID string
	Role     Role
	// Fleet is the run_fleet grant, set only on operator grants.
	Fleet bool
}

// scopedPermissions are the only permissions a folder-scoped member can
// ever hold. The rest (manage_workspace, manage_credentials,
// view_credentials, trust_host_keys, view_recordings) stay with workspace
// admins.
var scopedPermissions = map[Permission]bool{
	PermView: true, PermConnect: true, PermPower: true, PermEdit: true, PermRunFleet: true,
	PermViewServerTools: true, PermChangeServerTools: true, PermUseSudo: true,
}

// scopedAllows reports whether a folder-scoped member with base role base
// and the grants along an object's ancestor chain holds perm on the
// object. Grants only add: the answer is the union of what each gives.
func scopedAllows(base Role, grants []Grant, perm Permission) bool {
	if !scopedPermissions[perm] {
		return false
	}
	if base == RoleViewer && perm == PermView {
		return true
	}
	for _, g := range grants {
		switch g.Role {
		case RoleOperator:
			if rolePermissions[RoleOperator][perm] || (perm == PermRunFleet && g.Fleet) {
				return true
			}
		case RoleViewer:
			if perm == PermView {
				return true
			}
		}
	}
	return false
}

// workspaceAllows is Authorize's rule for a workspace-wide membership.
func workspaceAllows(role Role, fleet bool, perm Permission) bool {
	return rolePermissions[role][perm] || (perm == PermRunFleet && role == RoleOperator && fleet)
}

// objectKind is what AuthorizeHost and AuthorizeFolder ask about.
type objectKind int

const (
	objectHost objectKind = iota
	objectFolder
)

// objectQuery reads, in one statement (so one consistent snapshot, T14),
// the membership ('m'), for a host the host's folder ('h'), and the
// object's folder and its ancestors with the member's grant on each
// ('f'). ?1 user, ?2 workspace, ?3 the host or folder, ?4 MaxFolderDepth.
// Every step filters on the workspace. The walk stops one level past
// MaxFolderDepth, so a looping or too deep tree is seen, never followed
// forever. It is one statement rather than a transaction because the
// store's transactions take the write lock, and Authorize is called inside
// open write transactions.
const objectQuery = `WITH RECURSIVE up (id, parent_id, depth) AS (
		SELECT id, parent_id, 1 FROM folders WHERE workspace_id = ?2 AND id = %s
		UNION ALL
		SELECT f.id, f.parent_id, up.depth + 1 FROM folders f JOIN up ON f.id = up.parent_id
		WHERE f.workspace_id = ?2 AND up.depth <= ?4)
	SELECT 'm', role, fleet, scope, '', 0 FROM effective_memberships WHERE user_id = ?1 AND workspace_id = ?2
	%s
	UNION ALL
	SELECT 'f', coalesce(g.role, ''), coalesce(g.fleet, 0), coalesce(up.parent_id, ''), up.id, up.depth
	FROM up LEFT JOIN effective_grants g ON g.workspace_id = ?2 AND g.user_id = ?1 AND g.folder_id = up.id`

var (
	hostQuery = fmt.Sprintf(objectQuery, `(SELECT folder_id FROM hosts WHERE workspace_id = ?2 AND id = ?3)`,
		`UNION ALL SELECT 'h', '', 0, '', coalesce(folder_id, ''), 0 FROM hosts WHERE workspace_id = ?2 AND id = ?3`)
	folderQuery = fmt.Sprintf(objectQuery, `?3`, ``)
)

// AuthorizeHost is Authorize for one host (T10.1). A workspace-wide member
// gets exactly Authorize's answer, whether or not the host exists. A
// folder-scoped member holds perm on the host if their base role or a
// grant on the host's folder or any ancestor gives it; a host outside
// their grants, or one that does not exist, answers ErrNotVisible, and a
// visible host without perm answers ErrForbidden. Nothing is cached.
func (s *Service) AuthorizeHost(ctx context.Context, userID string, perm Permission, workspaceID, hostID string) error {
	return s.authorizeObject(ctx, objectHost, userID, perm, workspaceID, hostID)
}

// AuthorizeFolder is AuthorizeHost for a folder: a grant on the folder or
// an ancestor counts.
func (s *Service) AuthorizeFolder(ctx context.Context, userID string, perm Permission, workspaceID, folderID string) error {
	return s.authorizeObject(ctx, objectFolder, userID, perm, workspaceID, folderID)
}

// AuthorizeSomeHost answers whether userID holds perm on at least one host
// of the workspace (T10.1c), for listings that are not about one host, such
// as the virtual media image library. A workspace-wide member gets
// Authorize's answer. A folder-scoped member holds it only through an
// operator grant (base roles none and viewer give no operator permission)
// on a folder whose subtree holds a host; otherwise the answer is
// ErrNotVisible, which wraps ErrForbidden, so callers show nothing. Only
// the operator role's permissions count, so a viewer grant never answers
// yes. run_fleet is not answered here: it is a fleet grant, not an operator
// role permission, so a scoped member gets ErrNotVisible for it. The subtree
// walk is bounded by UNION (a loop adds nothing new) and filters on the
// workspace at every step.
func (s *Service) AuthorizeSomeHost(ctx context.Context, userID string, perm Permission, workspaceID string) error {
	if userID == "" || workspaceID == "" || !perm.IsWorkspace() {
		return ErrForbidden
	}
	var scope Scope
	err := s.db.QueryRowContext(ctx, `SELECT scope FROM effective_memberships WHERE user_id = ?1 AND workspace_id = ?2`,
		userID, workspaceID).Scan(&scope)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotMember
	}
	if err != nil {
		return fmt.Errorf("reading membership: %w", err)
	}
	if scope != ScopeFolders {
		return s.Authorize(ctx, userID, perm, workspaceID)
	}
	if err := s.secondFactor(ctx, userID, workspaceID); err != nil {
		return err
	}
	if !rolePermissions[RoleOperator][perm] {
		return ErrNotVisible
	}
	var found bool
	err = s.db.QueryRowContext(ctx, `WITH RECURSIVE down (id) AS (
			SELECT folder_id FROM effective_grants WHERE workspace_id = ?2 AND user_id = ?1 AND role = ?3
			UNION
			SELECT f.id FROM folders f JOIN down d ON f.parent_id = d.id WHERE f.workspace_id = ?2)
		SELECT EXISTS (SELECT 1 FROM hosts h JOIN down d ON d.id = h.folder_id WHERE h.workspace_id = ?2)`,
		userID, workspaceID, string(RoleOperator)).Scan(&found)
	if err != nil {
		return fmt.Errorf("reading folder grants: %w", err)
	}
	if !found {
		return ErrNotVisible
	}
	return nil
}

func (s *Service) authorizeObject(ctx context.Context, kind objectKind, userID string, perm Permission, workspaceID, objectID string) error {
	if userID == "" || workspaceID == "" || !perm.IsWorkspace() {
		return ErrForbidden
	}
	q := hostQuery
	if kind == objectFolder {
		q = folderQuery
	}
	rows, err := s.db.QueryContext(ctx, q, userID, workspaceID, objectID, MaxFolderDepth)
	if err != nil {
		return fmt.Errorf("reading membership and folders: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var (
		member, hostFound bool
		role              Role
		fleet             bool
		scope             Scope
		chain             []chainRow
	)
	for rows.Next() {
		var (
			tag, a, c, d string
			b, depth     int
		)
		if err := rows.Scan(&tag, &a, &b, &c, &d, &depth); err != nil {
			return fmt.Errorf("reading membership and folders: %w", err)
		}
		switch tag {
		case "m":
			member, role, fleet, scope = true, Role(a), b == 1, Scope(c)
		case "h":
			hostFound = true
		case "f":
			row := chainRow{id: d, parentID: c, depth: depth}
			if a != "" {
				row.grants = []Grant{{FolderID: d, Role: Role(a), Fleet: b == 1}}
			}
			// A folder with a grant by hand and one from a group comes twice.
			if i := slices.IndexFunc(chain, func(o chainRow) bool { return o.id == d && o.depth == depth }); i >= 0 {
				chain[i].grants = append(chain[i].grants, row.grants...)
				continue
			}
			chain = append(chain, row)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("reading membership and folders: %w", err)
	}
	if !member {
		return ErrNotMember
	}
	if err := s.secondFactor(ctx, userID, workspaceID); err != nil {
		return err
	}
	switch scope {
	case ScopeWorkspace:
		if workspaceAllows(role, fleet, perm) {
			return nil
		}
		return ErrForbidden
	case ScopeFolders:
	default:
		return ErrForbidden // an unknown scope never grants
	}
	if kind == objectHost && !hostFound || kind == objectFolder && len(chain) == 0 {
		return ErrNotVisible
	}
	grants, err := chainGrants(chain)
	if err != nil {
		return err
	}
	if scopedAllows(role, grants, perm) {
		return nil
	}
	// Visible at all? Then the member may know the object exists.
	if scopedAllows(role, grants, PermView) {
		return ErrForbidden
	}
	return ErrNotVisible
}

// chainRow is one folder of an ancestor walk with the member's grants on it.
type chainRow struct {
	id, parentID string
	depth        int
	grants       []Grant
}

// chainGrants checks that chain is one path from the object's folder up to
// a top-level folder, without a repeat and within MaxFolderDepth, and
// returns the grants on it. A corrupt tree is an error, never a grant.
func chainGrants(chain []chainRow) ([]Grant, error) {
	slices.SortFunc(chain, func(a, b chainRow) int { return a.depth - b.depth })
	seen := make(map[string]bool, len(chain))
	var grants []Grant
	for i, r := range chain {
		if r.depth != i+1 || seen[r.id] || r.depth > MaxFolderDepth {
			return nil, errCorrupt
		}
		if i > 0 && chain[i-1].parentID != r.id {
			return nil, errCorrupt
		}
		seen[r.id] = true
		grants = append(grants, r.grants...)
	}
	if len(chain) > 0 && chain[len(chain)-1].parentID != "" {
		return nil, errCorrupt
	}
	return grants, nil
}

// VisibleSet is what one member may list in one workspace: everything,
// or the subtrees under their granted folders. Only Visible makes one;
// the zero value shows nothing. Every listing reader that may serve a
// folder-scoped member takes a VisibleSet as a required parameter, so
// that an unfiltered listing for such a member does not compile (T10.1
// Decision 2).
type VisibleSet struct {
	workspaceID string
	all         bool
	scoped      bool
	roots       []string
}

// WorkspaceID is the workspace the set was computed for.
func (v VisibleSet) WorkspaceID() string { return v.workspaceID }

// Equal reports whether both sets show the same.
func (v VisibleSet) Equal(o VisibleSet) bool {
	return v.workspaceID == o.workspaceID && v.all == o.all && v.scoped == o.scoped && slices.Equal(v.roots, o.roots)
}

// All reports whether every host and folder of the workspace is visible.
// It is false for the zero value.
func (v VisibleSet) All() bool { return v.all }

// Scoped reports whether the set belongs to a folder-scoped member, whose
// answers hide ancestors' settings and smart folder definitions even when
// All is true (a base viewer).
func (v VisibleSet) Scoped() bool { return v.scoped }

// Roots returns the granted folders, each visible with everything below
// it, sorted. It is empty when All is true.
func (v VisibleSet) Roots() []string { return slices.Clone(v.roots) }

// Covers reports whether the folder whose ancestor chain is chain (the
// folder's ID first, then its parent's, up to a top-level folder) is
// visible: always when All is true, otherwise when a granted folder is on
// the chain. An empty chain (a host in no folder) is visible only when All
// is true. This is the one rule every listing's visible-folders condition
// follows.
func (v VisibleSet) Covers(chain []string) bool {
	if v.all {
		return true
	}
	for _, id := range chain {
		if _, ok := slices.BinarySearch(v.roots, id); ok {
			return true
		}
	}
	return false
}

// Visible returns what userID may list in workspaceID: everything for a
// workspace-wide member (every role holds view) and for a scoped member
// whose base role is viewer, otherwise the granted subtrees. It answers
// ErrNotMember for a non-member. Membership and grants are read in one
// statement.
func (s *Service) Visible(ctx context.Context, userID, workspaceID string) (VisibleSet, error) {
	if userID == "" || workspaceID == "" {
		return VisibleSet{}, ErrForbidden
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT 'm', role, scope FROM effective_memberships WHERE user_id = ?1 AND workspace_id = ?2
		UNION ALL
		SELECT DISTINCT 'g', folder_id, '' FROM effective_grants WHERE user_id = ?1 AND workspace_id = ?2`, userID, workspaceID)
	if err != nil {
		return VisibleSet{}, fmt.Errorf("reading membership and grants: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var (
		member bool
		role   Role
		scope  Scope
		roots  []string
	)
	for rows.Next() {
		var tag, a, b string
		if err := rows.Scan(&tag, &a, &b); err != nil {
			return VisibleSet{}, fmt.Errorf("reading membership and grants: %w", err)
		}
		switch tag {
		case "m":
			member, role, scope = true, Role(a), Scope(b)
		case "g":
			roots = append(roots, a)
		}
	}
	if err := rows.Err(); err != nil {
		return VisibleSet{}, fmt.Errorf("reading membership and grants: %w", err)
	}
	if !member {
		return VisibleSet{}, ErrNotMember
	}
	if err := s.secondFactor(ctx, userID, workspaceID); err != nil {
		return VisibleSet{}, err
	}
	switch scope {
	case ScopeWorkspace:
		if !workspaceAllows(role, false, PermView) {
			return VisibleSet{}, ErrForbidden
		}
		return VisibleSet{workspaceID: workspaceID, all: true}, nil
	case ScopeFolders:
		if role == RoleViewer {
			return VisibleSet{workspaceID: workspaceID, all: true, scoped: true}, nil
		}
		slices.Sort(roots)
		return VisibleSet{workspaceID: workspaceID, scoped: true, roots: roots}, nil
	default:
		return VisibleSet{}, ErrForbidden
	}
}

// Audit actions for folder grants.
const (
	ActionMembershipGrant       = "membership.grant"
	ActionMembershipRevokeGrant = "membership.revoke_grant"
)

// SetScopedMembership makes the user a folder-scoped member of the
// workspace with base role base (none or viewer), creating the membership
// or changing an existing one. A workspace-wide membership loses its role
// and run_fleet grant in the same transaction; a scoped one keeps its
// grants. Audited as membership.set with "scope": "folders", and
// "previous_role" and "previous_scope" when a membership existed.
func (s *Service) SetScopedMembership(ctx context.Context, actorID, userID, workspaceID string, base Role) error {
	ev := membershipEvent(ActionMembershipSet, actorID, userID, workspaceID)
	ev.Details["role"] = auditValue(string(base), 32)
	ev.Details["scope"] = string(ScopeFolders)
	if actorID != "" && actorID == userID {
		ev.Details["self"] = true
	}
	if base != RoleNone && base != RoleViewer {
		return s.auditFailure(ctx, ev, ErrBaseRole)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return s.auditFailure(ctx, ev, fmt.Errorf("starting transaction: %w", err))
	}
	defer func() { _ = tx.Rollback() }()
	fail := func(err error) error {
		_ = tx.Rollback()
		return s.auditFailure(ctx, ev, err)
	}
	if err := userAndWorkspaceExist(ctx, tx, userID, workspaceID); err != nil {
		return fail(err)
	}
	var (
		had      Role
		hadFleet int
		hadScope Scope
	)
	err = tx.QueryRowContext(ctx, `SELECT role, fleet, scope FROM memberships WHERE user_id = ? AND workspace_id = ?`,
		userID, workspaceID).Scan(&had, &hadFleet, &hadScope)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fail(fmt.Errorf("reading membership: %w", err))
	}
	if err == nil {
		// Always recorded, so that a base change from none to viewer
		// (which widens access) shows what it was.
		ev.Details["previous_role"] = auditValue(string(had), 32)
		ev.Details["previous_scope"] = auditValue(string(hadScope), 32)
		if hadFleet == 1 {
			ev.Details["fleet_cleared"] = true
		}
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO memberships (user_id, workspace_id, role, fleet, scope) VALUES (?, ?, ?, 0, 'folders')
		ON CONFLICT (user_id, workspace_id) DO UPDATE SET role = excluded.role, fleet = 0, scope = 'folders'`,
		userID, workspaceID, string(base)); err != nil {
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

// SetGrant gives a folder-scoped member role (viewer or operator) on the
// folder and everything below it, replacing an existing grant on the same
// folder. fleet (the run_fleet grant) is accepted on operator grants only.
// The folder must be in the workspace, the membership folder-scoped, and
// it may hold at most MaxGrants grants. Audited as membership.grant with
// the folder, role and fleet, and the replaced grant's role and fleet.
func (s *Service) SetGrant(ctx context.Context, actorID, userID, workspaceID, folderID string, role Role, fleet bool) error {
	ev := membershipEvent(ActionMembershipGrant, actorID, userID, workspaceID)
	ev.Details["folder"] = auditID(folderID)
	ev.Details["role"] = auditValue(string(role), 32)
	ev.Details["fleet"] = fleet
	if role != RoleViewer && role != RoleOperator {
		return s.auditFailure(ctx, ev, ErrGrantRole)
	}
	if fleet && role != RoleOperator {
		return s.auditFailure(ctx, ev, ErrFleetRole)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return s.auditFailure(ctx, ev, fmt.Errorf("starting transaction: %w", err))
	}
	defer func() { _ = tx.Rollback() }()
	fail := func(err error) error {
		_ = tx.Rollback()
		return s.auditFailure(ctx, ev, err)
	}
	var scope Scope
	err = tx.QueryRowContext(ctx, `SELECT scope FROM memberships WHERE user_id = ? AND workspace_id = ?`,
		userID, workspaceID).Scan(&scope)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fail(ErrNotFound)
	case err != nil:
		return fail(fmt.Errorf("reading membership: %w", err))
	case scope != ScopeFolders:
		return fail(ErrNotScoped)
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM folders WHERE workspace_id = ? AND id = ?`,
		workspaceID, folderID).Scan(&n); err != nil {
		return fail(fmt.Errorf("reading folder: %w", err))
	}
	if n == 0 {
		return fail(ErrFolderNotFound)
	}
	var (
		oldRole  string
		oldFleet int
	)
	err = tx.QueryRowContext(ctx, `SELECT role, fleet FROM folder_grants WHERE workspace_id = ? AND user_id = ? AND folder_id = ?`,
		workspaceID, userID, folderID).Scan(&oldRole, &oldFleet)
	switch {
	case err == nil:
		ev.Details["replaced_role"] = oldRole
		ev.Details["replaced_fleet"] = oldFleet == 1
	case errors.Is(err, sql.ErrNoRows):
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM folder_grants WHERE workspace_id = ? AND user_id = ?`,
			workspaceID, userID).Scan(&n); err != nil {
			return fail(fmt.Errorf("counting grants: %w", err))
		}
		if n >= MaxGrants {
			return fail(ErrTooManyGrants)
		}
	default:
		return fail(fmt.Errorf("reading grant: %w", err))
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO folder_grants (workspace_id, user_id, folder_id, role, fleet) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (workspace_id, user_id, folder_id) DO UPDATE SET role = excluded.role, fleet = excluded.fleet`,
		workspaceID, userID, folderID, string(role), boolInt(fleet)); err != nil {
		return fail(fmt.Errorf("storing grant: %w", err))
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return s.auditFailure(ctx, ev, fmt.Errorf("storing grant: %w", err))
	}
	return nil
}

// RemoveGrant removes the member's grant on the folder, audited as
// membership.revoke_grant with the role and fleet it held.
func (s *Service) RemoveGrant(ctx context.Context, actorID, userID, workspaceID, folderID string) error {
	ev := membershipEvent(ActionMembershipRevokeGrant, actorID, userID, workspaceID)
	ev.Details["folder"] = auditID(folderID)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return s.auditFailure(ctx, ev, fmt.Errorf("starting transaction: %w", err))
	}
	defer func() { _ = tx.Rollback() }()
	fail := func(err error) error {
		_ = tx.Rollback()
		return s.auditFailure(ctx, ev, err)
	}
	var (
		role  string
		fleet int
	)
	err = tx.QueryRowContext(ctx, `DELETE FROM folder_grants WHERE workspace_id = ? AND user_id = ? AND folder_id = ?
		RETURNING role, fleet`, workspaceID, userID, folderID).Scan(&role, &fleet)
	if errors.Is(err, sql.ErrNoRows) {
		return fail(ErrGrantNotFound)
	}
	if err != nil {
		return fail(fmt.Errorf("removing grant: %w", err))
	}
	ev.Details["role"] = role
	ev.Details["fleet"] = fleet == 1
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return s.auditFailure(ctx, ev, fmt.Errorf("removing grant: %w", err))
	}
	return nil
}

// Grants returns the member's folder grants, ordered by folder ID.
func (s *Service) Grants(ctx context.Context, userID, workspaceID string) ([]Grant, error) {
	all, err := s.workspaceGrants(ctx, workspaceID, userID)
	if err != nil {
		return nil, err
	}
	return all[userID], nil
}

// WorkspaceGrants returns the folder grants of every scoped member of the
// workspace, by user ID, each ordered by folder ID.
func (s *Service) WorkspaceGrants(ctx context.Context, workspaceID string) (map[string][]Grant, error) {
	return s.workspaceGrants(ctx, workspaceID, "")
}

// workspaceGrants returns the workspace's grants by user, or only userID's
// when it is not empty.
func (s *Service) workspaceGrants(ctx context.Context, workspaceID, userID string) (map[string][]Grant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id, folder_id, role, fleet FROM folder_grants
		WHERE workspace_id = ?1 AND (?2 = '' OR user_id = ?2) ORDER BY user_id, folder_id`, workspaceID, userID)
	if err != nil {
		return nil, fmt.Errorf("listing grants: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]Grant{}
	for rows.Next() {
		var (
			user  string
			g     Grant
			fleet int
		)
		if err := rows.Scan(&user, &g.FolderID, &g.Role, &fleet); err != nil {
			return nil, fmt.Errorf("listing grants: %w", err)
		}
		g.Fleet = fleet == 1
		out[user] = append(out[user], g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing grants: %w", err)
	}
	return out, nil
}

// SetScopedMember is SetScopedMembership for the user with this username.
// An invalid base role is refused before the lookup, so that the answer
// does not tell whether the username exists.
func (s *Service) SetScopedMember(ctx context.Context, actorID, workspaceID, username string, base Role) error {
	if base != RoleNone && base != RoleViewer {
		ev := membershipEvent(ActionMembershipSet, actorID, "", workspaceID)
		ev.Target = "user"
		ev.Details["role"] = auditValue(string(base), 32)
		ev.Details["scope"] = string(ScopeFolders)
		ev.Details["username"] = auditUsername(username)
		return s.auditFailure(ctx, ev, ErrBaseRole)
	}
	userID, err := s.userID(ctx, actorID, workspaceID, username, ActionMembershipSet)
	if err != nil {
		return err
	}
	return s.SetScopedMembership(ctx, actorID, userID, workspaceID, base)
}

// SetMemberGrant is SetGrant for the user with this username, refusing an
// invalid role or fleet before the lookup.
func (s *Service) SetMemberGrant(ctx context.Context, actorID, workspaceID, username, folderID string, role Role, fleet bool) error {
	var invalid error
	switch {
	case role != RoleViewer && role != RoleOperator:
		invalid = ErrGrantRole
	case fleet && role != RoleOperator:
		invalid = ErrFleetRole
	}
	if invalid != nil {
		ev := membershipEvent(ActionMembershipGrant, actorID, "", workspaceID)
		ev.Target = "user"
		ev.Details["folder"] = auditID(folderID)
		ev.Details["role"] = auditValue(string(role), 32)
		ev.Details["fleet"] = fleet
		ev.Details["username"] = auditUsername(username)
		return s.auditFailure(ctx, ev, invalid)
	}
	userID, err := s.userID(ctx, actorID, workspaceID, username, ActionMembershipGrant)
	if err != nil {
		return err
	}
	return s.SetGrant(ctx, actorID, userID, workspaceID, folderID, role, fleet)
}

// RemoveMemberGrant is RemoveGrant for the user with this username.
func (s *Service) RemoveMemberGrant(ctx context.Context, actorID, workspaceID, username, folderID string) error {
	userID, err := s.userID(ctx, actorID, workspaceID, username, ActionMembershipRevokeGrant)
	if err != nil {
		return err
	}
	return s.RemoveGrant(ctx, actorID, userID, workspaceID, folderID)
}

// userAndWorkspaceExist answers ErrNotFound unless both exist.
func userAndWorkspaceExist(ctx context.Context, tx *sql.Tx, userID, workspaceID string) error {
	var n int
	if err := tx.QueryRowContext(ctx,
		`SELECT (SELECT count(*) FROM users WHERE id = ?) + (SELECT count(*) FROM workspaces WHERE id = ?)`,
		userID, workspaceID).Scan(&n); err != nil {
		return fmt.Errorf("checking user and workspace: %w", err)
	}
	if n != 2 {
		return ErrNotFound
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
