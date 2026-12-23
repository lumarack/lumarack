package org

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// ObjectAuthorizer is the folder-level part of the rbac service (T10.1):
// rbac.AuthorizeHost and rbac.AuthorizeFolder. An Authorizer without it
// is asked about the workspace instead, which refuses folder-scoped
// members (rbac.ErrScoped), so a fake or a missing method fails closed.
type ObjectAuthorizer interface {
	AuthorizeHost(ctx context.Context, userID string, perm rbac.Permission, workspaceID, hostID string) error
	AuthorizeFolder(ctx context.Context, userID string, perm rbac.Permission, workspaceID, folderID string) error
}

// Refusals of folder-scoped writes (T10.1 Decisions 4 and 5).
var (
	// ErrFolderPermission refuses a write that needs edit on a folder the
	// actor sees but may not edit there, or on the top level, which only
	// workspace-wide members may edit.
	ErrFolderPermission = errors.New("this change needs the edit permission on every folder it touches")
	// ErrJumpHostPermission refuses choosing as jump host a host the actor
	// sees but may not connect to (review H1).
	ErrJumpHostPermission = errors.New("choosing a jump host needs the connect permission on it")
)

// AuthorizeFolderEdit checks that actorID may edit in folderID of
// workspaceID: create in it, move into or out of it, delete a folder from
// it. An empty folderID is the top level, which needs edit on the whole
// workspace, so folder-scoped members never write there. A folder hidden
// from the actor answers notFound, exactly as a missing one, so the check
// is no existence oracle; call it before anything else reads the folder.
// A visible folder without edit answers ErrFolderPermission. For a
// workspace-wide member the answer is rbac.Authorize's, whether or not the
// folder exists; the caller still looks it up in the workspace.
func AuthorizeFolderEdit(ctx context.Context, authz Authorizer, actorID, workspaceID, folderID string, notFound error) error {
	var err error
	switch oa, ok := authz.(ObjectAuthorizer); {
	case authz == nil:
		return errors.New("authorizing folder edit: no authorizer configured")
	case folderID != "" && ok:
		err = oa.AuthorizeFolder(ctx, actorID, rbac.PermEdit, workspaceID, folderID)
	default:
		err = authz.Authorize(ctx, actorID, rbac.PermEdit, workspaceID)
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, rbac.ErrNotVisible):
		return notFound
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return ErrFolderPermission
	default:
		return fmt.Errorf("authorizing folder edit: %w", err)
	}
}

// AuthorizeHostEdit checks, inside a write's transaction, that actorID may
// still edit hostID: the router checked it before the transaction began, and
// a grant revoked or a host moved out of the grant in between must not let
// the write land (T10.1b1b review L4). Answers as AuthorizeFolderEdit:
// notFound for a hidden or missing host, ErrFolderPermission without edit.
func AuthorizeHostEdit(ctx context.Context, authz Authorizer, actorID, workspaceID, hostID string, notFound error) error {
	var err error
	switch oa, ok := authz.(ObjectAuthorizer); {
	case authz == nil:
		return errors.New("authorizing host edit: no authorizer configured")
	case ok:
		err = oa.AuthorizeHost(ctx, actorID, rbac.PermEdit, workspaceID, hostID)
	default:
		err = authz.Authorize(ctx, actorID, rbac.PermEdit, workspaceID)
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, rbac.ErrNotVisible):
		return notFound
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return ErrFolderPermission
	default:
		return fmt.Errorf("authorizing host edit: %w", err)
	}
}

// AuthorizeJumpHost checks that actorID may choose jumpHostID as a jump
// host in workspaceID: connect on it (review H1). A jump host hidden from
// the actor answers the unknown-reference error a missing one gets from
// CheckRefs, so the check is no existence oracle; a visible one without
// connect answers ErrJumpHostPermission. Workspace-wide members get
// rbac.Authorize's answer, which every role that may edit settings passes.
// An empty jumpHostID (none chosen) needs nothing.
func AuthorizeJumpHost(ctx context.Context, authz Authorizer, actorID, workspaceID, jumpHostID string) error {
	return authorizeJumpHost(ctx, authz, actorID, rbac.PermConnect, workspaceID, jumpHostID)
}

// AuthorizeNamedJumpHost checks the jump host a settings write names, as
// the caller sent it (before KeepHiddenJumpHost): one the write changes is
// a choice and needs connect (AuthorizeJumpHost); one it keeps needs view,
// so that naming a hidden jump host answers as a missing one whether or
// not it is the stored value, while a member who sees the stored one saves
// it back unchanged. changed is the write's changed keys. A write that
// clears the jump host makes the object inherit one from above: that is a
// choice too (T10.1b1b review M1), and inherited reads it, from the
// folders above the object, inside the write's transaction.
func AuthorizeNamedJumpHost(ctx context.Context, authz Authorizer, actorID, workspaceID string, named *string,
	changed []string, inherited func() (string, error)) error {
	isChange := slices.Contains(changed, "jump_host") || slices.Contains(changed, "*")
	switch {
	case named == nil && isChange:
		j, err := inherited()
		if err != nil {
			return err
		}
		return authorizeJumpHost(ctx, authz, actorID, rbac.PermConnect, workspaceID, j)
	case named == nil:
		return nil
	case isChange:
		return authorizeJumpHost(ctx, authz, actorID, rbac.PermConnect, workspaceID, *named)
	default:
		return authorizeJumpHost(ctx, authz, actorID, rbac.PermView, workspaceID, *named)
	}
}

// InheritedJumpHost returns the jump host a host in folderID (empty for
// none) resolves from its folders alone, "" when none sets one. With above,
// folderID's own setting is skipped: what the folder itself inherits.
// Corrupt stored settings resolve nothing: no connection uses a jump host
// through them until they are repaired.
func InheritedJumpHost(ctx context.Context, q Querier, workspaceID, folderID string, above bool) (string, error) {
	if folderID == "" {
		return "", nil
	}
	chain, err := ancestorChain(ctx, q, workspaceID, folderID)
	if err != nil {
		return "", err
	}
	if above {
		chain = chain[1:]
	}
	r, err := resolve(chain, Settings{})
	if errors.Is(err, ErrCorruptSettings) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return valueOf(r.JumpHost), nil
}

func authorizeJumpHost(ctx context.Context, authz Authorizer, actorID string, perm rbac.Permission,
	workspaceID, jumpHostID string) error {
	if jumpHostID == "" {
		return nil
	}
	var err error
	switch oa, ok := authz.(ObjectAuthorizer); {
	case authz == nil:
		return errors.New("authorizing jump host: no authorizer configured")
	case ok:
		err = oa.AuthorizeHost(ctx, actorID, perm, workspaceID, jumpHostID)
	default:
		err = authz.Authorize(ctx, actorID, perm, workspaceID)
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, rbac.ErrNotVisible):
		return &SettingError{Key: "jump_host", Err: ErrUnknownRef}
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return &SettingError{Key: "jump_host", Err: ErrJumpHostPermission}
	default:
		return fmt.Errorf("authorizing jump host: %w", err)
	}
}

// KeepHiddenJumpHost keeps, in a settings write that leaves jump_host out,
// the stored own jump host old holds when actorID may not view it: the
// member's settings answer left it out (T10.1b1a), so their write must not
// clear what they never saw. Any answer but a grant keeps it; keeping the
// stored value never widens access. A member who sees the jump host (every
// workspace-wide member) clears it by leaving it out, as before.
func KeepHiddenJumpHost(ctx context.Context, authz Authorizer, actorID, workspaceID string, old Settings, st *Settings) {
	if st.JumpHost != nil || old.JumpHost == nil {
		return
	}
	var err error
	switch oa, ok := authz.(ObjectAuthorizer); {
	case authz == nil:
		err = errors.New("no authorizer configured")
	case ok:
		err = oa.AuthorizeHost(ctx, actorID, rbac.PermView, workspaceID, *old.JumpHost)
	default:
		err = authz.Authorize(ctx, actorID, rbac.PermView, workspaceID)
	}
	if err != nil {
		jump := *old.JumpHost
		st.JumpHost = &jump
	}
}

// grantsBelow counts the folder grants, by hand and for groups, on folderID and every folder below
// it, which a move takes along and a delete removes (T10.1 Decision 4).
// The walk has the tree's bounds.
func grantsBelow(ctx context.Context, q queryRower, workspaceID, folderID string) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `WITH RECURSIVE sub(id, depth) AS (
			SELECT id, 1 FROM folders WHERE workspace_id = ?1 AND id = ?2
			UNION ALL
			SELECT f.id, sub.depth + 1 FROM folders f JOIN sub ON f.parent_id = sub.id
			WHERE f.workspace_id = ?1 AND sub.depth < ?3)
		SELECT (SELECT count(*) FROM folder_grants g JOIN sub ON g.folder_id = sub.id WHERE g.workspace_id = ?1)
			+ (SELECT count(*) FROM group_mappings g JOIN sub ON g.folder_id = sub.id WHERE g.workspace_id = ?1)`,
		workspaceID, folderID, MaxDepth).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("counting folder grants: %w", err)
	}
	return n, nil
}
