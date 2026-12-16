package rbac

import (
	"context"
	"errors"
)

// WorkspaceAuthorizer is the workspace-wide check every package's
// Authorizer interface declares: Service.Authorize.
type WorkspaceAuthorizer interface {
	Authorize(ctx context.Context, userID string, perm Permission, workspaceID string) error
}

// HostAuthorizer is the host check: Service.AuthorizeHost.
type HostAuthorizer interface {
	AuthorizeHost(ctx context.Context, userID string, perm Permission, workspaceID, hostID string) error
}

// SomeHostAuthorizer is the listing check for "some host": Service.AuthorizeSomeHost.
type SomeHostAuthorizer interface {
	AuthorizeSomeHost(ctx context.Context, userID string, perm Permission, workspaceID string) error
}

// CheckSomeHost asks a whether userID holds perm on at least one host of
// workspaceID (T10.1c): through AuthorizeSomeHost when a provides it,
// otherwise through Authorize, which refuses folder-scoped members
// (ErrScoped), so an adapter without the method fails closed.
func CheckSomeHost(ctx context.Context, a WorkspaceAuthorizer, userID string, perm Permission, workspaceID string) error {
	if a == nil {
		return errNoAuthorizer
	}
	if sa, ok := a.(SomeHostAuthorizer); ok {
		return sa.AuthorizeSomeHost(ctx, userID, perm, workspaceID)
	}
	return a.Authorize(ctx, userID, perm, workspaceID)
}

// errNoAuthorizer refuses a check made without an authorizer.
var errNoAuthorizer = errors.New("no authorizer configured")

// AuthorizePerHost is Authorize for a caller that checks every host it
// touches with CheckHost (T10.1b2c): a folder-scoped member gets nil,
// because their rights exist only per host, and the caller must then check
// each host before acting on it. Every other answer is Authorize's. Use it
// only for an own-object or per-host path; a workspace-wide check keeps
// Authorize.
func AuthorizePerHost(ctx context.Context, a WorkspaceAuthorizer, userID string, perm Permission, workspaceID string) error {
	err := a.Authorize(ctx, userID, perm, workspaceID)
	if errors.Is(err, ErrScoped) {
		return nil
	}
	return err
}

// CheckHost asks a whether userID holds perm on hostID of workspaceID
// (T10.1b2): through AuthorizeHost when a provides it, otherwise through
// Authorize on the workspace, which refuses folder-scoped members
// (ErrScoped), so a fake or an adapter without the host method fails
// closed. A workspace-wide member gets Authorize's answer either way,
// whether or not the host exists: callers still read the host through a
// workspace-filtered query. A folder-scoped member gets ErrNotVisible for
// a host outside their grants or a missing one.
func CheckHost(ctx context.Context, a WorkspaceAuthorizer, userID string, perm Permission, workspaceID, hostID string) error {
	if a == nil {
		return errNoAuthorizer
	}
	if ha, ok := a.(HostAuthorizer); ok {
		return ha.AuthorizeHost(ctx, userID, perm, workspaceID, hostID)
	}
	return a.Authorize(ctx, userID, perm, workspaceID)
}
