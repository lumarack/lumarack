package org

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Authorizer is the rbac.Authorize check.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// ErrProfileAssignment refuses a write that would change which credential
// profile a host resolves, or whether its BMC may be switched (T219), by a
// user without manage_credentials, which admins have (T45).
var ErrProfileAssignment = errors.New("changing which credential profile a host resolves, or its BMC actions, needs the manage_credentials permission")

// AssignmentError is a refused profile assignment: Keys are the profile
// settings that would have changed.
type AssignmentError struct {
	Keys []string
}

func (e *AssignmentError) Error() string {
	return ErrProfileAssignment.Error() + ": " + strings.Join(e.Keys, ", ")
}
func (e *AssignmentError) Unwrap() error { return ErrProfileAssignment }

// profileKeys are the settings only an admin changes, also through a move:
// those that name a credential profile, and BMC actions.
var profileKeys = []string{"bmc_actions", "bmc_credential_profile", "ssh_credential_profile"}

// ProfileKeys returns the profile settings among changed keys, in key
// order. "*" (every key, as for corrupt stored settings) counts as all.
func ProfileKeys(changed []string) []string {
	out := []string{}
	for _, k := range profileKeys {
		if slices.Contains(changed, k) || slices.Contains(changed, "*") {
			out = append(out, k)
		}
	}
	return out
}

// AuthorizeAssignment checks, through authz, that actorID may change the
// profile settings keys in workspaceID (T45). It is called inside the
// write's transaction and does nothing when keys is empty. A refusal is an
// *AssignmentError, and details record the keys as "profile_keys" so that
// the failure event names them.
func AuthorizeAssignment(ctx context.Context, authz Authorizer, actorID, workspaceID string, keys []string,
	details map[string]any) error {
	if len(keys) == 0 {
		return nil
	}
	err := authz.Authorize(ctx, actorID, rbac.PermManageCredentials, workspaceID)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		details["profile_keys"] = keys
		return &AssignmentError{Keys: keys}
	default:
		return fmt.Errorf("authorizing profile assignment: %w", err)
	}
}
