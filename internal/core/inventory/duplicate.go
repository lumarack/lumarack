package inventory

import (
	"context"
	"errors"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Duplicate is what DuplicateHost created.
type Duplicate struct {
	CreatedHost
	// SkippedProfiles means the source names a credential profile of its
	// own that the caller may not assign (T45), so the copy inherits.
	SkippedProfiles bool
	// SkippedJumpHost means the source names a jump host of its own that
	// the caller may not choose (T10.1), so the copy inherits.
	SkippedJumpHost bool
}

// DuplicateHost creates a copy of a host in the same folder, named "name
// (copy)": its notes, icon, own tags, own settings and endpoints, through
// the checks and events of CreateHostSetup. A credential profile of the
// host's own is assigned to the copy, by reference, only when the caller
// may assign it (T45). No secret, host key pin, TLS pin or Telnet target is
// copied: a new endpoint is pinned anew (T105).
func (s *Service) DuplicateHost(ctx context.Context, actorID, workspaceID, hostID string) (Duplicate, error) {
	// Before anything is read: a host the caller may not edit answers as
	// for any edit.
	if err := org.AuthorizeHostEdit(ctx, s.authz, actorID, workspaceID, hostID, ErrNotFound); err != nil {
		ev := newEvent(ActionHostCreate, actorID, workspaceID, "host:"+auditID(hostID))
		return Duplicate{}, s.auditFailure(ctx, ev, err)
	}
	h, raw, err := host(ctx, s.db, workspaceID, hostID)
	if err != nil {
		return Duplicate{}, err
	}
	own, err := storedOverrides(raw)
	if err != nil {
		return Duplicate{}, err
	}
	out := Duplicate{}
	// A copy is another server: what its BMC may do is decided anew (T219).
	// Only "off" stays, so that a copy is no way around it.
	off := own.BMCActions != nil && !*own.BMCActions
	own.BMCActions = nil
	if own.SSHCredentialProfile != nil || own.BMCCredentialProfile != nil {
		err := s.authz.Authorize(ctx, actorID, rbac.PermManageCredentials, workspaceID)
		switch {
		case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
			own.SSHCredentialProfile, own.BMCCredentialProfile = nil, nil
			out.SkippedProfiles = true
		case err != nil:
			return Duplicate{}, err
		}
	}
	if own.JumpHost != nil {
		err := org.AuthorizeJumpHost(ctx, s.authz, actorID, workspaceID, *own.JumpHost)
		switch {
		case errors.Is(err, org.ErrUnknownRef), errors.Is(err, org.ErrJumpHostPermission):
			own.JumpHost = nil
			out.SkippedJumpHost = true
		case err != nil:
			return Duplicate{}, err
		}
	}
	tags, err := ownTags(ctx, s.db, workspaceID, h.ID)
	if err != nil {
		return Duplicate{}, err
	}
	eps, err := endpoints(ctx, s.db, workspaceID, h.ID)
	if err != nil {
		return Duplicate{}, err
	}
	in := HostSetup{Host: NewHost{FolderID: h.FolderID, Name: h.Name, Notes: h.Notes, Icon: h.Icon},
		AsCopy: true, From: h.ID, Tags: tags, actionsOff: off}
	if own != (org.Settings{}) {
		in.Settings = &own
	}
	for _, e := range eps {
		in.Endpoints = append(in.Endpoints, NewEndpoint{Kind: e.Kind, Address: e.Address, Port: e.Port, Driver: e.Driver,
			Remote: withoutCredential(e.Remote)})
	}
	out.CreatedHost, err = s.CreateHostSetup(ctx, actorID, workspaceID, in)
	if err != nil {
		return Duplicate{}, err
	}
	return out, nil
}

// withoutCredential is r without its stored password: a copy of a host is
// assigned one anew, by someone who may (T105, T138).
func withoutCredential(r Remote) Remote {
	r.Credential, r.CredentialUnverified, r.CredentialPath = "", false, ""
	return r
}
