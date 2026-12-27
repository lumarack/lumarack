package sshx

import (
	"context"
	"errors"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// What a person is asked for when they open a host (R0.19): the passphrase of
// a locked key (T221), and a login where none is stored (T222).

// ErrKeyLocked is credential.ErrKeyLocked.
var ErrKeyLocked = credential.ErrKeyLocked

// KeyLockedError names the key whose passphrase is missing. Nothing was sent
// to any host.
type KeyLockedError struct{ ProfileID, Name string }

func (e *KeyLockedError) Error() string { return ErrKeyLocked.Error() }

// Unwrap makes it an ErrKeyLocked.
func (e *KeyLockedError) Unwrap() error { return ErrKeyLocked }

// ErrLoginStored means that a login was typed for a host that has a stored one
// by now. Neither was sent.
var ErrLoginStored = errors.New("a login is stored for this host now")

// opening is how a connection to a host is opened.
type opening struct {
	// asking: somebody is there to be asked. A host without a stored login is
	// then dialled up to its host key, so that the key comes first and the
	// login is asked for only when it could be sent.
	asking bool
	// typed is a login for this connection only, used where none is stored: it
	// never takes the place of one an admin chose. It stays the caller's.
	typed *credential.Credential
}

// OpenKey opens the locked key that a connection to hostID needs, for the
// session that ctx names (T221): the login of the host itself or of a jump
// host in front of it. Another profile is answered like a missing one, except
// to who may manage the logins.
func (s *Service) OpenKey(ctx context.Context, actorID, workspaceID, hostID, profileID string, passphrase []byte) error {
	// The credential service audits every attempt that gets there.
	refuse := func(err error) error {
		ev := newEvent(credential.ActionKeyOpen, actorID, workspaceID, "")
		ev.Target = "credential:" + auditID(profileID)
		ev.Details["host"] = auditID(hostID)
		return s.auditFailure(ctx, ev, err)
	}
	if err := s.authorizeOpen(ctx, actorID, workspaceID, hostID); err != nil {
		return refuse(err)
	}
	needed, err := s.needs(ctx, workspaceID, hostID, profileID)
	if err != nil {
		return refuse(err)
	}
	if !needed {
		if err := s.authorize(ctx, actorID, rbac.PermManageCredentials, workspaceID); err != nil {
			return refuse(ErrNotFound)
		}
	}
	return s.creds.OpenKey(ctx, actorID, workspaceID, hostID, profileID, passphrase)
}

// needs reports whether profileID is the SSH login of hostID or of a jump host
// in front of it.
func (s *Service) needs(ctx context.Context, workspaceID, hostID, profileID string) (bool, error) {
	_, r, err := s.inv.HostSettings(ctx, workspaceID, hostID)
	if errors.Is(err, inventory.ErrNotFound) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	if v := r.SSHCredentialProfile.Value; v != nil && *v == profileID {
		return true, nil
	}
	jumps, err := s.jumpChain(ctx, workspaceID, target{host: inventory.Host{ID: hostID}}, r.JumpHost.Value)
	if err != nil && !errors.Is(err, ErrJumpChain) {
		return false, err
	}
	for _, j := range jumps {
		if v := j.settings.SSHCredentialProfile.Value; v != nil && *v == profileID {
			return true, nil
		}
	}
	return false, nil
}
