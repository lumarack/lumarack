package sshx

import (
	"context"
	"errors"
	"fmt"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// ActionLoginTest is the audit action of trying a login that is not saved.
const ActionLoginTest = "ssh.login.test"

// ErrUnasked means that the server let the connection in without asking for
// the password or key, so the test says nothing about them.
var ErrUnasked = errors.New("the server did not ask for the login")

// ErrTestUnclear means that the connection ended after the login was sent,
// without the server's answer to it.
var ErrTestUnclear = errors.New("the connection ended before the server answered the login")

// TestLogin tries login on an SSH endpoint of a host, once, before it is
// saved (R0.13, T157). It connects as Connect does: through the host's jump
// hosts with their own stored logins, and to the target only when its key
// matches the pin an admin confirmed, so that a typed password goes to no
// other machine than a stored one would (G7). An unconfirmed or changed key
// refuses the test before anything is sent. It needs connect on the host and
// manage_credentials, whose holders are the ones who can save the login.
// Nothing is run on the host, nothing is stored, and the audit event has the
// user name and the outcome, never the secret. login stays the caller's.
func (s *Service) TestLogin(ctx context.Context, actorID, workspaceID, hostID, endpointID string, login credential.Credential) error {
	ev := newEvent(ActionLoginTest, actorID, workspaceID, endpointID)
	ev.Details["host"], ev.Details["username"] = auditID(hostID), auditID(login.Username)
	ev.Details["secret_type"] = string(login.SecretType)
	audited, err := s.testLogin(ctx, actorID, workspaceID, hostID, endpointID, login, &ev)
	if audited {
		return err
	}
	if err != nil {
		return s.auditFailure(ctx, ev, err)
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := s.audit.Append(wctx, ev); err != nil {
		return fmt.Errorf("%w: writing audit event: %w", ErrNotAudited, err)
	}
	return nil
}

// testLogin does TestLogin's work. audited says that ev was written with the
// refused key.
func (s *Service) testLogin(ctx context.Context, actorID, workspaceID, hostID, endpointID string, login credential.Credential,
	ev *auditEvent) (audited bool, err error) {
	if err := s.authorize(ctx, actorID, rbac.PermManageCredentials, workspaceID); err != nil {
		return false, err
	}
	// As for a scan, the target needs no stored profile.
	hops, err := s.plan(ctx, actorID, workspaceID, hostID, hostID, endpointID, ev, true)
	if err != nil {
		return false, err
	}
	last := len(hops) - 1
	hops[last].user, hops[last].typed = login.Username, &login
	c, failed, kc, err := s.dialChain(ctx, actorID, workspaceID, hostID, hops, ev)
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if c != nil {
		defer func() { _ = c.Close() }()
	}
	if err != nil {
		ev.Details["failed_hop"] = failed
		_ = s.markUsed(wctx, workspaceID, hops[:min(failed, last)])
		if failed != last {
			return false, &JumpHopError{Err: err}
		}
		if kc != nil && kc.seen != nil && (errors.Is(err, ErrHostKeyUnconfirmed) || errors.Is(err, ErrHostKeyChanged)) {
			// Kept for an admin to compare, as a connection would.
			return true, s.refuseKey(wctx, *ev, err, actorID, hopVia(hops, failed), hops[failed].target, kc.seen)
		}
		if errors.Is(err, ErrAuthFailed) && hops[last].unclear {
			return false, ErrTestUnclear
		}
		return false, err
	}
	if err := s.markUsed(wctx, workspaceID, hops[:last]); err != nil {
		return false, err
	}
	if !hops[last].used {
		return false, ErrUnasked
	}
	return false, nil
}

// JumpHopError is a failure at a jump host in front of the target: it says
// nothing about the target's login.
type JumpHopError struct{ Err error }

func (e *JumpHopError) Error() string { return "at a jump host: " + e.Err.Error() }
func (e *JumpHopError) Unwrap() error { return e.Err }
