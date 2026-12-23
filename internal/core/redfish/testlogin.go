package redfish

import (
	"context"
	"errors"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// ActionLoginTest is the audit action of trying a BMC login that is not
// saved.
const ActionLoginTest = "redfish.login.test"

// TestLogin tries login on a BMC endpoint of a host, once, before it is
// saved (R0.13, T157). It needs connect on the host and manage_credentials,
// and sends the login only over the connection pinned to the confirmed
// certificate (G7). It shares the endpoint and user limits of power actions,
// so that it cannot be used to guess (T157), and is audited with the user
// name and the outcome.
func (s *Service) TestLogin(ctx context.Context, actorID, workspaceID, hostID, endpointID string, login credential.Credential) error {
	ev := audit.Event{UserID: actorID, WorkspaceID: workspaceID, Target: "endpoint:", Action: ActionLoginTest,
		Result: "failure", Details: map[string]any{}}
	if validID(endpointID) {
		ev.Target += endpointID
	}
	if validID(hostID) {
		ev.Details["host"] = hostID
	}
	if err := s.authz.Authorize(ctx, actorID, rbac.PermManageCredentials, workspaceID); err != nil {
		if errors.Is(err, rbac.ErrNotMember) {
			ev.WorkspaceID = ""
		}
		return s.refuse(ctx, ev, powerReason(err), err)
	}
	if err := rbac.CheckHost(ctx, s.authz, actorID, rbac.PermConnect, workspaceID, hostID); err != nil {
		if errors.Is(err, rbac.ErrNotVisible) {
			err = ErrNotFound
		}
		return s.refuse(ctx, ev, powerReason(err), err)
	}
	ev.Details["username"] = login.Username
	tester, ok := s.c.reader.(LoginTester)
	if !ok || !validID(hostID) || !validID(endpointID) {
		return s.refuse(ctx, ev, "not_found", ErrNotFound)
	}
	if !s.begin() {
		return s.refuse(ctx, ev, "closing", ErrClosing)
	}
	defer s.wg.Done()
	id := entryID{ws: workspaceID, host: hostID, ep: endpointID}
	if err := s.lim.admit(actorID, id, s.c.now()); err != nil {
		reason := "rate_limited"
		if errors.Is(err, ErrBusy) {
			reason = "busy"
		}
		return s.refuse(ctx, ev, reason, err)
	}
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = errors.New("the Redfish reader panicked")
			}
			s.lim.done(id, testSent(err))
		}()
		return tester.TestLogin(ctx, actorID, Target{WorkspaceID: workspaceID, HostID: hostID, EndpointID: endpointID}, login)
	}()
	if errors.Is(err, ErrNotBMC) {
		err = ErrNotFound
	}
	if err != nil {
		reason := powerReason(err)
		if errors.Is(err, ErrNoRedfish) {
			reason = "no_redfish"
		}
		if errors.Is(err, ErrUnasked) {
			reason = "not_asked"
		}
		return s.record(ctx, ev, reason, err)
	}
	ev.Result = "success"
	return s.record(ctx, ev, "", nil)
}

// testSent reports whether a test may have reached the BMC with the login.
func testSent(err error) bool {
	return !errors.Is(err, ErrPin) && !errors.Is(err, ErrNotBMC) && !errors.Is(err, vault.ErrSealed) &&
		!errors.Is(err, rbac.ErrForbidden) && !errors.Is(err, rbac.ErrNotMember)
}
