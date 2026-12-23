package remotex

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/remotex/internal/vncauth"
)

// ActionLoginTest is the audit action of trying a VNC password that is not
// saved.
const ActionLoginTest = "vnc.login.test"

// TestLogin tries password on a VNC endpoint of a host, once, before it is
// saved (R0.13, T157). It needs manage_credentials and connect on the host.
// As for a stored password, the path must prove who the server is, or an
// admin allowed the stored one on exactly the path taken now, or the actor
// allows this one on it (unverified, T138). The connection ends right
// after the server's answer; nothing is shown or sent to its desktop.
func (s *Service) TestLogin(ctx context.Context, actorID, workspaceID, hostID, endpointID string, password []byte,
	unverified bool, timeout time.Duration) error {
	req := Request{ActorID: actorID, WorkspaceID: workspaceID, HostID: hostID, EndpointID: endpointID,
		Kind: inventory.KindVNC, ProdConfirmed: true}
	t := Target{Request: req}
	err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageCredentials, workspaceID)
	if err == nil {
		t, err = s.target(ctx, req)
	}
	if err == nil && !unverified && !provenOrAllowed(t) {
		err = ErrUnverified
	}
	if err == nil {
		err = s.tryLogin(ctx, t, password, timeout)
	}
	ev := Event(ActionLoginTest, t)
	ev.Details["unverified"] = unverified
	if err != nil {
		// Who allowed the path matters most here: the answer may have gone to
		// an impostor (T138).
		ev.Result, ev.Details["error"] = "failure", Code(err)
		_ = s.Record(ctx, ev)
		return err
	}
	return s.Record(ctx, ev)
}

func (s *Service) tryLogin(ctx context.Context, t Target, password []byte, timeout time.Duration) error {
	conn, _, err := s.Dial(ctx, t)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	// An SSH channel takes no deadline: closing is what ends a stall.
	stop := time.AfterFunc(timeout, func() { _ = conn.Close() })
	defer stop.Stop()
	version := make([]byte, len("RFB 003.008\n"))
	if _, err := io.ReadFull(conn, version); err != nil {
		return errors.Join(vncauth.ErrProtocol, err)
	}
	asked, err := vncauth.Authenticate(conn, version, password)
	if !asked && (err == nil || errors.Is(err, vncauth.ErrRejected)) {
		return ErrUnasked
	}
	if asked && err != nil && !errors.Is(err, vncauth.ErrRejected) {
		return ErrTestUnclear
	}
	return err
}
