package sshx

import (
	"context"
	"crypto/subtle"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// keepalive probes c every interval until ended is closed. An answer that
// is an error, or keepaliveMisses probes in a row without an answer, calls
// end with EndKeepalive; the second also closes c. Any answer counts, a
// refusal included.
func keepalive(c *Client, interval time.Duration, ended <-chan struct{}, end func(EndReason)) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	var pending chan error
	misses := 0
	for {
		select {
		case <-ended:
			return
		case <-tick.C:
		}
		if pending != nil {
			select {
			case err := <-pending:
				misses = 0
				if err != nil {
					end(EndKeepalive)
					return
				}
			default:
				if misses++; misses >= keepaliveMisses {
					end(EndKeepalive)
					_ = c.Close()
					return
				}
				continue
			}
		}
		pending = make(chan error, 1)
		go func(ch chan<- error) {
			_, _, err := c.client.SendRequest("keepalive@openssh.com", true, nil)
			ch <- err
		}(pending)
	}
}

// recheck checks again that actorID may still connect to the host c was
// opened for (c.forHostID, T10.1b2), that the vault is unsealed (T14, G9),
// and that every host of c's chain is still pinned to the key it presented
// (G7): an admin's reset, or deleting the endpoint or host, ends what runs
// on c. A revoked grant, or the host moved out of a folder-scoped member's
// grants, answers rbac.ErrForbidden (rbac.ErrNotVisible wraps it), as a
// revoked role does. It returns rbac.ErrForbidden, rbac.ErrNotMember,
// ErrSealed or ErrPinRevoked when not.
func (s *Service) recheck(ctx context.Context, actorID, workspaceID string, c *Client) error {
	if err := s.authorizeHost(ctx, actorID, rbac.PermConnect, workspaceID, c.forHostID); err != nil {
		return err
	}
	if err := s.unsealed(ctx); err != nil {
		return err
	}
	for _, h := range c.Hops {
		p, err := loadPins(ctx, s.db, workspaceID, h.EndpointID)
		if err != nil {
			return err
		}
		if p.pinned == nil || subtle.ConstantTimeCompare([]byte(p.pinned.Fingerprint), []byte(h.Fingerprint)) != 1 {
			return ErrPinRevoked
		}
	}
	return nil
}
