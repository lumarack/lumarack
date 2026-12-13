package redfish

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Authorizer decides permissions. *rbac.Service implements it.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// Service is the request-path side of Redfish (T5.1c): it reads the
// collector's cache and resets Systems as a user, after rbac.Authorize. It
// never polls: only the collector calls Reader.Collect
// (TestUnattendedCallers); a power action only asks for follow-up polls.
type Service struct {
	c     *Collector
	authz Authorizer
	lim   *limits

	// Virtual media (T9.9b), set by EnableMedia: the reader, the token
	// store (nil when built-in serving is off), the host reader for the
	// prod confirmation, and the slot-read limits. Media actions share
	// lim with power.
	media  MediaReader
	tokens MediaTokens
	hosts  Hosts
	llim   *limits

	mu      sync.Mutex
	closing bool
	wg      sync.WaitGroup
}

// NewService returns a Service reading c's cache.
func NewService(c *Collector, authz Authorizer) *Service {
	return &Service{c: c, authz: authz, lim: newLimits()}
}

// Statuses returns the compact cached status of every BMC endpoint of the
// workspace for a user with view (T5.1 item 12). Rows carry no snapshot,
// so no reset types.
func (s *Service) Statuses(ctx context.Context, actorID, workspaceID string) ([]Row, error) {
	if err := s.authz.Authorize(ctx, actorID, rbac.PermView, workspaceID); err != nil {
		return nil, err
	}
	return s.c.rows(workspaceID), nil
}

// Status returns one endpoint's cached status for a user with view; an
// endpoint of another workspace or host is ErrNotFound (G3, T12). The
// reset types are kept only for a user who also has power.
func (s *Service) Status(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (Status, error) {
	if err := s.authz.Authorize(ctx, actorID, rbac.PermView, workspaceID); err != nil {
		return Status{}, err
	}
	st, err := s.c.lookup(workspaceID, hostID, endpointID)
	if err != nil {
		return Status{}, err
	}
	power, err := s.canPower(ctx, actorID, workspaceID)
	if err != nil {
		return Status{}, err
	}
	if !power {
		hideResetTypes(&st)
	}
	return st, nil
}

// canPower reports whether the actor holds power in the workspace; any
// other error is returned.
func (s *Service) canPower(ctx context.Context, actorID, workspaceID string) (bool, error) {
	err := s.authz.Authorize(ctx, actorID, rbac.PermPower, workspaceID)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return false, nil
	}
	return false, err
}

// hideResetTypes drops the reset types of st's Systems; st holds a copy.
func hideResetTypes(st *Status) {
	if st.Snapshot == nil {
		return
	}
	for i := range st.Snapshot.Systems {
		st.Snapshot.Systems[i].ResetTypes = nil
	}
}

// powerRank and healthRank order values from best to worst; Unknown
// ranks lowest, so a known value wins over it.
func powerRank(v string) int {
	return 1 + slices.Index([]string{PowerOn, PowerPoweringOn, PowerPaused, PowerPoweringOff, PowerOff}, v)
}

func healthRank(v string) int {
	return 1 + slices.Index([]string{HealthOK, HealthWarning, HealthCritical}, v)
}

// Summary is a snapshot's compact form for the fleet status table (T5.1
// item 13): the worst power state over its Systems, the worst health over
// its Systems and Chassis (each one's own and rollup), and its alert count.
func (s *Snapshot) Summary() (power, health string, alerts int) {
	worst := func(cur, v string, rank func(string) int) string {
		if rank(v) > rank(cur) {
			return v
		}
		return cur
	}
	for _, x := range s.Systems {
		power = worst(power, x.PowerState, powerRank)
		health = worst(worst(health, x.Health, healthRank), x.HealthRollup, healthRank)
		alerts += len(x.Conditions)
	}
	for _, x := range s.Chassis {
		health = worst(worst(health, x.Health, healthRank), x.HealthRollup, healthRank)
		alerts += len(x.Conditions)
	}
	return power, health, alerts
}
