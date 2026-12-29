package redfish

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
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
	// settings says where power actions and virtual media are on.
	settings HostSettings

	mu      sync.Mutex
	closing bool
	wg      sync.WaitGroup
}

// NewService returns a Service reading c's cache.
func NewService(c *Collector, authz Authorizer) *Service {
	return &Service{c: c, authz: authz, lim: newLimits()}
}

// HostSettings resolves a host's settings. *inventory.Service implements it.
type HostSettings interface {
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
}

// UseSettings gives the service the settings that turn power actions and
// virtual media on. Without them everything stays off. Call it before the
// service serves requests.
func (s *Service) UseSettings(h HostSettings) { s.settings = h }

// ErrActionsOff means that BMC power actions and virtual media are not
// turned on for the host.
var ErrActionsOff = errors.New("BMC power actions and virtual media are off for this host")

// actionsOn is the one check of whether a host's BMC may be switched or
// given media (R0.19, T219). It returns ErrActionsOff when not: also when
// nothing says so, or nothing can be asked.
func (s *Service) actionsOn(ctx context.Context, workspaceID, hostID string) error {
	if s.settings == nil {
		return ErrActionsOff
	}
	_, r, err := s.settings.HostSettings(ctx, workspaceID, hostID)
	switch {
	case errors.Is(err, inventory.ErrNotFound):
		return ErrNotFound
	case err != nil:
		return fmt.Errorf("reading the host's settings: %w", err)
	case !r.BMCActionsOn():
		return ErrActionsOff
	}
	return nil
}

// refuseActions records why actionsOn said no.
func (s *Service) refuseActions(ctx context.Context, ev audit.Event, err error) error {
	switch {
	case errors.Is(err, ErrActionsOff):
		return s.refuse(ctx, ev, "actions_off", err)
	case errors.Is(err, ErrNotFound):
		return s.refuse(ctx, ev, "not_found", err)
	}
	return s.record(ctx, ev, "error", err)
}

// Statuses returns the compact cached status of the BMC endpoints of the
// workspace that vis shows (T5.1 item 12, T10.1b2b): all of them for a
// workspace-wide member, and for a folder-scoped one those of the hosts the
// inventory lists for vis, so the status table and the host list share one
// rule. A set of another workspace shows nothing. The router checks view.
// Rows carry no snapshot, so no reset types.
func (s *Service) Statuses(ctx context.Context, workspaceID string, vis rbac.VisibleSet) ([]Row, error) {
	if (vis.All() || vis.Scoped()) && vis.WorkspaceID() != workspaceID {
		return []Row{}, nil
	}
	rows := s.c.rows(workspaceID)
	if vis.All() {
		return rows, nil
	}
	if s.hosts == nil {
		return []Row{}, nil
	}
	ids, err := s.hosts.VisibleHostIDs(ctx, vis)
	if err != nil {
		return nil, err
	}
	return visibleRows(rows, ids), nil
}

// visibleRows keeps the rows whose host is in ids.
func visibleRows(rows []Row, ids map[string]bool) []Row {
	out := []Row{}
	for _, r := range rows {
		if ids[r.HostID] {
			out = append(out, r)
		}
	}
	return out
}

// Status returns one endpoint's cached status for a user with view on the
// host; a host the user may not see, or an endpoint of another workspace or
// host, is ErrNotFound (G3, T12, T10.1b2b). The reset types are kept only
// for a user who also has power on the host.
func (s *Service) Status(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (Status, error) {
	if err := s.hostAuthz(ctx, actorID, rbac.PermView, workspaceID, hostID); err != nil {
		return Status{}, err
	}
	st, err := s.c.lookup(workspaceID, hostID, endpointID)
	if err != nil {
		return Status{}, err
	}
	power, err := s.canPower(ctx, actorID, workspaceID, hostID)
	if err != nil {
		return Status{}, err
	}
	if power {
		err := s.actionsOn(ctx, workspaceID, hostID)
		if err != nil && !errors.Is(err, ErrActionsOff) {
			return Status{}, err
		}
		power, st.ActionsOff = err == nil, err != nil
	}
	if !power {
		hideResetTypes(&st)
	}
	return st, nil
}

// hostAuthz checks perm on hostID through rbac.CheckHost. A host the actor
// may not see is ErrNotFound, the answer a missing host gets (T10.1b2b).
func (s *Service) hostAuthz(ctx context.Context, actorID string, perm rbac.Permission, workspaceID, hostID string) error {
	err := rbac.CheckHost(ctx, s.authz, actorID, perm, workspaceID, hostID)
	if errors.Is(err, rbac.ErrNotVisible) {
		return ErrNotFound
	}
	return err
}

// canPower reports whether the actor holds power on the host; any other
// error is returned.
func (s *Service) canPower(ctx context.Context, actorID, workspaceID, hostID string) (bool, error) {
	err := s.hostAuthz(ctx, actorID, rbac.PermPower, workspaceID, hostID)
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
