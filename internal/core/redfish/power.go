package redfish

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// ActionPower is the audit action of every power attempt (T5.1 item 15).
const ActionPower = "redfish.power"

// Power bounds (T5.1 item 14).
const (
	// endpointGap is the least time between two actions on one endpoint.
	endpointGap = 10 * time.Second
	// userWindow and userMax bound one user's actions.
	userWindow = time.Minute
	userMax    = 20
	// powerTimeout bounds a reset, inside the API's 30 s request bound.
	powerTimeout = 25 * time.Second
	// refusalWindow spaces refusal events per user, workspace and reason.
	refusalWindow = time.Minute
	// maxRefusalKeys bounds the refusal gate; beyond it every key shares
	// one.
	maxRefusalKeys = 10000
	// maxID bounds host and endpoint IDs; longer ones cannot exist.
	maxID = 64
)

// Power errors. They hold no BMC text.
var (
	// ErrInvalidPower: the system or reset type is not valid.
	ErrInvalidPower = errors.New("the system or reset type is not valid")
	// ErrBusy: a power action is running on the endpoint.
	ErrBusy = errors.New("a power action is already running on this endpoint")
	// ErrRateLimited: the endpoint's or the user's limit is reached.
	ErrRateLimited = errors.New("too many power actions; try again later")
	// ErrNotAudited: the attempt's audit event could not be written.
	ErrNotAudited = errors.New("the power action could not be audited")
	// ErrClosing: the server is shutting down.
	ErrClosing = errors.New("the server is shutting down")
)

// limits holds the power rate limits and the refusal gate, in memory.
type limits struct {
	// gap and max are the endpoint gap and one user's actions a window.
	gap time.Duration
	max int

	mu       sync.Mutex
	inFlight map[entryID]bool
	lastAt   map[entryID]time.Time
	byUser   map[string][]time.Time
	refusals map[string]*refusal
}

type refusal struct {
	at         time.Time
	suppressed int
}

func newLimits() *limits { return newLimitsWith(endpointGap, userMax) }

// newLimitsWith returns limits with another endpoint gap and user bound.
func newLimitsWith(gap time.Duration, userMax int) *limits {
	return &limits{gap: gap, max: userMax, inFlight: map[entryID]bool{}, lastAt: map[entryID]time.Time{}, byUser: map[string][]time.Time{},
		refusals: map[string]*refusal{}}
}

// admit takes a slot for an action by user on id, or returns ErrBusy or
// ErrRateLimited. Expired entries are dropped first, so the maps hold
// only the last minute's actions.
func (l *limits) admit(user string, id entryID, now time.Time) error {
	return l.take(user, l.max, id, now)
}

// take is admit with the user's own key and bound: power and media
// actions share one endpoint's slot and gap but count per user apart
// (T9.9b review L1).
func (l *limits) take(user string, userMax int, id entryID, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, t := range l.lastAt {
		if now.Sub(t) >= l.gap && !l.inFlight[k] {
			delete(l.lastAt, k)
		}
	}
	for u, ts := range l.byUser {
		i := 0
		for i < len(ts) && now.Sub(ts[i]) >= userWindow {
			i++
		}
		if i == len(ts) {
			delete(l.byUser, u)
		} else {
			l.byUser[u] = ts[i:]
		}
	}
	switch {
	case len(l.byUser[user]) >= userMax:
		return ErrRateLimited
	case l.inFlight[id]:
		return ErrBusy
	}
	if t, ok := l.lastAt[id]; ok && now.Sub(t) < l.gap {
		return ErrRateLimited
	}
	l.inFlight[id], l.lastAt[id] = true, now
	l.byUser[user] = append(l.byUser[user], now)
	return nil
}

// done frees id's slot. The gap runs from when the action started, unless
// the action surely never posted, so a refused one cannot hold others off.
func (l *limits) done(id entryID, posted bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.inFlight, id)
	if !posted {
		delete(l.lastAt, id)
	}
}

// pass reports whether a refusal event for key is written now: one per
// key and refusalWindow. held is the number held back since the key's last
// event, kept for up to ten windows.
func (l *limits) pass(key string, now time.Time) (ok bool, held int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, r := range l.refusals {
		if age := now.Sub(r.at); age >= 10*refusalWindow || (age >= refusalWindow && r.suppressed == 0) {
			delete(l.refusals, k)
		}
	}
	if _, ok := l.refusals[key]; !ok && len(l.refusals) >= maxRefusalKeys {
		key = "\x00overflow"
	}
	r := l.refusals[key]
	if r != nil && now.Sub(r.at) < refusalWindow {
		r.suppressed++
		return false, 0
	}
	if r != nil {
		held = r.suppressed
	}
	l.refusals[key] = &refusal{at: now}
	return true, held
}

// validID reports whether s can be a host or endpoint ID worth recording:
// IDs are UUIDs, so ASCII letters, digits, dots, underscores and hyphens
// only, which keeps bidi and control characters out of the audit log.
func validID(s string) bool { return len(s) <= maxID && systemID.MatchString(s) }

// Power sends ComputerSystem.Reset with resetType to the System system of
// a BMC endpoint, as actorID (T5.1 item 12, T50). It checks power through
// rbac.Authorize, the values, and the rate limits, then resets over the
// actor's own pinned client and credential, which check connect, the seal
// and the pin (T14, G7), after a fresh AllowableValues read. On success
// the collector polls the endpoint again 15 s and 60 s later. Every
// attempt is audited as redfish.power (G4, T18); refusals before the BMC
// at most once per user, workspace and reason a minute, with the count
// held back. The profile is the host's own, never named by the caller.
func (s *Service) Power(ctx context.Context, actorID, workspaceID, hostID, endpointID, system, resetType string) error {
	ev := audit.Event{UserID: actorID, WorkspaceID: workspaceID, Target: "endpoint:", Action: ActionPower,
		Result: "failure", Details: map[string]any{}}
	if validID(endpointID) {
		ev.Target += endpointID
	}
	if validID(hostID) {
		ev.Details["host"] = hostID
	}
	if ValidSystemID(system) && ValidResetType(resetType) {
		ev.Details["system"], ev.Details["reset_type"] = system, resetType
	}
	if err := rbac.CheckHost(ctx, s.authz, actorID, rbac.PermPower, workspaceID, hostID); err != nil {
		switch {
		case errors.Is(err, rbac.ErrNotVisible):
			// A host the member may not see answers as a missing one (T10.1b2b).
			return s.refuse(ctx, ev, "not_found", ErrNotFound)
		case errors.Is(err, rbac.ErrForbidden):
			return s.refuse(ctx, ev, "forbidden", err)
		case errors.Is(err, rbac.ErrNotMember):
			// Membership unverified: the workspace is only a detail.
			ev.WorkspaceID = ""
			if validID(workspaceID) {
				ev.Details["requested_workspace"] = workspaceID
			}
			return s.refuse(ctx, ev, "not_member", err)
		}
		return s.record(ctx, ev, "error", err)
	}
	if !validID(hostID) || !validID(endpointID) {
		return s.refuse(ctx, ev, "not_found", ErrNotFound)
	}
	if err := s.actionsOn(ctx, workspaceID, hostID); err != nil {
		return s.refuseActions(ctx, ev, err)
	}
	if _, ok := ev.Details["reset_type"]; !ok {
		return s.refuse(ctx, ev, "invalid", ErrInvalidPower)
	}
	id := entryID{ws: workspaceID, host: hostID, ep: endpointID}
	if s.c.authHeld(id) {
		// The host's credential already failed: a reset would send it
		// again and could lock the BMC account (T49).
		return s.refuse(ctx, ev, "auth_failed", ErrAuth)
	}
	if !s.begin() {
		return s.refuse(ctx, ev, "closing", ErrClosing)
	}
	defer s.wg.Done()
	if err := s.lim.admit(actorID, id, s.c.now()); err != nil {
		reason := "rate_limited"
		if errors.Is(err, ErrBusy) {
			reason = "busy"
		}
		return s.refuse(ctx, ev, reason, err)
	}
	profile, err := s.reset(ctx, actorID, id, system, resetType)
	if profile != "" {
		ev.Details["profile"] = profile
	}
	if err != nil {
		if errors.Is(err, ErrNotBMC) {
			err = ErrNotFound
		}
		if errors.Is(err, ErrAuth) {
			s.c.authFailed(id)
		}
		return s.record(ctx, ev, powerReason(err), err)
	}
	s.c.followUp(workspaceID, hostID, endpointID)
	ev.Result = "success"
	return s.record(ctx, ev, "", nil)
}

// reset runs the reader's Reset and frees id's slot, also on a panic,
// which it returns as an error so the attempt is still audited. The reset
// outlives a cancelled request, under its own bound: a POST cut short
// could leave the BMC acting while the user sees an error.
func (s *Service) reset(ctx context.Context, actorID string, id entryID, system, resetType string) (profile string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("the Redfish reader panicked")
		}
		s.lim.done(id, mayHavePosted(err))
	}()
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), powerTimeout)
	defer cancel()
	return s.c.reader.Reset(rctx, actorID, Target{WorkspaceID: id.ws, HostID: id.host, EndpointID: id.ep},
		system, resetType)
}

// mayHavePosted reports whether a reset that ended with err may have
// reached the BMC's reset action: refusals before the POST did not.
func mayHavePosted(err error) bool {
	for _, e := range []error{ErrNotAllowed, ErrPin, ErrNoProfile, ErrCredential, ErrNotBMC, ErrNotFound,
		vault.ErrSealed, rbac.ErrForbidden, rbac.ErrNotMember,
		// Virtual media refusals before the POST (T9.9b).
		ErrMediaNotOffered, ErrMediaInserted, ErrInvalidMedia, ErrNoImage, ErrMediaAddress, ErrMediaTooMany} {
		if errors.Is(err, e) {
			return false
		}
	}
	return true
}

// begin counts a power action in, unless the service is closing.
func (s *Service) begin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	s.wg.Add(1)
	return true
}

// Close refuses new power and virtual media actions and waits, until ctx ends, for those in
// flight and their audit events, so none outlives the database. It runs
// at shutdown before the collector stops.
func (s *Service) Close(ctx context.Context) error {
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("waiting for power actions: %w", ctx.Err())
	}
}

// CloseTimeout bounds Close: one reset or media action, a token
// revocation (bounded like an audit write) and the audit write.
const CloseTimeout = max(powerTimeout, mediaTimeout) + 2*auditTimeout + time.Second

// powerReason maps a reset error to the event's constant reason.
func powerReason(err error) string {
	switch {
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return "forbidden"
	case errors.Is(err, vault.ErrSealed):
		return "sealed"
	case errors.Is(err, ErrClosing):
		return "closing"
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrPin):
		return "pin_unconfirmed"
	case errors.Is(err, ErrNotAllowed):
		return "not_allowed"
	case errors.Is(err, ErrResetRefused), errors.Is(err, ErrBMC):
		return "refused"
	case errors.Is(err, ErrAuth):
		return "auth_failed"
	case errors.Is(err, ErrNoProfile), errors.Is(err, ErrCredential):
		return "no_profile"
	case errors.Is(err, ErrUnreachable), errors.Is(err, ErrTimeout), errors.Is(err, ErrInvalid):
		return "unreachable"
	}
	return "error"
}

// refuse records a refusal before the BMC through the gate and returns
// err.
func (s *Service) refuse(ctx context.Context, ev audit.Event, reason string, err error) error {
	ok, held := s.lim.pass(ev.Action+"\x00"+ev.UserID+"\x00"+ev.WorkspaceID+"\x00"+reason, s.c.now())
	if !ok {
		return err
	}
	if held > 0 {
		ev.Details["suppressed"] = held
	}
	return s.record(ctx, ev, reason, err)
}

// record writes ev with reason and returns err, or ErrNotAudited wrapping
// it when the write fails. The write outlives a cancelled request.
func (s *Service) record(ctx context.Context, ev audit.Event, reason string, err error) error {
	if reason != "" {
		ev.Details["reason"] = reason
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if aerr := s.c.audit.Append(actx, ev); aerr != nil {
		if err == nil {
			return fmt.Errorf("%w: %w", ErrNotAudited, aerr)
		}
		return fmt.Errorf("%w (%w: %w)", err, ErrNotAudited, aerr)
	}
	return err
}
