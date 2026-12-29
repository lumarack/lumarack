package redfish

import (
	"cmp"
	"errors"
	"slices"
	"time"
)

// State is an endpoint's collection state (T5.1 item 9).
type State string

// States.
const (
	StateUnknown        State = "unknown"
	StateOK             State = "ok"
	StatePinUnconfirmed State = "pin_unconfirmed"
	StatePinChanged     State = "pin_changed"
	StateNoProfile      State = "no_profile"
	StateAuthFailed     State = "auth_failed"
	StateNoRedfish      State = "no_redfish"
	StateUnreachable    State = "unreachable"
	StateTimeout        State = "timeout"
	StateInvalid        State = "invalid"
	StateError          State = "error"
)

// polled reports whether s is a poll's outcome; the other states keep an
// endpoint from being polled at all.
func (s State) polled() bool {
	switch s {
	case StateUnknown, StatePinUnconfirmed, StatePinChanged, StateNoProfile:
		return false
	}
	return true
}

// ErrNotFound is returned when the workspace has no such BMC endpoint in the cache.
var ErrNotFound = errors.New("no Redfish status for this endpoint")

// staleSlack is added to twice the interval before a snapshot is stale.
const staleSlack = time.Minute

// entryID names an endpoint; the workspace is part of every lookup (T12).
type entryID struct{ ws, host, ep string }

// key is what an entry was polled for (T5.1 item 7). Any change starts a
// fresh entry.
type key struct {
	id          entryID
	address     string
	port        int
	fingerprint string
	profile     string
	// username and secretAt are the profile's, so a fixed username or a
	// new secret ends an auth_failed hold. No secret is kept.
	username string
	secretAt time.Time
}

// entry is one endpoint's cache entry. It never holds a credential,
// header, URL, raw body or BMC error text (T5.1 item 9).
type entry struct {
	key   key
	state State
	// audited is the last state written to the audit log; it outlives a
	// key change.
	audited     State
	snap        *Snapshot
	collectedAt time.Time
	attempt     time.Time
	next        time.Time
	failures    int
	// extra are follow-up polls a power action asked for, due on top of
	// next; a new key starts without them.
	extra []time.Time
}

// due returns when the entry's next poll is due: its schedule, or an
// earlier follow-up. An auth_failed or no_redfish hold ignores follow-ups,
// also those queued before a follow-up poll ended in it (T49).
func (e *entry) due() time.Time {
	d := e.next
	if e.state == StateAuthFailed || e.state == StateNoRedfish {
		return d
	}
	for _, t := range e.extra {
		if t.Before(d) {
			d = t
		}
	}
	return d
}

// pollable reports whether the entry is due for polls at all.
func (e *entry) pollable() bool {
	return e.key.fingerprint != "" && e.key.profile != "" && (e.state.polled() || e.state == StateUnknown)
}

// Status is an endpoint's cached collection status. Snapshot is the last
// good one, or nil; it is a copy.
type Status struct {
	HostID, EndpointID string
	State              State
	Snapshot           *Snapshot
	// CollectedAt is the snapshot's time; LastAttempt and NextDue are
	// zero when unknown.
	CollectedAt, LastAttempt, NextDue time.Time
	// Stale: the snapshot is older than twice the interval plus a minute.
	Stale bool
	// ActionsOff: the reader has power, but power actions and virtual media
	// are off for the host (T219).
	ActionsOff bool
}

// Row is an endpoint's compact cached status for the fleet table (T5.1
// item 13): power and health are the worst over its snapshot, Unknown
// without one.
type Row struct {
	HostID, EndpointID string
	State              State
	Power, Health      string
	Alerts             int
	// CollectedAt is zero without a snapshot.
	CollectedAt time.Time
	Stale       bool
}

// rows returns the compact status of every BMC endpoint of the workspace,
// by host and endpoint. It copies no snapshot, so a list costs little
// under mu. Service.Statuses checks view.
func (c *Collector) rows(workspaceID string) []Row {
	now := c.now()
	c.mu.Lock()
	out := []Row{}
	for id, e := range c.entries {
		if id.ws != workspaceID {
			continue
		}
		r := Row{HostID: id.host, EndpointID: id.ep, State: e.state}
		if e.snap != nil {
			r.Power, r.Health, r.Alerts = e.snap.Summary()
			r.CollectedAt, r.Stale = e.collectedAt, c.stale(e, now)
		}
		out = append(out, r)
	}
	c.mu.Unlock()
	slices.SortFunc(out, func(a, b Row) int {
		return cmp.Or(cmp.Compare(a.HostID, b.HostID), cmp.Compare(a.EndpointID, b.EndpointID))
	})
	return out
}

// lookup returns one endpoint's cached status; another workspace's or
// host's endpoint is ErrNotFound (G3, T12). Service.Status checks view.
func (c *Collector) lookup(workspaceID, hostID, endpointID string) (Status, error) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[entryID{ws: workspaceID, host: hostID, ep: endpointID}]
	if e == nil {
		return Status{}, ErrNotFound
	}
	return c.status(e, now), nil
}

// status copies e. The caller holds mu.
func (c *Collector) status(e *entry, now time.Time) Status {
	st := Status{HostID: e.key.id.host, EndpointID: e.key.id.ep, State: e.state, Snapshot: clone(e.snap),
		CollectedAt: e.collectedAt, LastAttempt: e.attempt, NextDue: e.next}
	if e.snap != nil {
		st.Stale = c.stale(e, now)
	}
	return st
}

// stale reports whether e's snapshot is older than twice the interval plus
// a minute. The caller holds mu.
func (c *Collector) stale(e *entry, now time.Time) bool {
	return now.Sub(e.collectedAt) > 2*c.interval+staleSlack
}

// clone deep-copies s, so no reader shares the cache's memory.
func clone(s *Snapshot) *Snapshot {
	if s == nil {
		return nil
	}
	out := &Snapshot{Systems: make([]System, len(s.Systems)), Chassis: make([]Chassis, len(s.Chassis)),
		Dropped: s.Dropped, Skipped: s.Skipped}
	for i, x := range s.Systems {
		x.Conditions = slices.Clone(x.Conditions)
		x.ResetTypes = slices.Clone(x.ResetTypes)
		out.Systems[i] = x
	}
	for i, x := range s.Chassis {
		x.Conditions = slices.Clone(x.Conditions)
		x.Temperatures = readings(x.Temperatures)
		x.Fans = readings(x.Fans)
		out.Chassis[i] = x
	}
	return out
}

func readings(rs []Reading) []Reading {
	if rs == nil {
		return nil
	}
	out := make([]Reading, len(rs))
	for i, r := range rs {
		if r.Value != nil {
			v := *r.Value
			r.Value = &v
		}
		out[i] = r
	}
	return out
}
