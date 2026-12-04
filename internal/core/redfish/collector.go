package redfish

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Interval bounds (T5.1 item 8). An interval of 0 turns the collector off.
const (
	DefaultInterval = 5 * time.Minute
	MinInterval     = time.Minute
	MaxInterval     = 24 * time.Hour
)

// Scheduling bounds (T5.1 item 8).
const (
	// refreshEvery is how often the polled set is read again.
	refreshEvery = 30 * time.Second
	// maxConcurrent bounds the polls in flight across all endpoints.
	maxConcurrent = 16
	// firstSpread bounds the random offset of each endpoint's first poll.
	firstSpread = time.Minute
	// backoffCap caps the wait after failures, and is the wait after
	// auth_failed, unless the interval is longer.
	backoffCap = time.Hour
	// noRedfishWait is the wait after no_redfish.
	noRedfishWait = 6 * time.Hour
	// tick is how often Run looks for due polls.
	tick = time.Second
	// readTimeout bounds one read of the polled set.
	readTimeout = 20 * time.Second
	// minForcedGap spaces re-reads that a poll asks for.
	minForcedGap = 5 * time.Second
	// auditTimeout bounds one audit write, which outlives a shutdown.
	auditTimeout = 5 * time.Second
)

// followUps are the delays of the extra polls after a power action (T5.1
// item 14), outside the endpoint's schedule.
var followUps = [...]time.Duration{15 * time.Second, 60 * time.Second}

// ValidInterval reports whether d is 0 (off) or within [MinInterval,
// MaxInterval].
func ValidInterval(d time.Duration) bool {
	return d == 0 || (d >= MinInterval && d <= MaxInterval)
}

// Endpoints lists BMC endpoints and resolves a host's settings.
// *inventory.Service implements it.
type Endpoints interface {
	BMCEndpoints(ctx context.Context) ([]inventory.BMCEndpoint, error)
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
}

// Profiles reads a credential profile's metadata, never its secret.
// *credential.Service implements it.
type Profiles interface {
	Profile(ctx context.Context, workspaceID, profileID string) (credential.Profile, error)
}

// VaultStatus reports whether the vault is unsealed. *vault.Service
// implements it.
type VaultStatus interface {
	Status(ctx context.Context) (vault.Status, error)
}

// Auditor appends audit events. *audit.Log implements it.
type Auditor interface {
	Append(ctx context.Context, e audit.Event) error
}

// Config configures a Collector.
type Config struct {
	// Interval between polls of one endpoint; 0 turns the collector off.
	Interval  time.Duration
	Reader    Reader
	Pins      PinReader
	Endpoints Endpoints
	Profiles  Profiles
	Vault     VaultStatus
	Audit     Auditor
	Logger    *slog.Logger
	// Rand returns a uniform value in [0, n) for first-poll offsets and
	// jitter; nil means crypto/rand. Tests only.
	Rand func(n int64) int64
}

// ErrInterval refuses an interval outside ValidInterval.
var ErrInterval = errors.New("the Redfish interval must be 0 or between 1m and 24h")

// Collector polls every pinned BMC endpoint with a resolved BMC profile
// through Redfish, with no user present (T49), and keeps the results in
// an in-memory cache (T5.1 Decision 5). Run drives it; the cache is read
// through Statuses and Status, which filter on the workspace.
type Collector struct {
	interval time.Duration
	reader   Reader
	pins     PinReader
	eps      Endpoints
	profiles Profiles
	vault    VaultStatus
	audit    Auditor
	log      *slog.Logger
	// now and rnd are the clock and crypto/rand; tests replace them.
	now func() time.Time
	rnd func(n int64) int64

	sem     chan struct{}
	wg      sync.WaitGroup
	running atomic.Bool

	// Owned by the goroutine running step.
	sealed      bool
	unsealedAt  time.Time
	lastRefresh time.Time

	mu      sync.Mutex
	entries map[entryID]*entry
	// busy marks endpoints with a poll in flight, across key changes, so
	// polls of one endpoint never overlap.
	busy map[entryID]bool
	// refresh asks step to read the polled set again now.
	refresh bool
}

// New returns a Collector.
func New(c Config) (*Collector, error) {
	if !ValidInterval(c.Interval) {
		return nil, ErrInterval
	}
	log := c.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	rnd := c.Rand
	if rnd == nil {
		rnd = cryptoRand
	}
	return &Collector{interval: c.Interval, reader: c.Reader, pins: c.Pins, eps: c.Endpoints, profiles: c.Profiles,
		vault: c.Vault, audit: c.Audit, log: log, now: time.Now, rnd: rnd,
		sem: make(chan struct{}, maxConcurrent), sealed: true,
		entries: map[entryID]*entry{}, busy: map[entryID]bool{}}, nil
}

// cryptoRand returns a uniform value in [0, n) from crypto/rand (AGENTS.md
// bans math/rand).
func cryptoRand(n int64) int64 {
	if n <= 0 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		return n / 2
	}
	return v.Int64()
}

// Interval returns the configured interval.
func (c *Collector) Interval() time.Duration { return c.interval }

// Run polls until ctx ends, then waits for the polls in flight, so it
// returns before the database may close. With an interval of 0 it returns
// at once. Run may be called once.
func (c *Collector) Run(ctx context.Context) {
	if c.interval == 0 {
		return
	}
	if !c.running.CompareAndSwap(false, true) {
		panic("redfish: Collector.Run called twice")
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	defer c.wg.Wait()
	for {
		c.step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// step clears the cache while sealed, reads the polled set when due, and
// starts the due polls.
func (c *Collector) step(ctx context.Context) {
	now := c.now()
	st, err := c.vault.Status(ctx)
	if err != nil {
		// Unknown: no poll starts, but the cache and every hold stay, so
		// a database error never resets an auth_failed hold (T49).
		c.log.Warn("redfish: reading vault status", "err", err)
		return
	}
	if st.State != vault.StateUnsealed {
		// Sealed: no poll starts, and nothing read before stays (G9).
		if !c.sealed {
			c.sealed = true
			c.mu.Lock()
			c.entries = map[entryID]*entry{}
			c.mu.Unlock()
		}
		return
	}
	if c.sealed {
		c.sealed, c.unsealedAt, c.lastRefresh = false, now, time.Time{}
	}
	c.mu.Lock()
	force := c.refresh
	c.refresh = false
	c.mu.Unlock()
	since := now.Sub(c.lastRefresh)
	if c.lastRefresh.IsZero() || since >= refreshEvery || (force && since >= minForcedGap) {
		rctx, cancel := context.WithTimeout(ctx, readTimeout)
		if c.readSet(rctx, now) {
			c.lastRefresh = now
		}
		cancel()
	} else if force {
		// Too soon: keep the request for a later tick.
		c.mu.Lock()
		c.refresh = true
		c.mu.Unlock()
	}
	c.dispatch(ctx, now)
}

// observed is one endpoint as the polled set reads it: its key, or the
// state that keeps it from being polled.
type observed struct {
	id    entryID
	key   key
	state State // StateUnknown when pollable
}

// readSet reads the polled set (T5.1 item 7) and updates the cache: a new
// or changed key starts a fresh entry with no snapshot; an endpoint gone
// from the inventory is dropped. It reports whether the list was read.
func (c *Collector) readSet(ctx context.Context, now time.Time) bool {
	list, err := c.eps.BMCEndpoints(ctx)
	if err != nil {
		c.log.Warn("redfish: listing BMC endpoints", "err", err)
		return false
	}
	if len(list) >= inventory.MaxBMCEndpoints {
		c.log.Warn("redfish: the polled set is at its limit; endpoints beyond it are not polled",
			"limit", inventory.MaxBMCEndpoints)
	}
	seen := make(map[entryID]bool, len(list))
	for _, e := range list {
		seen[entryID{ws: e.WorkspaceID, host: e.HostID, ep: e.EndpointID}] = true
	}
	var obs []observed
	for i, e := range list {
		if ctx.Err() != nil {
			// Out of time: one line, not one per endpoint. The rest keep
			// their entries until the next read.
			c.log.Warn("redfish: reading the polled set timed out", "read", i, "endpoints", len(list))
			break
		}
		o, ok := c.observe(ctx, e)
		if !ok {
			// A read error: keep the entry as it is until the next read.
			continue
		}
		obs = append(obs, o)
	}
	var events []audit.Event
	c.mu.Lock()
	for id := range c.entries {
		if !seen[id] {
			delete(c.entries, id)
		}
	}
	for _, o := range obs {
		e := c.entries[o.id]
		if e == nil || e.key != o.key {
			// A changed key never inherits a snapshot, schedule or
			// backoff (T5.1 Decision 1): it may be another device. Only
			// the last audited state carries over, so a change is
			// audited once.
			n := &entry{key: o.key, state: StateUnknown, audited: StateUnknown}
			if e != nil {
				n.audited = e.audited
			}
			e = n
			c.entries[o.id] = e
			if o.state == StateUnknown {
				start := now
				if start.Before(c.unsealedAt) {
					start = c.unsealedAt
				}
				e.next = start.Add(time.Duration(c.rnd(int64(min(c.interval, firstSpread)))))
			}
		}
		if o.state != StateUnknown {
			if ev, ok := c.setState(o.id, e, o.state); ok {
				events = append(events, ev)
			}
		}
	}
	c.mu.Unlock()
	c.write(ctx, events)
	return true
}

// observe resolves one endpoint's pin and BMC profile. ok is false when a
// read failed for a reason other than the endpoint's own state.
func (c *Collector) observe(ctx context.Context, e inventory.BMCEndpoint) (observed, bool) {
	o := observed{id: entryID{ws: e.WorkspaceID, host: e.HostID, ep: e.EndpointID}, state: StateUnknown}
	o.key = key{id: o.id, address: e.Address, port: e.Port}
	fp, err := c.pins.PinState(ctx, e.WorkspaceID, e.HostID, e.EndpointID)
	switch {
	case errors.Is(err, ErrPinUnconfirmed):
		o.state = StatePinUnconfirmed
		return o, true
	case errors.Is(err, ErrPinChanged):
		o.state = StatePinChanged
		return o, true
	case err != nil:
		c.log.Warn("redfish: reading pin", "workspace", e.WorkspaceID, "host", e.HostID, "endpoint", e.EndpointID,
			"err", err)
		return o, false
	}
	o.key.fingerprint = fp
	_, res, err := c.eps.HostSettings(ctx, e.WorkspaceID, e.HostID)
	if err != nil {
		c.log.Warn("redfish: reading host settings", "workspace", e.WorkspaceID, "host", e.HostID, "err", err)
		return o, false
	}
	if res.BMCCredentialProfile.Value == nil {
		o.state = StateNoProfile
		return o, true
	}
	p, err := c.profiles.Profile(ctx, e.WorkspaceID, *res.BMCCredentialProfile.Value)
	switch {
	case errors.Is(err, credential.ErrNotFound):
		o.state = StateNoProfile
		return o, true
	case err != nil:
		c.log.Warn("redfish: reading profile", "workspace", e.WorkspaceID, "host", e.HostID, "err", err)
		return o, false
	}
	o.key.profile, o.key.username = p.ID, p.Username
	o.key.secretAt = p.CreatedAt
	if p.RotatedAt != nil {
		o.key.secretAt = *p.RotatedAt
	}
	return o, true
}

// dispatch starts the due polls, at most maxConcurrent in flight and one
// per endpoint.
func (c *Collector) dispatch(ctx context.Context, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, e := range c.entries {
		if !e.pollable() || c.busy[id] || now.Before(e.due()) {
			continue
		}
		select {
		case c.sem <- struct{}{}:
		default:
			return
		}
		e.extra = slices.DeleteFunc(e.extra, func(t time.Time) bool { return !now.Before(t) })
		c.busy[id] = true
		c.wg.Add(1)
		go c.poll(ctx, id, e.key)
	}
}

// poll collects one endpoint and records the outcome if its key is still
// current.
func (c *Collector) poll(ctx context.Context, id entryID, k key) {
	defer c.wg.Done()
	defer func() { <-c.sem }()
	defer func() {
		c.mu.Lock()
		delete(c.busy, id)
		c.mu.Unlock()
	}()
	snap, err := c.reader.Collect(ctx, Target{WorkspaceID: id.ws, HostID: id.host, EndpointID: id.ep,
		Fingerprint: k.fingerprint, ProfileID: k.profile})
	now := c.now()
	c.log.Debug("redfish: polled", "workspace", id.ws, "host", id.host, "endpoint", id.ep, "state", stateOf(err))
	if errors.Is(err, context.Canceled) || errors.Is(err, vault.ErrSealed) {
		// Shutdown or seal: no outcome to record; step clears the cache.
		return
	}
	var events []audit.Event
	c.mu.Lock()
	e := c.entries[id]
	if e == nil || e.key != k {
		// The endpoint changed or left while polled: its result may
		// describe another device.
		c.mu.Unlock()
		return
	}
	e.attempt = now
	if errors.Is(err, ErrPin) || errors.Is(err, ErrNoProfile) || errors.Is(err, ErrNotBMC) {
		// The key no longer holds: drop what was read and read the set
		// again; the next read settles the state. A hold or backoff
		// stays, so a key that turns out unchanged is not polled sooner.
		e.snap, e.collectedAt = nil, time.Time{}
		wait := c.interval
		if e.state != StateOK && e.state.polled() {
			wait = c.wait(e.state, e.failures)
		}
		e.next = now.Add(c.jitter(wait))
		c.refresh = true
		c.mu.Unlock()
		return
	}
	s := stateOf(err)
	if s == StateOK {
		e.snap, e.collectedAt, e.failures = clone(&snap), now, 0
		e.next = now.Add(c.jitter(c.interval))
	} else {
		e.failures++
		e.next = now.Add(c.jitter(c.wait(s, e.failures)))
	}
	if ev, ok := c.setState(id, e, s); ok {
		events = append(events, ev)
	}
	c.mu.Unlock()
	c.write(ctx, events)
}

// followUp asks for extra polls of an endpoint 15 s and 60 s after a power
// action (T5.1 item 14), replacing any still queued, so an endpoint never
// holds more than two. An endpoint held after auth_failed or no_redfish
// keeps its wait: a power action never brings a lockout-prone poll forward
// (T49). The cache must hold the endpoint under the same workspace.
func (c *Collector) followUp(workspaceID, hostID, endpointID string) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[entryID{ws: workspaceID, host: hostID, ep: endpointID}]
	if e == nil || !e.pollable() || e.state == StateAuthFailed || e.state == StateNoRedfish {
		return
	}
	e.extra = e.extra[:0]
	for _, d := range followUps {
		e.extra = append(e.extra, now.Add(d))
	}
}

// authHeld reports whether the endpoint is held after auth_failed: its
// host's credential failed and the key has not changed since, so a power
// action must not send it again (T49).
func (c *Collector) authHeld(id entryID) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[id]
	return e != nil && e.state == StateAuthFailed
}

// authFailed records that a power action's reset met auth_failed: the
// endpoint is held for an hour, as after a poll, until its key changes.
// An endpoint the cache does not poll is left alone.
func (c *Collector) authFailed(id entryID) {
	now := c.now()
	var events []audit.Event
	c.mu.Lock()
	e := c.entries[id]
	if e != nil && e.pollable() && e.state != StateAuthFailed {
		e.failures++
		e.next = now.Add(c.jitter(c.wait(StateAuthFailed, e.failures)))
		e.extra = nil
		if ev, ok := c.setState(id, e, StateAuthFailed); ok {
			events = append(events, ev)
		}
	}
	c.mu.Unlock()
	c.write(context.Background(), events)
}

// wait is the backoff after the n-th failure in a row (T5.1 item 8):
// interval × 2ⁿ capped at an hour, an hour at once for auth_failed so a
// wrong password cannot lock the BMC account, and 6 h for no_redfish.
// No wait is shorter than the interval.
func (c *Collector) wait(s State, n int) time.Duration {
	limit := max(backoffCap, c.interval)
	switch s {
	case StateAuthFailed:
		return limit
	case StateNoRedfish:
		return max(noRedfishWait, c.interval)
	}
	d := c.interval
	for range n {
		if d >= limit {
			break
		}
		d *= 2
	}
	return min(d, limit)
}

// jitter returns d ± 10 %, from crypto/rand.
func (c *Collector) jitter(d time.Duration) time.Duration {
	spread := int64(d / 5)
	return d - d/10 + time.Duration(c.rnd(spread+1))
}

// stateOf maps a Collect error to a state.
func stateOf(err error) State {
	switch {
	case err == nil:
		return StateOK
	case errors.Is(err, ErrAuth):
		return StateAuthFailed
	case errors.Is(err, ErrNoRedfish):
		return StateNoRedfish
	case errors.Is(err, ErrUnreachable):
		return StateUnreachable
	case errors.Is(err, ErrTimeout):
		return StateTimeout
	case errors.Is(err, ErrInvalid):
		return StateInvalid
	}
	return StateError
}

// setState sets e's state and returns the redfish.collect event for a
// change (T5.1 Decision 7). A state outside a poll's reach drops the
// snapshot. The caller holds mu.
func (c *Collector) setState(id entryID, e *entry, s State) (audit.Event, bool) {
	if s != StateOK && !s.polled() {
		e.snap, e.collectedAt, e.next = nil, time.Time{}, time.Time{}
	}
	e.state = s
	if e.audited == s {
		return audit.Event{}, false
	}
	old := e.audited
	e.audited = s
	result := "failure"
	if s == StateOK {
		result = "success"
	}
	// No credential, URL or BMC text: IDs and constant states only.
	return audit.Event{WorkspaceID: id.ws, Target: "endpoint:" + id.ep, Action: "redfish.collect", Result: result,
		Details: map[string]any{"host": id.host, "from": string(old), "to": string(s), "profile": e.key.profile}}, true
}

// write appends events, logging a failure: the collector acts for no user
// and has nothing to refuse.
func (c *Collector) write(ctx context.Context, events []audit.Event) {
	if len(events) == 0 {
		return
	}
	// A transition seen as shutdown begins is still recorded; Run waits
	// for the polls before the database closes.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	for _, ev := range events {
		if err := c.audit.Append(ctx, ev); err != nil {
			c.log.Error("redfish: writing audit event", "action", ev.Action, "err", err)
		}
	}
}
