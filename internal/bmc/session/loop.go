package session

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/proxy"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Run checks the pool's sessions every 30 s until ctx ends: idle logout,
// maximum age, a changed credential, and KeepAlive.
func (p *Pool) Run(ctx context.Context) {
	t := time.NewTicker(p.t.check)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.sweep(ctx)
		}
	}
}

// sweep is one round of checks, at most parallel sessions at once.
func (p *Pool) sweep(ctx context.Context) {
	now := p.cfg.Now()
	p.mu.Lock()
	for k, b := range p.backoff {
		if !now.Before(b.until.Add(p.t.backoffMax)) {
			delete(p.backoff, k)
		}
	}
	all := make([]*entry, 0, len(p.live)+len(p.draining))
	for _, e := range p.live {
		all = append(all, e)
	}
	for e := range p.draining {
		all = append(all, e)
	}
	p.mu.Unlock()

	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for _, e := range all {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			p.check(ctx, e, now)
		}()
	}
	wg.Wait()
}

// check runs one session's checks.
func (p *Pool) check(ctx context.Context, e *entry, now time.Time) {
	p.mu.Lock()
	state := e.state
	if state == stateLive && now.Sub(e.started) >= p.t.maxAge {
		p.drainLocked(e)
		state = e.state
	}
	users := len(e.attached)
	idle := users == 0 && now.Sub(e.detachedAt) >= p.t.idle
	every := p.t.keepAlive
	if e.auth != nil && e.auth.KeepAliveEvery > 0 {
		every = min(max(e.auth.KeepAliveEvery, keepAliveMin), keepAliveMax)
	}
	due := users > 0 && now.Sub(e.lastUse) >= every && !e.kaRunning
	if due {
		e.kaRunning = true
	}
	p.mu.Unlock()

	switch {
	case state != stateLive && state != stateDraining:
		return
	case users == 0 && state == stateDraining:
		p.endUnused(ctx, e, "max_age")
		return
	case idle:
		p.endUnused(ctx, e, "idle")
		return
	}
	// The credential, or the host's profile, changed: log out (Question 3).
	rd := tlslegacy.Ready{EndpointID: e.key.endpointID, Driver: e.key.driver, Address: e.key.address, Port: e.key.port,
		Fingerprint: e.key.fingerprint}
	k, ok, err := p.resolve(ctx, e.key.workspaceID, e.key.hostID, rd)
	switch {
	case errors.Is(err, inventory.ErrNotFound):
		p.end(ctx, e, "endpoint", false)
		return
	case err != nil:
		p.cfg.Logger.Error("checking a BMC session", "bmc_session", e.id, "err", err)
	case !ok || k != e.key:
		p.end(ctx, e, "profile", true)
		return
	}
	// The switch for untried drivers was turned off, or is now for
	// another driver (T173).
	switch driver, on, err := p.cfg.Pins.ExperimentalLogin(ctx, e.key.workspaceID, e.key.hostID, e.key.endpointID); {
	case errors.Is(err, tlslegacy.ErrNotFound):
		p.end(ctx, e, "endpoint", false)
		return
	case err != nil:
		p.cfg.Logger.Error("checking a BMC session", "bmc_session", e.id, "err", err)
	case !on || driver != e.key.driver:
		p.end(ctx, e, "switched_off", true)
		return
	}
	if due {
		p.keepAlive(ctx, e)
	}
}

// keepAlive refreshes a session on the BMC.
func (p *Pool) keepAlive(ctx context.Context, e *entry) {
	p.mu.Lock()
	auth, sc := e.auth, e.sc
	p.mu.Unlock()
	kctx, cancel := context.WithTimeout(ctx, p.t.call)
	err := safe(func() error { return e.drv.KeepAlive(kctx, sc, e.target, auth) })
	cancel()
	p.mu.Lock()
	e.kaRunning = false
	if err == nil {
		e.kaFails = 0
		e.lastUse = p.cfg.Now()
	} else {
		e.kaFails++
	}
	fails := e.kaFails
	p.mu.Unlock()
	switch {
	case err == nil:
	case errors.Is(err, drivers.ErrSessionGone):
		p.dropped(ctx, e, sign{path: "keepalive"})
	case endReason(err) != "":
		p.end(ctx, e, endReason(err), false)
	case fails >= maxKeepAliveFails:
		p.end(ctx, e, "keepalive_failed", true)
	}
}

// endReason is the end reason of a refusal that means the session may no
// longer be used, or reach its BMC: the seal, the pin, the endpoint, or
// (for a user's request) a lost permission. It is "" for other errors.
func endReason(err error) string {
	switch {
	case errors.Is(err, vault.ErrSealed):
		return "sealed"
	case errors.Is(err, tlslegacy.ErrPinRevoked), errors.Is(err, tlslegacy.ErrPinUnconfirmed),
		errors.Is(err, tlslegacy.ErrPinMismatch), errors.Is(err, tlslegacy.ErrPinChanged),
		errors.Is(err, tlslegacy.ErrUnpinned):
		return "pin"
	case errors.Is(err, tlslegacy.ErrEndpointChanged), errors.Is(err, tlslegacy.ErrNotFound):
		return "endpoint"
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return "forbidden"
	}
	return ""
}

// endUnused ends a session for reason only if no user attached to it
// since the check decided to.
func (p *Pool) endUnused(ctx context.Context, e *entry, reason string) {
	p.endIf(ctx, e, reason, true, func() bool { return len(e.attached) == 0 })
}

// end ends a session once: its relays close, and it is logged out when
// logout is set. A session whose pin, endpoint or seal changed is never
// logged out: its cookie must not go to an unverified device (G7, G9).
func (p *Pool) end(ctx context.Context, e *entry, reason string, logout bool) {
	p.endIf(ctx, e, reason, logout, nil)
}

// endIf is end, checking cond (if set) under the pool's lock first.
func (p *Pool) endIf(ctx context.Context, e *entry, reason string, logout bool, cond func() bool) {
	p.mu.Lock()
	if e.state == stateEnded || (cond != nil && !cond()) {
		p.mu.Unlock()
		return
	}
	wasLive := e.state == stateLive || e.state == stateDraining
	e.state, e.endedReason = stateEnded, reason
	if p.live[e.key] == e {
		delete(p.live, e.key)
	}
	delete(p.draining, e)
	auth, sc, attaches, started, why := e.auth, e.sc, e.attaches, e.started, e.sign
	p.mu.Unlock()
	e.cancel()
	if !wasLive {
		return
	}
	result := "skipped"
	if logout && auth != nil {
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.t.call)
		err := safe(func() error { return e.drv.Logout(lctx, sc, e.target, auth) })
		cancel()
		switch {
		case err == nil:
			result = "success"
		case endReason(err) != "":
			// Refused before anything was sent.
			reason = endReason(err)
		default:
			result = "failure"
		}
	}
	e.forget()
	ev := p.event("", e.key, "success")
	ev.Details["phase"] = "end"
	ev.Details["bmc_session"] = e.id
	ev.Details["reason"] = reason
	ev.Details["logout"] = result
	if why.path != "" {
		ev.Details["path"], ev.Details["status"] = why.path, why.status
	}
	ev.Details["attaches"] = attaches
	ev.Details["duration_ms"] = p.cfg.Now().Sub(started).Milliseconds()
	p.append(ctx, ev)
}

// Close logs out every session, at shutdown, within the shutdown budget,
// and takes no new users. The proxy calls it after ending its sessions.
func (p *Pool) Close(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.t.shutdown)
	defer cancel()
	p.mu.Lock()
	p.closed = true
	all := make([]*entry, 0, len(p.live)+len(p.draining))
	for _, e := range p.live {
		if e.state != stateLoggingIn {
			all = append(all, e)
		}
	}
	for e := range p.draining {
		all = append(all, e)
	}
	p.mu.Unlock()
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for _, e := range all {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			p.end(ctx, e, "shutdown", true)
		}()
	}
	wg.Wait()
	// Logins in flight log out themselves once they see the pool closed;
	// wait for them within the budget.
	done := make(chan struct{})
	go func() {
		p.loggingIn.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		p.cfg.Logger.Error("BMC logins still running at shutdown")
	}
	if d, ok := p.cfg.Direct.(interface{ Close(ctx context.Context) }); ok {
		d.Close(ctx)
	}
}

// event is a bmc.session event. It never holds a credential, a BMC
// cookie, a driver header, a URL or content.
func (p *Pool) event(userID string, k key, result string) audit.Event {
	return audit.Event{UserID: userID, WorkspaceID: k.workspaceID, Target: "endpoint:" + k.endpointID,
		Action: ActionSession, Result: result, Details: map[string]any{
			"host": k.hostID, "endpoint": k.endpointID, "address": k.address, "port": k.port,
			"fingerprint": k.fingerprint, "profile": k.profileID}}
}

// auditLogin writes a login attempt: reason "" is a success. Every attempt
// that used the credential or reached the BMC is written; only refusals
// that never did (backoff, limit) are limited to one per key and reason
// per minute.
func (p *Pool) auditLogin(ctx context.Context, s proxy.Session, k key, id, reason string, det *drivers.Detection) {
	result := "success"
	if gatedReasons[reason] {
		result = "failure"
		pass, suppressed := p.gate.pass(k, reason)
		if !pass {
			return
		}
		ev := p.loginEvent(s, k, id, result, det)
		ev.Details["reason"] = reason
		if suppressed > 0 {
			ev.Details["suppressed"] = suppressed
		}
		p.append(ctx, ev)
		return
	}
	ev := p.loginEvent(s, k, id, result, det)
	if reason != "" {
		ev.Result = "failure"
		ev.Details["reason"] = reason
	}
	p.append(ctx, ev)
}

// gatedReasons are login refusals that never used the credential or
// reached the BMC with it: limited to one event per key and minute.
var gatedReasons = map[string]bool{"backoff": true, "limit": true, "driver_mismatch": true, "detect_failed": true}

func (p *Pool) loginEvent(s proxy.Session, k key, id, result string, det *drivers.Detection) audit.Event {
	ev := p.event(s.UserID, k, result)
	ev.Details["phase"] = "start"
	ev.Details["driver"] = s.Ready.Driver
	if det != nil && det.Match {
		// From the BMC (X4): Clean bounded them to printable ASCII.
		ev.Details["model"] = det.Model
		ev.Details["firmware"] = det.Firmware
	}
	ev.Details["proxy_session"] = s.ID
	if id != "" {
		ev.Details["bmc_session"] = id
	}
	return ev
}

// append writes an event with a context that outlives the request.
func (p *Pool) append(ctx context.Context, ev audit.Event) {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := p.cfg.Audit.Append(actx, ev); err != nil {
		p.cfg.Logger.Error("writing BMC session event", "reason", ev.Details["reason"], "err", err)
	}
}

// gate lets one event per key and reason and window through, and counts
// the rest. It is bounded: when full, expired keys are dropped, and
// further keys are let through.
type gate struct {
	window time.Duration
	max    int
	now    func() time.Time

	mu      sync.Mutex
	entries map[gateKey]*gateEntry
}

type gateKey struct {
	k      key
	reason string
}

type gateEntry struct {
	start      time.Time
	suppressed int
}

func newGate(window time.Duration, maxKeys int, now func() time.Time) *gate {
	return &gate{window: window, max: maxKeys, now: now, entries: map[gateKey]*gateEntry{}}
}

func (g *gate) pass(k key, reason string) (bool, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	gk := gateKey{k, reason}
	e, ok := g.entries[gk]
	if !ok {
		if len(g.entries) >= g.max {
			for old, v := range g.entries {
				if !now.Before(v.start.Add(g.window)) {
					delete(g.entries, old)
				}
			}
		}
		if len(g.entries) < g.max {
			g.entries[gk] = &gateEntry{start: now}
		}
		return true, 0
	}
	if now.Before(e.start.Add(g.window)) {
		e.suppressed++
		return false, 0
	}
	n := e.suppressed
	e.start, e.suppressed = now, 0
	return true, n
}

var _ proxy.Upstreams = (*Pool)(nil)
