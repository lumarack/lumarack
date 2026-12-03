package proxy

import (
	"context"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// auditTimeout bounds one audit write; events are written with a context
// that outlives the request.
const auditTimeout = 5 * time.Second

func detach(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
}

// event is a bmc.proxy event on an endpoint. It never holds a ticket,
// cookie, URL, header or body (no content).
func event(userID, workspaceID, hostID, endpoint, result string) audit.Event {
	details := map[string]any{"endpoint": endpoint}
	if hostID != "" {
		details["host"] = hostID
	}
	return audit.Event{UserID: userID, WorkspaceID: workspaceID, Target: "endpoint:" + endpoint,
		Action: ActionProxy, Result: result, Details: details}
}

// auditStart writes a session's start event: who opened which endpoint,
// and the pin it was opened with.
func (s *Service) auditStart(ctx context.Context, ps *session, ip string) error {
	ev := event(ps.userID, ps.workspaceID, ps.hostID, ps.endpoint, "success")
	ev.Details["phase"] = "start"
	ev.Details["session"] = ps.id
	ev.Details["kind"] = ps.ready.Kind
	ev.Details["driver"] = ps.ready.Driver
	ev.Details["address"] = ps.ready.Address
	ev.Details["port"] = ps.ready.Port
	ev.Details["fingerprint"] = ps.ready.Fingerprint
	ev.Details["profile"] = string(ps.ready.Profile)
	ev.Details["ip"] = ip
	actx, cancel := detach(ctx)
	defer cancel()
	return s.cfg.Audit.Append(actx, ev)
}

// auditEnd writes a session's end event.
func (s *Service) auditEnd(ctx context.Context, ps *session, reason string) {
	ps.mu.Lock()
	requests := ps.requests
	bmcSessions := append([]string(nil), ps.bmcSessions...)
	ps.mu.Unlock()
	ev := event(ps.userID, ps.workspaceID, ps.hostID, ps.endpoint, "success")
	ev.Details["phase"] = "end"
	ev.Details["session"] = ps.id
	ev.Details["reason"] = reason
	ev.Details["duration_ms"] = s.cfg.Now().Sub(ps.created).Milliseconds()
	ev.Details["requests"] = requests
	ev.Details["bytes_up"] = ps.bytesUp.Load()
	ev.Details["bytes_down"] = ps.bytesDown.Load()
	ev.Details["relays"] = ps.relays.Load()
	if len(bmcSessions) > 0 {
		ev.Details["bmc_sessions"] = bmcSessions
	}
	actx, cancel := detach(ctx)
	defer cancel()
	if err := s.cfg.Audit.Append(actx, ev); err != nil {
		s.cfg.Logger.Error("writing BMC proxy end event", "session", ps.id, "err", err)
	}
}

// ActionDial is the audit action of requests tlslegacy refused (T29).
const ActionDial = "bmc.proxy.dial"

// auditDial writes a request tlslegacy refused, with its constant reason,
// at most one per session and reason per minute. A handshake failure on
// the pinned endpoint may be a downgrade.
func (s *Service) auditDial(ctx context.Context, ps *session, reason string) {
	pass, suppressed := s.refusals.pass("dial\x00" + ps.id + "\x00" + reason)
	if !pass {
		return
	}
	ev := event(ps.userID, ps.workspaceID, ps.hostID, ps.endpoint, "failure")
	ev.Action = ActionDial
	ev.Details["session"] = ps.id
	ev.Details["reason"] = reason
	ev.Details["fingerprint"] = ps.ready.Fingerprint
	if reason == "handshake" {
		ev.Details["possible_downgrade"] = true
	}
	if suppressed > 0 {
		ev.Details["suppressed"] = suppressed
	}
	actx, cancel := detach(ctx)
	defer cancel()
	if err := s.cfg.Audit.Append(actx, ev); err != nil {
		s.cfg.Logger.Error("writing BMC proxy dial event", "reason", reason, "err", err)
	}
}

// auditRefusal writes a refused redemption, at most one per user (or
// endpoint, without a ticket) and reason per minute.
func (s *Service) auditRefusal(ctx context.Context, t *ticket, endpoint, ip, reason string) {
	var ev audit.Event
	// Without a ticket the host label is the client's choice, so the
	// client address keys the gate.
	key := "ip\x00" + ip + "\x00" + reason
	if t != nil {
		ev = event(t.userID, t.workspaceID, t.hostID, endpoint, "failure")
		key = "user\x00" + t.userID + "\x00" + reason
	} else {
		ev = event("", "", "", endpoint, "failure")
	}
	if reason == endForbidden {
		ev.Result = "denied"
	}
	pass, suppressed := s.refusals.pass(key)
	if !pass {
		return
	}
	ev.Details["phase"] = "redeem"
	ev.Details["reason"] = reason
	ev.Details["ip"] = ip
	if suppressed > 0 {
		ev.Details["suppressed"] = suppressed
	}
	actx, cancel := detach(ctx)
	defer cancel()
	if err := s.cfg.Audit.Append(actx, ev); err != nil {
		s.cfg.Logger.Error("writing BMC proxy refusal event", "reason", reason, "err", err)
	}
}

// gate lets one event per key and window through, and counts the rest.
// It is bounded: when full, expired keys are dropped, and new keys share
// one overflow key.
type gate struct {
	window time.Duration
	max    int
	now    func() time.Time

	mu      sync.Mutex
	entries map[string]*gateEntry
}

type gateEntry struct {
	start      time.Time
	suppressed int
}

const gateOverflow = "\x00overflow"

func newGate(window time.Duration, maxKeys int, now func() time.Time) *gate {
	return &gate{window: window, max: maxKeys, now: now, entries: map[string]*gateEntry{}}
}

// pass reports whether an event for key may be written, and how many were
// suppressed before it.
func (g *gate) pass(key string) (bool, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	e, ok := g.entries[key]
	if !ok {
		if len(g.entries) >= g.max {
			for k, old := range g.entries {
				if !now.Before(old.start.Add(g.window)) {
					delete(g.entries, k)
				}
			}
		}
		if len(g.entries) >= g.max-1 {
			key = gateOverflow
			e, ok = g.entries[key]
		}
		if !ok {
			g.entries[key] = &gateEntry{start: now}
			return true, 0
		}
	}
	if now.Before(e.start.Add(g.window)) {
		e.suppressed++
		return false, 0
	}
	n := e.suppressed
	e.start, e.suppressed = now, 0
	return true, n
}

// ActionRelay is the audit action of WebSocket relays (T4.2c).
const ActionRelay = "bmc.proxy.relay"

// relayEvent is a relay's event, linked to its proxy session's start
// event. It never holds a URL, path, protocol value or content.
func relayEvent(rl *relay, phase string) audit.Event {
	ps := rl.ps
	ev := event(ps.userID, ps.workspaceID, ps.hostID, ps.endpoint, "success")
	ev.Action = ActionRelay
	ev.Details["phase"] = phase
	ev.Details["session"] = ps.id
	ev.Details["relay"] = rl.id
	return ev
}

// auditRelayStart writes a relay's start event; a relay whose start is
// not recorded does not run.
func (s *Service) auditRelayStart(ctx context.Context, rl *relay) error {
	actx, cancel := detach(ctx)
	defer cancel()
	return s.cfg.Audit.Append(actx, relayEvent(rl, "start"))
}

// auditRelayEnd writes a relay's end event: why it ended, how long it ran,
// and the messages and bytes each way.
func (s *Service) auditRelayEnd(ctx context.Context, rl *relay, reason string) {
	ev := relayEvent(rl, "end")
	ev.Details["reason"] = reason
	ev.Details["duration_ms"] = s.cfg.Now().Sub(rl.started).Milliseconds()
	ev.Details["messages_up"] = rl.msgsUp.Load()
	ev.Details["messages_down"] = rl.msgsDown.Load()
	ev.Details["bytes_up"] = rl.bytesUp.Load()
	ev.Details["bytes_down"] = rl.bytesDown.Load()
	actx, cancel := detach(ctx)
	defer cancel()
	if err := s.cfg.Audit.Append(actx, ev); err != nil {
		s.cfg.Logger.Error("writing BMC relay end event", "session", rl.ps.id, "err", err)
	}
}
