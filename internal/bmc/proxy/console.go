package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
)

// ActionConsole is the audit action of console holds and refusals
// (T4.3b), and ActionConsoleRelease of an admin's release (T4.3b2).
const (
	ActionConsole        = "bmc.console"
	ActionConsoleRelease = "bmc.console.release"
)

// ErrConsoleNotHeld is returned when nobody holds the endpoint's console.
var ErrConsoleNotHeld = errors.New("the console is not in use")

// errConsoleReleased: an admin released the hold before its relay ran.
var errConsoleReleased = errors.New("the console was released")

// maxConsoleStreams bounds the console relays of one hold: video and
// input on some cards (T30).
const maxConsoleStreams = 2

// consoleGrace lets the holder's viewer reload or reconnect without
// losing the lock.
const consoleGrace = 5 * time.Second

// Constant texts of a refused console. Vendor JavaScript on the proxy
// origin is untrusted (X4, B2), so neither names the holder.
const (
	msgConsoleInUse = "This BMC's console is open in another Lumarack session. It is released when that " +
		"session closes it or loses its connection, or when a workspace admin releases it. " +
		"Lumarack shows who holds it in the host's detail panel."
	msgConsoleYours    = "This BMC's console is open in another tab of yours."
	msgConsoleReleased = "A workspace admin released this BMC's console. Open the panel again from Lumarack to use it."
)

// refusal is why a console request is refused.
type refusal int

const (
	refuseNone refusal = iota
	// refuseOther: another user's session holds the console.
	refuseOther
	// refuseSameUser: another session of the same user holds it.
	refuseSameUser
	// refuseFull: the session's hold runs maxConsoleStreams already.
	refuseFull
	// refuseReleased: an admin released this session's hold; it may not
	// take the console again, or its viewer's reconnect would undo the
	// release.
	refuseReleased
)

// Console end reasons in bmc.console events.
const (
	consoleClosed       = "closed"
	consoleLost         = "lost"
	consoleIdle         = "idle"
	consoleSessionEnded = "session_ended"
	consoleShutdown     = "shutdown"
	consoleReleased     = "released"
)

// ConsoleMatcher is an Upstream whose driver recognises its single-user
// console. Upstreams without one (Direct) have no lock: a manual login
// uses the user's own BMC account and the BMC enforces its own limits.
type ConsoleMatcher interface {
	Console(r *http.Request) drivers.ConsoleKind
}

// BMCSessionEnder is an Upstream on a shared BMC session that reports
// whether that session ended, which cuts its relays.
type BMCSessionEnder interface {
	BMCSessionEnded() bool
}

// hold is one proxy session's hold on an endpoint's console. The lock
// lives in memory only: a restart clears it.
type hold struct {
	id         string
	ps         *session
	since      time.Time
	bmcSession string
	// relays counts the console relays running or about to dial; count
	// those started during the hold.
	relays int
	count  int64
	// started: the start event is written, so an end event follows.
	started bool
	// startMu serialises the start event's write, so no relay of the
	// hold runs before it is committed.
	startMu sync.Mutex
	// last is the end reason of the last relay; grace waits before the
	// hold ends with it.
	last  string
	grace *time.Timer
	// stop is closed when an admin releases the hold, which ends its
	// relays with closeReleased; released is set with it.
	stop     chan struct{}
	released bool
}

// consoles holds the console locks, one per endpoint.
type consoles struct {
	mu   sync.Mutex
	held map[string]*hold
	// barred are the proxy sessions whose hold an admin released, until
	// they end.
	barred map[*session]bool
}

func newConsoles() *consoles {
	return &consoles{held: map[string]*hold{}, barred: map[*session]bool{}}
}

// refused reports whether ps may not open its endpoint's console: another
// proxy session holds it, or an admin released ps's hold. holder is the
// holding proxy session's ID.
func (c *consoles) refused(ps *session) (why refusal, holder string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.barred[ps] {
		return refuseReleased, ""
	}
	h := c.held[ps.endpoint]
	switch {
	case h == nil || h.ps == ps:
		return refuseNone, ""
	case h.ps.userID == ps.userID:
		return refuseSameUser, h.ps.id
	}
	return refuseOther, h.ps.id
}

// reserve counts a console relay of ps before it dials: it takes the
// lock or joins ps's own hold, stopping its grace. Otherwise it returns
// nil, why, and the holding proxy session's ID.
func (c *consoles) reserve(ps *session, id string, now time.Time) (h *hold, why refusal, holder string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.barred[ps] {
		return nil, refuseReleased, ""
	}
	h = c.held[ps.endpoint]
	switch {
	case h == nil:
		h = &hold{id: id, ps: ps, since: now, stop: make(chan struct{})}
		c.held[ps.endpoint] = h
	case h.ps != ps && h.ps.userID == ps.userID:
		return nil, refuseSameUser, h.ps.id
	case h.ps != ps:
		return nil, refuseOther, h.ps.id
	case h.relays >= maxConsoleStreams:
		return nil, refuseFull, ""
	}
	if h.grace != nil {
		h.grace.Stop()
		h.grace = nil
	}
	h.relays++
	return h, refuseNone, ""
}

// consoleStart marks a console relay of h as running. The first writes
// the hold's start event and the others wait for that write: a console
// whose hold is not recorded does not run (G4).
func (s *Service) consoleStart(ctx context.Context, h *hold, bmcSession string) error {
	h.startMu.Lock()
	defer h.startMu.Unlock()
	c := s.consoles
	c.mu.Lock()
	started, released := h.started, h.released
	if !started && !released {
		h.bmcSession = bmcSession
	}
	c.mu.Unlock()
	if released {
		return errConsoleReleased
	}
	if !started {
		if err := s.auditConsoleStart(ctx, h); err != nil {
			return err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if h.released {
		return errConsoleReleased
	}
	h.started = true
	h.count++
	return nil
}

// release counts a console relay of h out, with its console end reason
// ("" if it never ran). The last one ends the hold: at once when now is
// set or the session ended, silently when no start event was written, and
// otherwise after the grace, through expire. It returns the hold if it
// ended now with an end event to write.
func (c *consoles) release(h *hold, reason string, now bool, grace time.Duration, expire func(*hold)) *hold {
	c.mu.Lock()
	defer c.mu.Unlock()
	h.relays--
	if reason != "" && !h.released {
		h.last = reason
	}
	if h.relays > 0 || c.held[h.ps.endpoint] != h {
		return nil
	}
	switch {
	case !h.started:
		delete(c.held, h.ps.endpoint)
		return nil
	case now || h.ps.ctx.Err() != nil:
		delete(c.held, h.ps.endpoint)
		return h
	}
	h.grace = time.AfterFunc(grace, func() { expire(h) })
	return nil
}

// expired ends h after its grace if no relay rejoined it.
func (c *consoles) expired(h *hold) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held[h.ps.endpoint] != h || h.relays > 0 || h.grace == nil {
		return false
	}
	h.grace = nil
	delete(c.held, h.ps.endpoint)
	return true
}

// sessionEnded ends ps's hold at once if it waits in its grace; a hold
// with relays running ends when they do, which the session's end causes.
func (c *consoles) sessionEnded(ps *session, reason string) *hold {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.barred, ps)
	for ep, h := range c.held {
		if h.ps != ps || h.relays > 0 {
			continue
		}
		if h.grace != nil {
			h.grace.Stop()
			h.grace = nil
		}
		delete(c.held, ep)
		h.last = consoleEndOf(reason)
		if h.started {
			return h
		}
		return nil
	}
	return nil
}

// consoleEndOf maps a relay's end reason to a console end reason.
func consoleEndOf(reason string) string {
	switch reason {
	case relayClientClosed, relayBMCClosed, relayTooLarge:
		return consoleClosed
	case relayClientLost, relayBMCLost:
		return consoleLost
	case relayIdle:
		return consoleIdle
	case endShutdown:
		return consoleShutdown
	case relayReleased:
		return consoleReleased
	}
	return consoleSessionEnded
}

// consoleExpire ends a hold whose grace passed.
func (s *Service) consoleExpire(h *hold) {
	if s.consoles.expired(h) {
		s.auditConsoleEnd(context.Background(), h)
	}
}

// driverMatched reports whether up's driver matches browser requests
// (console, panel logout).
func driverMatched(up Upstream) bool {
	_, console := up.(ConsoleMatcher)
	_, logout := up.(LogoutMatcher)
	return console || logout
}

// canonicalPath reports whether r's path is in the one spelling a
// driver's matchers compare: no escapes, no empty, "." or ".." segment,
// no ";" parameters, no backslash, no escaped "?", "#" or "%", no space and
// no control character. A BMC that normalises another spelling to its
// console or logout would otherwise get it past the lock or the
// interception (T47).
func canonicalPath(r *http.Request) bool {
	p := r.URL.Path
	if r.URL.RawPath != "" || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, `;\?#%`) ||
		strings.ContainsFunc(p, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return false
	}
	c := path.Clean(p)
	return c == p || c+"/" == p
}

// foldSlashes makes one slash of several in r's path. A Supermicro's page
// asks for such paths (R0.19). The card is sent the folded path too, so what
// the matchers see is what the card gets (T47). An escaped path stays as it
// is, and canonicalPath refuses it.
func foldSlashes(r *http.Request) {
	if r.URL.RawPath != "" || !strings.Contains(r.URL.Path, "//") {
		return
	}
	u := *r.URL
	u.Path = oneSlash(u.Path)
	r.URL = &u
}

// oneSlash is p with every run of slashes made one.
func oneSlash(p string) string {
	var b strings.Builder
	for i := range len(p) {
		if p[i] != '/' || i == 0 || p[i-1] != '/' {
			b.WriteByte(p[i])
		}
	}
	return b.String()
}

// consoleKind classifies r with up's driver; ConsoleNone without one.
func consoleKind(up Upstream, r *http.Request) drivers.ConsoleKind {
	if m, ok := up.(ConsoleMatcher); ok {
		return m.Console(r)
	}
	return drivers.ConsoleNone
}

// consolePage answers 423 to the console viewer's page, or any other
// console request that is not an upgrade, while another session holds the
// console, before any vendor code loads. It reports whether it answered.
func (s *Service) consolePage(ctx context.Context, w http.ResponseWriter, r *http.Request, ps *session, up Upstream) bool {
	if consoleKind(up, r) == drivers.ConsoleNone {
		return false
	}
	why, holder := s.consoles.refused(ps)
	if why == refuseNone {
		return false
	}
	s.consoleRefused(ctx, w, ps, why, holder, "page")
	return true
}

// consoleRefused answers a refused console with its constant page and
// audits it, at most once per proxy session and minute.
func (s *Service) consoleRefused(ctx context.Context, w http.ResponseWriter, ps *session, why refusal, holder, kind string) {
	msg, reason := msgConsoleInUse, "in_use"
	switch why {
	case refuseSameUser:
		msg = msgConsoleYours
	case refuseReleased:
		msg, reason = msgConsoleReleased, consoleReleased
	}
	s.page(w, http.StatusLocked, msg, "")
	pass, suppressed := s.refusals.pass("console\x00" + ps.id)
	if !pass {
		return
	}
	ev := event(ps.userID, ps.workspaceID, ps.hostID, ps.endpoint, "denied")
	ev.Action = ActionConsole
	ev.Details["phase"] = "refused"
	ev.Details["reason"] = reason
	ev.Details["kind"] = kind
	ev.Details["session"] = ps.id
	if holder != "" {
		ev.Details["holder_session"] = holder
	}
	if suppressed > 0 {
		ev.Details["suppressed"] = suppressed
	}
	actx, cancel := detach(ctx)
	defer cancel()
	if err := s.cfg.Audit.Append(actx, ev); err != nil {
		s.cfg.Logger.Error("writing BMC console refusal event", "session", ps.id, "err", err)
	}
}

// consoleEvent is a hold's event: who held which endpoint's console, in
// which proxy session and shared BMC session.
func consoleEvent(h *hold, phase string) map[string]any {
	d := map[string]any{"phase": phase, "console": h.id, "session": h.ps.id}
	if h.bmcSession != "" {
		d["bmc_session"] = h.bmcSession
	}
	return d
}

// auditConsoleStart writes a hold's start event; a console whose hold is
// not recorded does not run.
func (s *Service) auditConsoleStart(ctx context.Context, h *hold) error {
	ps := h.ps
	ev := event(ps.userID, ps.workspaceID, ps.hostID, ps.endpoint, "success")
	ev.Action = ActionConsole
	for k, v := range consoleEvent(h, "start") {
		ev.Details[k] = v
	}
	actx, cancel := detach(ctx)
	defer cancel()
	return s.cfg.Audit.Append(actx, ev)
}

// auditConsoleEnd writes a hold's end event.
func (s *Service) auditConsoleEnd(ctx context.Context, h *hold) {
	ps := h.ps
	s.consoles.mu.Lock()
	reason, count := h.last, h.count
	s.consoles.mu.Unlock()
	if reason == "" {
		reason = consoleSessionEnded
	}
	ev := event(ps.userID, ps.workspaceID, ps.hostID, ps.endpoint, "success")
	ev.Action = ActionConsole
	for k, v := range consoleEvent(h, "end") {
		ev.Details[k] = v
	}
	ev.Details["reason"] = reason
	ev.Details["duration_ms"] = s.cfg.Now().Sub(h.since).Milliseconds()
	ev.Details["relays"] = count
	actx, cancel := detach(ctx)
	defer cancel()
	if err := s.cfg.Audit.Append(actx, ev); err != nil {
		s.cfg.Logger.Error("writing BMC console end event", "session", ps.id, "err", err)
	}
}

// ConsoleHold is an endpoint's console lock as the app shows it.
type ConsoleHold struct {
	// UserID holds the console since Since.
	UserID string
	Since  time.Time
}

// heldIn returns endpointID's started hold if it belongs to workspaceID
// and hostID; c.mu is held.
func (c *consoles) heldIn(workspaceID, hostID, endpointID string) *hold {
	h := c.held[endpointID]
	if h == nil || !h.started || h.ps.workspaceID != workspaceID || h.ps.hostID != hostID {
		return nil
	}
	return h
}

// isReleased reports whether an admin released h.
func (h *hold) isReleased(c *consoles) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return h.released
}

// ConsoleHolder returns who holds the endpoint's console, if anyone. The
// app authorizes the caller (connect) and checks that the endpoint belongs
// to the host and workspace; the hold must name them too (T12).
func (s *Service) ConsoleHolder(workspaceID, hostID, endpointID string) (ConsoleHold, bool) {
	c := s.consoles
	c.mu.Lock()
	defer c.mu.Unlock()
	h := c.heldIn(workspaceID, hostID, endpointID)
	if h == nil {
		return ConsoleHold{}, false
	}
	return ConsoleHold{UserID: h.ps.userID, Since: h.since}, true
}

// ReleaseConsole ends the endpoint's hold for an admin (manage_workspace,
// checked by the app): its relays close with closeReleased, the holder's
// panel stays open, and that proxy session may not take the console again.
// The release event is written first: a release that is not recorded does
// not happen (G4). It returns ErrConsoleNotHeld when nobody holds it.
func (s *Service) ReleaseConsole(ctx context.Context, actorID, workspaceID, hostID, endpointID string) error {
	c := s.consoles
	c.mu.Lock()
	h := c.heldIn(workspaceID, hostID, endpointID)
	c.mu.Unlock()
	if h == nil {
		// Nothing to release; the attempt is still an admin action (G4,
		// T4.3b2 follow-up). The app checked manage_workspace first. Like
		// the other refusals it passes the gate, so a loop cannot grow the
		// audit log without bound; the next event carries the count.
		pass, suppressed := s.refusals.pass("console.release\x00" + actorID + "\x00" + workspaceID + "\x00" + endpointID)
		if !pass {
			return ErrConsoleNotHeld
		}
		ev := event(actorID, workspaceID, hostID, endpointID, "failure")
		ev.Action = ActionConsoleRelease
		ev.Details["outcome"] = "not_held"
		if suppressed > 0 {
			ev.Details["suppressed"] = suppressed
		}
		actx, cancel := detach(ctx)
		defer cancel()
		if err := s.cfg.Audit.Append(actx, ev); err != nil {
			return fmt.Errorf("writing BMC console release event: %w", err)
		}
		return ErrConsoleNotHeld
	}
	ps := h.ps
	ev := event(actorID, ps.workspaceID, ps.hostID, ps.endpoint, "success")
	ev.Action = ActionConsoleRelease
	ev.Details["console"] = h.id
	ev.Details["holder"] = ps.userID
	ev.Details["holder_session"] = ps.id
	actx, cancel := detach(ctx)
	err := s.cfg.Audit.Append(actx, ev)
	cancel()
	if err != nil {
		return fmt.Errorf("writing BMC console release event: %w", err)
	}
	c.mu.Lock()
	if c.held[endpointID] != h {
		// It ended meanwhile, with its own end event: record that the
		// release ended nothing, so the end is not read as the admin's.
		c.mu.Unlock()
		ev.Result = "failure"
		ev.Details["outcome"] = "already_ended"
		actx, cancel := detach(ctx)
		defer cancel()
		if err := s.cfg.Audit.Append(actx, ev); err != nil {
			s.cfg.Logger.Error("writing BMC console release event", "session", ps.id, "err", err)
		}
		return ErrConsoleNotHeld
	}
	delete(c.held, endpointID)
	if h.grace != nil {
		h.grace.Stop()
		h.grace = nil
	}
	h.released = true
	h.last = consoleReleased
	close(h.stop)
	// A session that ended already does not clear its bar again.
	ps.mu.Lock()
	if !ps.ended {
		c.barred[ps] = true
	}
	ps.mu.Unlock()
	c.mu.Unlock()
	s.auditConsoleEnd(ctx, h)
	return nil
}
