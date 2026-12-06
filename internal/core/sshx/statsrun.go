package sshx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ActionStats is the audit action for a statistics session's start and
// end (T9.1 Decision 10). Its events carry the terminal's connection ID,
// and never any output.
const ActionStats = "ssh.stats"

// StatsState is why statistics are not running for a terminal.
type StatsState string

// Statistics states (T9.1 Decision 7). Unsupported, unparsable and refused
// end statistics for the terminal; the others until the bar is turned on
// again.
const (
	StatsUnsupported StatsState = "unsupported"
	StatsUnparsable  StatsState = "unparsable"
	StatsRefused     StatsState = "refused"
	StatsDisabled    StatsState = "disabled"
	StatsBackoff     StatsState = "backoff"
	// StatsLimit: the user or the server runs the most samplers allowed.
	StatsLimit StatsState = "limit"
	// StatsError: the start event could not be written, or the setting
	// could not be read.
	StatsError StatsState = "error"
)

// StatsUpdate is one statistics message for the browser: a sample, or a
// state when Sample is nil.
type StatsUpdate struct {
	State  StatsState
	Sample *Stats
}

// Statistics bounds (T9.1 Decision 7).
const (
	// MaxStatsPerUser and MaxStatsSamplers bound running samplers.
	MaxStatsPerUser  = 8
	MaxStatsSamplers = 64
	// statsParseFailures failed parses in a row end statistics as
	// unparsable.
	statsParseFailures = 3
)

// statsTiming is the sampler's timing; tests shorten it.
type statsTiming struct {
	every time.Duration
	// backoff is the delay after the 1st, 2nd and later failures in a row.
	backoff []time.Duration
	// giveUp: failures for this long end statistics as backoff.
	giveUp time.Duration
	// grace: turned on again within this long, a session continues.
	grace time.Duration
}

var defaultStatsTiming = statsTiming{every: 5 * time.Second,
	backoff: []time.Duration{5 * time.Second, 30 * time.Second, 60 * time.Second},
	giveUp:  5 * time.Minute, grace: 60 * time.Second}

// statsSlots counts running samplers per user and in all.
type statsSlots struct {
	mu     sync.Mutex
	byUser map[string]int
	total  int
}

func (s *statsSlots) take(user string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total >= MaxStatsSamplers || s.byUser[user] >= MaxStatsPerUser {
		return false
	}
	s.total++
	s.byUser[user]++
	return true
}

func (s *statsSlots) put(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	if s.byUser[user]--; s.byUser[user] <= 0 {
		delete(s.byUser, user)
	}
}

// statsSampler runs a terminal's statistics: at most one sampling loop,
// at most one command at a time, and one audited session (start and end
// events) across short off and on toggles.
type statsSampler struct {
	t *Terminal

	// sem holds a token while a command's session is open, including one
	// abandoned after a timeout, so that a terminal never has two.
	sem chan struct{}

	// evMu orders the session's audit writes: an end event is never
	// written while its start event is being written (begin holds it
	// across the append). Taken before mu.
	evMu sync.Mutex

	mu   sync.Mutex
	sink func(StatsUpdate)
	// stop is closed to end the running loop; nil while none runs.
	stop chan struct{}
	// final ends statistics for the terminal.
	final  StatsState
	closed bool
	// The audited session.
	open              bool
	started           time.Time
	samples, failures int
	grace             *time.Timer
	prev              *rawStats
	prevAt            time.Time
	parseFails        int
	failingSince      time.Time
	backoffN          int
	// lastRun is when the command last started: checked right before
	// each run, so toggling off and on never runs it sooner than the
	// interval after that.
	lastRun time.Time
	// ons counts "on" requests in the window that began at onsSince.
	ons      int
	onsSince time.Time
}

// maxStatsOns bounds "on" requests per terminal and minute: each one reads
// the setting, so a client toggling in a loop cannot load the database.
const maxStatsOns = 30

func (t *Terminal) sampler() *statsSampler {
	t.statsOnce.Do(func() { t.stats = &statsSampler{t: t, sem: make(chan struct{}, 1)} })
	return t.stats
}

// SetStats turns the terminal's statistics on or off (T9.1 Decision 7).
// On runs only where the host's resolved host_stats setting is on, within
// the sampler caps, until the terminal ends; the fixed statsCommand then
// runs on the terminal's own connection every 5 s. sink receives samples
// and states; it may be called from several goroutines and must not block
// for long. Off stops sampling; turned on again within a minute, the same
// audited session continues.
func (t *Terminal) SetStats(ctx context.Context, on bool, sink func(StatsUpdate)) {
	p := t.sampler()
	if !on {
		p.off()
		return
	}
	p.mu.Lock()
	p.sink = sink
	switch {
	case p.closed:
		p.mu.Unlock()
		return
	case p.final != "":
		final := p.final
		p.mu.Unlock()
		sink(StatsUpdate{State: final})
		return
	case p.stop != nil:
		p.mu.Unlock()
		return
	}
	if now := time.Now(); now.Sub(p.onsSince) >= time.Minute {
		p.ons, p.onsSince = 0, now
	}
	if p.ons++; p.ons > maxStatsOns {
		p.mu.Unlock()
		sink(StatsUpdate{State: StatsLimit})
		return
	}
	p.mu.Unlock()

	if state := t.statsAllowed(ctx); state != "" {
		sink(StatsUpdate{State: state})
		return
	}
	if !t.s.statsSlots.take(t.actorID) {
		sink(StatsUpdate{State: StatsLimit})
		return
	}
	p.mu.Lock()
	if p.closed || p.final != "" || p.stop != nil {
		p.mu.Unlock()
		t.s.statsSlots.put(t.actorID)
		return
	}
	if p.grace != nil {
		// Back within the grace period: the same session continues.
		p.grace.Stop()
		p.grace = nil
	}
	// The unparsable count and the backoff carry over: toggling never
	// resets them, so a forced command does not run on with every focus
	// change. A new session resets the backoff in begin.
	stop := make(chan struct{})
	p.stop = stop
	p.mu.Unlock()
	go p.loop(stop)
}

// statsAllowed returns "" when the host's resolved host_stats is on, else
// the state to report.
func (t *Terminal) statsAllowed(ctx context.Context) StatsState {
	cctx, cancel := context.WithTimeout(ctx, failureAuditTimeout)
	defer cancel()
	_, r, err := t.s.inv.HostSettings(cctx, t.workspaceID, t.HostID)
	switch {
	case err != nil:
		return StatsError
	case r.HostStats.Value == nil || !*r.HostStats.Value:
		return StatsDisabled
	}
	return ""
}

// off stops the loop and starts the grace period after which the session
// ends.
func (p *statsSampler) off() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stop == nil {
		return
	}
	close(p.stop)
	p.stop = nil
	p.armGrace()
}

// armGrace ends an open session after the grace period, unless the loop
// starts again first. p.mu is held.
func (p *statsSampler) armGrace() {
	if !p.open || p.grace != nil {
		return
	}
	var tm *time.Timer
	tm = time.AfterFunc(p.t.s.statsTiming.grace, func() {
		p.evMu.Lock()
		defer p.evMu.Unlock()
		p.mu.Lock()
		if p.grace != tm || p.stop != nil {
			p.mu.Unlock()
			return
		}
		p.grace = nil
		ev := p.endEvent("off")
		p.mu.Unlock()
		_ = p.t.s.writeStatsEvent(ev)
	})
	p.grace = tm
}

// recheck stops a running loop when host_stats was turned off (checked
// with the terminal's 15 s recheck).
func (p *statsSampler) recheck(ctx context.Context) {
	p.mu.Lock()
	running := p.stop != nil
	p.mu.Unlock()
	if !running {
		return
	}
	if state := p.t.statsAllowed(ctx); state != "" {
		_ = p.end(state, string(state), false, false)
	}
}

// end stops the loop now, writes the session's end event with reason, and
// reports state. final ends statistics for the terminal; closing ends them
// for good (the terminal closes) in the same step, so no later "on" starts
// again. It returns the end event's write error.
func (p *statsSampler) end(state StatsState, reason string, final, closing bool) error {
	p.evMu.Lock()
	defer p.evMu.Unlock()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = closing
	if p.stop != nil {
		close(p.stop)
		p.stop = nil
	}
	if final {
		p.final = state
	}
	if p.grace != nil {
		p.grace.Stop()
		p.grace = nil
	}
	ev := p.endEvent(reason)
	sink := p.sink
	p.mu.Unlock()
	err := p.t.s.writeStatsEvent(ev)
	if sink != nil && state != "" {
		sink(StatsUpdate{State: state})
	}
	return err
}

// closeStats ends statistics with the terminal and writes the end event of
// an open session; Terminal.Close calls it before the terminal's own end
// event and reports a failed write.
func (t *Terminal) closeStats() error {
	return t.sampler().end("", "terminal_closed", false, true)
}

// endEvent closes the session and returns its end event, or nil when none
// is open. p.mu is held.
func (p *statsSampler) endEvent(reason string) *auditEvent {
	if !p.open {
		return nil
	}
	p.open = false
	p.prev = nil
	ev := p.t.statsEvent("end")
	ev.Details["reason"] = reason
	ev.Details["samples"] = p.samples
	ev.Details["failures"] = p.failures
	ev.Details["duration_ms"] = p.t.s.now().Sub(p.started).Milliseconds()
	return &ev
}

func (t *Terminal) statsEvent(phase string) auditEvent {
	ev := newEvent(ActionStats, t.actorID, t.workspaceID, t.EndpointID)
	ev.Details["host"] = auditID(t.HostID)
	ev.Details["connection"] = t.Connection
	ev.Details["phase"] = phase
	return ev
}

// writeStatsEvent writes an end event, if any. The sampler has no logger:
// Terminal.Close returns the error of the one it writes; a lost end event
// of a session that ended earlier is not fatal.
func (s *Service) writeStatsEvent(ev *auditEvent) error {
	if ev == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), failureAuditTimeout)
	defer cancel()
	if err := s.audit.Append(ctx, *ev); err != nil {
		return fmt.Errorf("writing %s end event: %w", ActionStats, err)
	}
	return nil
}

// begin opens the audited session before the first command of a session
// runs. It returns false if the loop must stop. The session counts as open
// only once its start event is written, and evMu keeps any end event from
// being written meanwhile.
func (p *statsSampler) begin(stop <-chan struct{}) bool {
	p.evMu.Lock()
	defer p.evMu.Unlock()
	p.mu.Lock()
	if p.closed || isClosed(stop) {
		p.mu.Unlock()
		return false
	}
	if p.open {
		p.mu.Unlock()
		return true
	}
	ev := p.t.statsEvent("start")
	p.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), failureAuditTimeout)
	defer cancel()
	if err := p.t.s.audit.Append(ctx, ev); err != nil {
		// Nothing runs unaudited.
		p.mu.Lock()
		if p.stop == stop {
			close(p.stop)
			p.stop = nil
		}
		sink := p.sink
		p.mu.Unlock()
		if sink != nil {
			sink(StatsUpdate{State: StatsError})
		}
		return false
	}
	p.mu.Lock()
	p.open, p.started, p.samples, p.failures = true, p.t.s.now(), 0, 0
	p.backoffN, p.failingSince = 0, time.Time{}
	stopped := isClosed(stop)
	if !p.closed && stopped && p.stop == nil {
		// Turned off while the start event was written: the grace
		// period ends the session.
		p.armGrace()
	}
	var end *auditEvent
	if p.closed {
		end = p.endEvent("terminal_closed")
	}
	ok := !p.closed && !stopped
	p.mu.Unlock()
	if end != nil {
		_ = p.t.s.writeStatsEvent(end)
	}
	return ok
}

func isClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// loop samples until stop is closed, the terminal ends, or a state ends
// it, and gives back its slot.
func (p *statsSampler) loop(stop <-chan struct{}) {
	t := p.t
	defer t.s.statsSlots.put(t.actorID)
	delay := time.Duration(0)
	for {
		timer := time.NewTimer(delay)
		select {
		case <-stop:
			timer.Stop()
			return
		case <-t.ended:
			timer.Stop()
			return
		case <-timer.C:
		}
		if !p.begin(stop) {
			return
		}
		raw, err := p.sample(stop)
		if errors.Is(err, errStopped) {
			return
		}
		// A command that ran counts, also when the bar was turned off
		// meanwhile: toggling must not hide failures (security review M1).
		next, ok := p.result(raw, err)
		if !ok || isClosed(stop) {
			return
		}
		delay = next
	}
}

var errStopped = errors.New("stopped")

// sample runs statsCommand once on the terminal's connection and parses
// its output.
func (p *statsSampler) sample(stop <-chan struct{}) (rawStats, error) {
	// A channel abandoned after a timeout that the device never closes
	// keeps the token; waiting for it counts as a failure, so the loop
	// backs off and ends instead of showing an old sample forever.
	busy := time.NewTimer(statsTimeout)
	defer busy.Stop()
	for {
		select {
		case p.sem <- struct{}{}:
		case <-busy.C:
			return rawStats{}, ErrExecBusy
		case <-stop:
			return rawStats{}, errStopped
		case <-p.t.ended:
			return rawStats{}, errStopped
		}
		// The last check before the command runs, under the lock that
		// off, end and close take: stopped, closed or no open (audited)
		// session means nothing runs; too soon after the last run waits.
		p.mu.Lock()
		if isClosed(stop) || p.closed || !p.open {
			p.mu.Unlock()
			<-p.sem
			return rawStats{}, errStopped
		}
		wait := time.Duration(0)
		if !p.lastRun.IsZero() {
			wait = p.t.s.statsTiming.every - time.Since(p.lastRun)
		}
		if wait <= 0 {
			p.lastRun = time.Now()
			p.mu.Unlock()
			break
		}
		p.mu.Unlock()
		<-p.sem
		tm := time.NewTimer(wait)
		select {
		case <-tm.C:
		case <-stop:
			tm.Stop()
			return rawStats{}, errStopped
		case <-p.t.ended:
			tm.Stop()
			return rawStats{}, errStopped
		}
	}
	done := make(chan struct{})
	go func() {
		<-done
		<-p.sem
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-p.t.ended:
			cancel()
		case <-ctx.Done():
		}
	}()
	res, err := exec(ctx, p.t.client, statsCommand, execLimits{Output: statsOutputLimit, Timeout: statsTimeout}, done)
	if err != nil {
		return rawStats{}, err
	}
	raw, err := parseStats(res.Stdout)
	if errors.Is(err, errStatsUnparsable) && res.Exit != 0 && !bytes.Contains(res.Stdout, []byte("@@LRS:")) {
		// No marker at all and a failed command: no POSIX shell with
		// env (Windows OpenSSH's cmd.exe, for one).
		err = errStatsUnsupported
	}
	return raw, err
}

// result handles one sample's outcome and returns the delay before the
// next, or false when statistics end.
func (p *statsSampler) result(raw rawStats, err error) (time.Duration, bool) {
	t := p.t
	now := time.Now()
	switch {
	case err == nil:
		p.mu.Lock()
		var st Stats
		if p.prev != nil {
			st = computeStats(p.prev, raw, now.Sub(p.prevAt))
		} else {
			st = computeStats(nil, raw, 0)
		}
		p.prev, p.prevAt = &raw, now
		p.samples++
		p.parseFails, p.backoffN, p.failingSince = 0, 0, time.Time{}
		sink := p.sink
		p.mu.Unlock()
		if sink != nil {
			sink(StatsUpdate{Sample: &st})
		}
		return t.s.statsTiming.every, true
	case errors.Is(err, errStatsUnsupported):
		p.fail()
		_ = p.end(StatsUnsupported, string(StatsUnsupported), true, false)
		return 0, false
	case errors.Is(err, ErrExecRefused):
		if isClosed(t.ended) {
			return 0, false
		}
		p.fail()
		_ = p.end(StatsRefused, string(StatsRefused), true, false)
		return 0, false
	}
	p.fail()
	p.mu.Lock()
	if errors.Is(err, errStatsUnparsable) {
		p.parseFails++
	}
	if p.parseFails >= statsParseFailures {
		p.mu.Unlock()
		_ = p.end(StatsUnparsable, string(StatsUnparsable), true, false)
		return 0, false
	}
	if p.failingSince.IsZero() {
		p.failingSince = now
	}
	giveUp := now.Sub(p.failingSince) >= t.s.statsTiming.giveUp
	b := t.s.statsTiming.backoff
	delay := b[min(p.backoffN, len(b)-1)]
	p.backoffN++
	p.mu.Unlock()
	if giveUp {
		_ = p.end(StatsBackoff, string(StatsBackoff), false, false)
		return 0, false
	}
	return delay, true
}

func (p *statsSampler) fail() {
	p.mu.Lock()
	p.failures++
	p.mu.Unlock()
}

// StatsRunning reports whether a sampling loop runs (tests and the API's
// own bookkeeping).
func (t *Terminal) StatsRunning() bool {
	p := t.sampler()
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stop != nil
}
