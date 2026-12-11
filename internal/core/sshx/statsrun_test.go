package sshx

import (
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/org"
)

// secretMark is in every sample's output; it must never reach an event.
const secretMark = "Secret_7f3a"

// statsDevice answers exec with out(n) for the nth command (from 0).
func statsDevice(out func(n int) string) *device {
	var n atomic.Int32
	return &device{run: func(_ string, ch ssh.Channel) (uint32, bool) {
		i := int(n.Add(1)) - 1
		_, _ = io.WriteString(ch, out(i))
		return 0, true
	}}
}

func goodOutput(n int) string {
	k := uint64(max(n, 0)) //nolint:gosec // n >= 0
	o := linuxOutput(100+50*k, 900+50*k, 1000*k, 500*k)
	return strings.Replace(o, "HugePages_Total", secretMark+": 1 kB\nHugePages_Total", 1)
}

// statsEnv opens a terminal on a device that answers statistics with out,
// with host_stats set to on (nil leaves it unset) and fast timing.
func statsEnv(t *testing.T, d *device, on *bool) (*env, *Terminal) {
	t.Helper()
	e, _ := terminalEnv(t, d)
	e.s.statsTiming = statsTiming{every: 20 * time.Millisecond,
		backoff: []time.Duration{10 * time.Millisecond, 20 * time.Millisecond}, giveUp: 200 * time.Millisecond,
		grace: 150 * time.Millisecond}
	if on != nil {
		_, own, err := e.inv.HostSettings(t.Context(), e.ws, e.host.ID)
		if err != nil {
			t.Fatal(err)
		}
		e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: own.SSHCredentialProfile.Value, HostStats: on})
	}
	term, err := e.open(t, e.oper, TerminalSize{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return e, term
}

// sink collects what the sampler sends.
type sink struct {
	mu      sync.Mutex
	samples []Stats
	states  []StatsState
}

func (s *sink) send(u StatsUpdate) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u.Sample != nil {
		s.samples = append(s.samples, *u.Sample)
	} else {
		s.states = append(s.states, u.State)
	}
}

func (s *sink) count() (int, []StatsState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.samples), append([]StatsState(nil), s.states...)
}

func (s *sink) last() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.samples[len(s.samples)-1]
}

func ptrBool(b bool) *bool { return &b }

// statsEvents returns the ssh.stats events after seq.
func statsEvents(t *testing.T, e *env, seq int64) []event {
	t.Helper()
	var out []event
	for _, ev := range e.eventsAfter(t, seq) {
		if ev.action == ActionStats {
			if strings.Contains(ev.raw, secretMark) || strings.Contains(ev.raw, "Linux") {
				t.Errorf("event holds output: %s", ev.raw)
			}
			out = append(out, ev)
		}
	}
	return out
}

// With host_stats unset or off nothing runs on the host.
func TestStatsDisabled(t *testing.T) {
	t.Parallel()
	for name, on := range map[string]*bool{"unset": nil, "off": ptrBool(false)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := statsDevice(goodOutput)
			e, term := statsEnv(t, d, on)
			seq := e.lastSeq(t)
			var s sink
			term.SetStats(t.Context(), true, s.send)
			time.Sleep(100 * time.Millisecond)
			if n, st := s.count(); n != 0 || len(st) != 1 || st[0] != StatsDisabled {
				t.Fatalf("samples %d, states %v", n, st)
			}
			if cmds, _ := d.ran(); len(cmds) != 0 {
				t.Fatalf("device ran %d commands", len(cmds))
			}
			if evs := statsEvents(t, e, seq); len(evs) != 0 {
				t.Fatalf("events %v", evs)
			}
		})
	}
}

// With host_stats on, samples arrive; every command is the constant; off
// stops them; turning on within the grace period continues the session;
// one start and one end event, none per poll, and no output in them.
func TestStatsSession(t *testing.T) {
	t.Parallel()
	d := statsDevice(goodOutput)
	e, term := statsEnv(t, d, ptrBool(true))
	seq := e.lastSeq(t)
	var s sink
	term.SetStats(t.Context(), true, s.send)
	waitFor(t, "samples", func() bool { n, _ := s.count(); return n >= 3 })
	last := s.last()
	if last.CPU == nil || *last.CPU != 50 || last.RxRate == nil || *last.RxRate <= 0 || last.MemTotal != 16000000 {
		t.Fatalf("sample %+v", last)
	}
	term.SetStats(t.Context(), false, s.send)
	waitFor(t, "loop stopped", func() bool { return !term.StatsRunning() })
	ran, _ := d.ran()
	time.Sleep(60 * time.Millisecond)
	if again, _ := d.ran(); len(again) != len(ran) {
		t.Fatalf("ran %d commands after off", len(again)-len(ran))
	}
	// Back on within the grace period: the same session.
	term.SetStats(t.Context(), true, s.send)
	n0, _ := s.count()
	waitFor(t, "more samples", func() bool { n, _ := s.count(); return n >= n0+2 })
	term.SetStats(t.Context(), false, s.send)
	waitFor(t, "end event", func() bool { return len(statsEvents(t, e, seq)) == 2 })

	cmds, reqs := d.ran()
	for _, c := range cmds {
		if c != statsCommand {
			t.Fatalf("ran %q", c)
		}
	}
	for _, r := range reqs {
		if r != "exec" {
			t.Fatalf("requested %q", r)
		}
	}
	evs := statsEvents(t, e, seq)
	if len(evs) != 2 || evs[0].details["phase"] != "start" || evs[1].details["phase"] != "end" {
		t.Fatalf("events %v", evs)
	}
	end := evs[1].details
	if end["reason"] != "off" || end["connection"] != term.Connection || int(end["samples"].(float64)) < 5 ||
		end["failures"] != float64(0) {
		t.Fatalf("end event %s", evs[1].raw)
	}
	if int(end["samples"].(float64)) != len(cmds) {
		t.Fatalf("%v samples, %d commands", end["samples"], len(cmds))
	}
}

// States that end statistics for the terminal: a non-Linux host, three
// unparsable samples in a row, a refused exec channel. Turning on again
// repeats the state without running anything.
func TestStatsEndStates(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		d    func() *device
		want StatsState
		runs int
	}{
		"unsupported": {func() *device {
			return statsDevice(func(int) string { return strings.Replace(goodOutput(0), "\nLinux\n", "\nOpenBSD\n", 1) })
		}, StatsUnsupported, 1},
		"windows": {func() *device {
			return &device{run: func(string, ssh.Channel) (uint32, bool) { return 9009, true }}
		}, StatsUnsupported, 1},
		"unparsable": {func() *device {
			return statsDevice(func(int) string { return "Backup started\n" })
		}, StatsUnparsable, 3},
		"refused": {func() *device { return &device{maxSessions: 1} }, StatsRefused, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := tc.d()
			e, term := statsEnv(t, d, ptrBool(true))
			seq := e.lastSeq(t)
			var s sink
			term.SetStats(t.Context(), true, s.send)
			waitFor(t, "state", func() bool { _, st := s.count(); return len(st) == 1 })
			if _, st := s.count(); st[0] != tc.want {
				t.Fatalf("state %v", st)
			}
			if cmds, _ := d.ran(); len(cmds) != tc.runs {
				t.Fatalf("ran %d", len(cmds))
			}
			term.SetStats(t.Context(), true, s.send)
			if _, st := s.count(); len(st) != 2 || st[1] != tc.want {
				t.Fatalf("again: %v", st)
			}
			time.Sleep(50 * time.Millisecond)
			if cmds, _ := d.ran(); len(cmds) != tc.runs {
				t.Fatalf("ran %d after the end", len(cmds))
			}
			evs := statsEvents(t, e, seq)
			if len(evs) != 2 || evs[1].details["reason"] != string(tc.want) ||
				evs[1].details["failures"] != float64(max(tc.runs, 1)) {
				t.Fatalf("events %v", evs)
			}
		})
	}
}

// Failures other than parsing back off, and after giveUp end as backoff,
// which turning on again restarts.
func TestStatsBackoff(t *testing.T) {
	t.Parallel()
	d := statsDevice(func(int) string { return strings.Repeat("x", statsOutputLimit+1) })
	e, term := statsEnv(t, d, ptrBool(true))
	var s sink
	term.SetStats(t.Context(), true, s.send)
	waitFor(t, "backoff", func() bool { _, st := s.count(); return len(st) == 1 })
	if _, st := s.count(); st[0] != StatsBackoff {
		t.Fatalf("state %v", st)
	}
	cmds, _ := d.ran()
	// 200 ms of failures at 10 ms, then 20 ms apart: about 10, never 1 per ms.
	if len(cmds) < 3 || len(cmds) > 30 {
		t.Fatalf("ran %d", len(cmds))
	}
	seq := e.lastSeq(t)
	term.SetStats(t.Context(), true, s.send)
	waitFor(t, "restart", func() bool { c, _ := d.ran(); return len(c) > len(cmds) })
	term.SetStats(t.Context(), false, s.send)
	waitFor(t, "end", func() bool { return len(statsEvents(t, e, seq)) == 2 })
}

// The sampler caps refuse a sampler over the user's limit.
func TestStatsLimit(t *testing.T) {
	t.Parallel()
	d := statsDevice(goodOutput)
	e, term := statsEnv(t, d, ptrBool(true))
	for range MaxStatsPerUser {
		if !e.s.statsSlots.take(e.oper) {
			t.Fatal("slot refused")
		}
	}
	var s sink
	term.SetStats(t.Context(), true, s.send)
	if _, st := s.count(); len(st) != 1 || st[0] != StatsLimit {
		t.Fatalf("states %v", st)
	}
	e.s.statsSlots.put(e.oper)
	term.SetStats(t.Context(), true, s.send)
	waitFor(t, "sample", func() bool { n, _ := s.count(); return n > 0 })

	slots := &statsSlots{byUser: map[string]int{}}
	for i := range MaxStatsSamplers {
		if !slots.take(string(rune('a' + i%26))) {
			t.Fatalf("slot %d refused", i)
		}
	}
	if slots.take("z2") {
		t.Fatal("over the server cap")
	}
}

// Turning host_stats off stops a running sampler at the next recheck; the
// terminal goes on.
func TestStatsRecheck(t *testing.T) {
	t.Parallel()
	d := statsDevice(goodOutput)
	e, term := statsEnv(t, d, ptrBool(true))
	seq := e.lastSeq(t)
	var s sink
	term.SetStats(t.Context(), true, s.send)
	waitFor(t, "sample", func() bool { n, _ := s.count(); return n > 0 })
	if err := term.Recheck(t.Context()); err != nil || !term.StatsRunning() {
		t.Fatalf("recheck: %v", err)
	}
	_, own, _ := e.inv.HostSettings(t.Context(), e.ws, e.host.ID)
	e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: own.SSHCredentialProfile.Value})
	if err := term.Recheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	if term.StatsRunning() {
		t.Fatal("still sampling")
	}
	if _, st := s.count(); len(st) != 1 || st[0] != StatsDisabled {
		t.Fatalf("states %v", st)
	}
	evs := statsEvents(t, e, seq)
	if len(evs) != 2 || evs[1].details["reason"] != "disabled" {
		t.Fatalf("events %v", evs)
	}
	select {
	case <-term.Done():
		t.Fatal("terminal ended")
	default:
	}
}

// Closing the terminal ends its statistics, their end event before the
// terminal's.
func TestStatsEndWithTerminal(t *testing.T) {
	t.Parallel()
	d := statsDevice(goodOutput)
	e, term := statsEnv(t, d, ptrBool(true))
	seq := e.lastSeq(t)
	var s sink
	term.SetStats(t.Context(), true, s.send)
	waitFor(t, "sample", func() bool { n, _ := s.count(); return n > 0 })
	if err := term.Close(EndClientClosed); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ev := range e.eventsAfter(t, seq) {
		got = append(got, ev.action+"/"+str(ev.details["phase"])+"/"+str(ev.details["reason"]))
	}
	want := "ssh.stats/start/,ssh.stats/end/terminal_closed,ssh.session/end/client_closed"
	if strings.Join(got, ",") != want {
		t.Fatalf("events %v", got)
	}
	term.SetStats(t.Context(), true, s.send)
	if term.StatsRunning() {
		t.Fatal("sampling after close")
	}
}

// Toggling off and on between samples neither resets the unparsable count
// (a forced command stops after 3 runs) nor runs the command sooner than
// the interval (security review M1, M2).
func TestStatsToggling(t *testing.T) {
	t.Parallel()
	d := statsDevice(func(int) string { return "Backup started\n" })
	e, term := statsEnv(t, d, ptrBool(true))
	e.s.statsTiming.every = 100 * time.Millisecond
	e.s.statsTiming.backoff = []time.Duration{time.Millisecond}
	e.s.statsTiming.giveUp = time.Minute
	var s sink
	start := time.Now()
	for time.Since(start) < 2*time.Second {
		term.SetStats(t.Context(), true, s.send)
		time.Sleep(5 * time.Millisecond)
		term.SetStats(t.Context(), false, s.send)
		if _, st := s.count(); len(st) > 0 {
			break
		}
	}
	cmds, _ := d.ran()
	if _, st := s.count(); len(st) == 0 || (st[0] != StatsUnparsable && st[0] != StatsLimit) {
		t.Fatalf("states %v after %d runs", st, len(cmds))
	}
	if len(cmds) > statsParseFailures {
		t.Fatalf("ran %d times", len(cmds))
	}
	// Runs at least the interval apart: 3 runs take at least 2 intervals.
	if _, st := s.count(); st[0] == StatsUnparsable && time.Since(start) < 200*time.Millisecond {
		t.Fatalf("3 runs in %v", time.Since(start))
	}
}

// Off for longer than the grace period ends the session; on again starts
// a new start and end pair.
func TestStatsGraceExpiry(t *testing.T) {
	t.Parallel()
	d := statsDevice(goodOutput)
	e, term := statsEnv(t, d, ptrBool(true))
	seq := e.lastSeq(t)
	var s sink
	term.SetStats(t.Context(), true, s.send)
	waitFor(t, "sample", func() bool { n, _ := s.count(); return n > 0 })
	term.SetStats(t.Context(), false, s.send)
	waitFor(t, "end", func() bool { return len(statsEvents(t, e, seq)) == 2 })
	term.SetStats(t.Context(), true, s.send)
	waitFor(t, "second sample", func() bool { n, _ := s.count(); return n > 1 })
	if err := term.Close(EndClientClosed); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ev := range statsEvents(t, e, seq) {
		got = append(got, str(ev.details["phase"])+"/"+str(ev.details["reason"]))
	}
	if strings.Join(got, ",") != "start/,end/off,start/,end/terminal_closed" {
		t.Fatalf("events %v", got)
	}
}

// More than maxStatsOns "on" requests a minute are refused as limit.
func TestStatsOnRequestCap(t *testing.T) {
	t.Parallel()
	d := statsDevice(goodOutput)
	_, term := statsEnv(t, d, ptrBool(false))
	var s sink
	for range maxStatsOns + 1 {
		term.SetStats(t.Context(), true, s.send)
	}
	_, st := s.count()
	if len(st) != maxStatsOns+1 || st[maxStatsOns-1] != StatsDisabled || st[maxStatsOns] != StatsLimit {
		t.Fatalf("states %v", st[len(st)-2:])
	}
}

// Detach turns running statistics off, so a detached terminal holds no
// sampler (T9.2a).
func TestStatsOffAtDetach(t *testing.T) {
	t.Parallel()
	_, term := statsEnv(t, statsDevice(goodOutput), ptrBool(true))
	var s sink
	term.SetStats(t.Context(), true, s.send)
	waitFor(t, "a sample", func() bool { n, _ := s.count(); return n > 0 })
	if !term.StatsRunning() {
		t.Fatal("statistics not running")
	}
	if err := term.Detach(t.Context()); err != nil {
		t.Fatal(err)
	}
	if term.StatsRunning() {
		t.Fatal("statistics still running after the detach")
	}
}
