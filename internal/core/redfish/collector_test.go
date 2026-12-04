package redfish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// world is a fake inventory, pin store, profile store, vault, audit log
// and BMC fleet behind one lock.
type world struct {
	mu       sync.Mutex
	eps      []inventory.BMCEndpoint
	pins     map[string]error  // endpoint ID: ErrPinUnconfirmed or ErrPinChanged
	fps      map[string]string // endpoint ID: fingerprint, default "fp"
	profiles map[string]credential.Profile
	assigned map[string]string // host ID: profile ID
	sealed   bool
	vaultErr error
	events   []audit.Event

	// Collect behaviour.
	errs     map[string]error // endpoint ID: error to return
	block    chan struct{}    // when set, Collect waits on it
	calls    []Target
	inFlight map[string]int
	maxConc  int
	overlap  bool

	// Reset behaviour.
	resetErr    error
	resetBlock  chan struct{}
	resets      []string
	resetCtxErr []error
	auditErr    error
}

func newWorld() *world {
	return &world{pins: map[string]error{}, fps: map[string]string{}, profiles: map[string]credential.Profile{},
		assigned: map[string]string{}, errs: map[string]error{}, inFlight: map[string]int{}}
}

// add adds a pinned BMC endpoint ep on host h in ws, with profile p.
func (w *world) add(ws, h, ep string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.eps = append(w.eps, inventory.BMCEndpoint{WorkspaceID: ws, HostID: h, EndpointID: ep, Address: "10.0.0.1", Port: 443})
	w.assigned[h] = "p-" + ws
	if _, ok := w.profiles["p-"+ws]; !ok {
		w.profiles["p-"+ws] = credential.Profile{ID: "p-" + ws, WorkspaceID: ws, Username: "root",
			CreatedAt: time.Unix(1, 0)}
	}
}

func (w *world) BMCEndpoints(context.Context) ([]inventory.BMCEndpoint, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]inventory.BMCEndpoint(nil), w.eps...), nil
}

func (w *world) HostSettings(_ context.Context, _, host string) (org.Settings, org.ResolvedSettings, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var res org.ResolvedSettings
	if p, ok := w.assigned[host]; ok && p != "" {
		res.BMCCredentialProfile.Value = &p
	}
	return org.Settings{}, res, nil
}

func (w *world) Profile(_ context.Context, ws, id string) (credential.Profile, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	p, ok := w.profiles[id]
	if !ok || p.WorkspaceID != ws {
		return credential.Profile{}, credential.ErrNotFound
	}
	return p, nil
}

func (w *world) PinState(_ context.Context, _, _, ep string) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.pins[ep]; err != nil {
		return "", err
	}
	if fp, ok := w.fps[ep]; ok {
		return fp, nil
	}
	return "fp", nil
}

func (w *world) Status(context.Context) (vault.Status, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.vaultErr != nil {
		return vault.Status{}, w.vaultErr
	}
	if w.sealed {
		return vault.Status{State: vault.StateSealed}, nil
	}
	return vault.Status{State: vault.StateUnsealed}, nil
}

func (w *world) Append(_ context.Context, e audit.Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.auditErr != nil {
		return w.auditErr
	}
	w.events = append(w.events, e)
	return nil
}

// bmcText is BMC content that must never reach the audit log.
const bmcText = "PSU-LOST-BMC-TEXT"

func (w *world) Collect(ctx context.Context, t Target) (Snapshot, error) {
	w.mu.Lock()
	w.calls = append(w.calls, t)
	w.inFlight[t.EndpointID]++
	if w.inFlight[t.EndpointID] > 1 {
		w.overlap = true
	}
	n := 0
	for _, v := range w.inFlight {
		n += v
	}
	w.maxConc = max(w.maxConc, n)
	block, err := w.block, w.errs[t.EndpointID]
	w.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
		}
	}
	w.mu.Lock()
	w.inFlight[t.EndpointID]--
	w.mu.Unlock()
	if err != nil {
		return Snapshot{}, err
	}
	v := 40.0
	return Snapshot{Systems: []System{{ID: "S1", PowerState: PowerOn, Health: HealthOK,
		Conditions: []Condition{{Severity: "Warning", Message: bmcText}}}},
		Chassis: []Chassis{{ID: "C1", Temperatures: []Reading{{Name: "Inlet", Value: &v}}}}}, nil
}

// Reset acts like the real reader after its connect check: an endpoint
// the inventory does not hold under the target's workspace and host is
// ErrNotBMC.
func (w *world) Reset(ctx context.Context, _ string, t Target, system, resetType string) (string, error) {
	w.mu.Lock()
	found := false
	for _, e := range w.eps {
		found = found || (e.WorkspaceID == t.WorkspaceID && e.HostID == t.HostID && e.EndpointID == t.EndpointID)
	}
	w.resetCtxErr = append(w.resetCtxErr, ctx.Err())
	block, err, profile := w.resetBlock, w.resetErr, w.assigned[t.HostID]
	w.mu.Unlock()
	if !found {
		return "", ErrNotBMC
	}
	if block != nil {
		<-block
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err != nil {
		return profile, err
	}
	w.resets = append(w.resets, t.EndpointID+":"+system+":"+resetType)
	return profile, nil
}

func (w *world) set(fn func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	fn()
}

func (w *world) ncalls() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.calls)
}

func (w *world) nevents() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.events)
}

// harness is a collector on a fake clock.
type harness struct {
	*Collector
	w *world
	t time.Time
}

var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func newHarness(t *testing.T, interval time.Duration) *harness {
	t.Helper()
	w := newWorld()
	c, err := New(Config{Interval: interval, Reader: w, Pins: w, Endpoints: w, Profiles: w, Vault: w, Audit: w})
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{Collector: c, w: w, t: t0}
	c.now = func() time.Time { return h.t }
	// The midpoint: no first-poll offset beyond half the spread, and
	// jitter that leaves a wait unchanged.
	c.rnd = func(n int64) int64 { return n / 2 }
	return h
}

// at moves the clock to t0+d, runs one step and waits for its polls.
func (h *harness) at(d time.Duration) {
	h.t = t0.Add(d)
	h.step(context.Background())
	h.wg.Wait()
}

func (h *harness) status(t *testing.T, ws, host, ep string) Status {
	t.Helper()
	st, err := h.lookup(ws, host, ep)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestValidInterval(t *testing.T) {
	t.Parallel()
	for d, ok := range map[time.Duration]bool{0: true, time.Minute: true, 5 * time.Minute: true, 24 * time.Hour: true,
		59 * time.Second: false, 25 * time.Hour: false, -time.Minute: false} {
		if ValidInterval(d) != ok {
			t.Errorf("ValidInterval(%v) = %v", d, !ok)
		}
	}
	if _, err := New(Config{Interval: 30 * time.Second}); !errors.Is(err, ErrInterval) {
		t.Fatalf("err %v", err)
	}
}

// TestIntervalZero: an interval of 0 never polls.
func TestIntervalZero(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 0)
	h.w.add("ws", "h1", "e1")
	done := make(chan struct{})
	go func() { h.Run(t.Context()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	if h.w.ncalls() != 0 || len(h.statuses("ws")) != 0 {
		t.Fatal("polled with interval 0")
	}
}

// TestJitter: first polls spread over [0, min(interval, 60 s)) after
// unseal, from rnd; later polls are due every interval ± 10 %.
func TestJitter(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 5*time.Minute)
	var asked []int64
	i := int64(0)
	h.rnd = func(n int64) int64 {
		asked = append(asked, n)
		i++
		return n * (i%19 + 1) / 20
	}
	for k := range 20 {
		h.w.add("ws", "h", fmt.Sprintf("e%02d", k))
	}
	h.at(0)
	seen := map[time.Time]bool{}
	for _, st := range h.statuses("ws") {
		if st.NextDue.Before(t0) || !st.NextDue.Before(t0.Add(time.Minute)) {
			t.Fatalf("first poll at %v", st.NextDue.Sub(t0))
		}
		seen[st.NextDue] = true
	}
	if len(seen) < 15 {
		t.Fatalf("first polls not spread: %d distinct", len(seen))
	}
	if asked[0] != int64(time.Minute) {
		t.Fatalf("spread %v", time.Duration(asked[0]))
	}
	h.at(time.Minute)
	h.at(time.Minute + time.Second) // past the 16-poll cap
	if h.w.ncalls() != 20 {
		t.Fatalf("%d polls in the first minute", h.w.ncalls())
	}
	for _, st := range h.statuses("ws") {
		d := st.NextDue.Sub(st.LastAttempt)
		if d < 270*time.Second || d > 330*time.Second {
			t.Fatalf("next poll after %v", d)
		}
	}
	// A short interval spreads first polls over the interval only.
	h2 := newHarness(t, time.Minute)
	h2.rnd = func(n int64) int64 { asked = append(asked, n); return n - 1 }
	h2.w.add("ws", "h", "e")
	h2.at(0)
	if got := asked[len(asked)-1]; got != int64(time.Minute) {
		t.Fatalf("spread %v", time.Duration(got))
	}
	// The real source stays in range.
	for range 1000 {
		if v := cryptoRand(10); v < 0 || v >= 10 {
			t.Fatalf("cryptoRand %d", v)
		}
	}
}

// TestBackoff: failures double the wait up to an hour; success resets it;
// auth_failed holds at an hour until the profile's secret changes;
// no_redfish waits 6 h.
func TestBackoff(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 5*time.Minute)
	h.w.add("ws", "h", "e")
	h.w.set(func() { h.w.errs["e"] = ErrUnreachable })
	h.at(0)
	now := 30 * time.Second
	h.at(now) // first poll
	for _, want := range []time.Duration{10, 20, 40, 60, 60} {
		st := h.status(t, "ws", "h", "e")
		if st.State != StateUnreachable || st.NextDue.Sub(st.LastAttempt) != want*time.Minute {
			t.Fatalf("state %s, wait %v, want %v", st.State, st.NextDue.Sub(st.LastAttempt), want*time.Minute)
		}
		before := h.w.ncalls()
		h.at(st.NextDue.Sub(t0) - time.Second)
		if h.w.ncalls() != before {
			t.Fatal("polled before due")
		}
		now = st.NextDue.Sub(t0)
		h.at(now)
	}
	h.w.set(func() { delete(h.w.errs, "e") })
	h.at(now + time.Hour)
	if st := h.status(t, "ws", "h", "e"); st.State != StateOK || st.NextDue.Sub(st.LastAttempt) != 5*time.Minute {
		t.Fatalf("after success: %s, %v", st.State, st.NextDue.Sub(st.LastAttempt))
	}

	// auth_failed: an hour at once, and again; a new secret ends the hold.
	h.w.set(func() { h.w.errs["e"] = ErrAuth })
	now += time.Hour + 5*time.Minute
	h.at(now)
	for range 2 {
		st := h.status(t, "ws", "h", "e")
		if st.State != StateAuthFailed || st.NextDue.Sub(st.LastAttempt) != time.Hour {
			t.Fatalf("auth_failed: %s, %v", st.State, st.NextDue.Sub(st.LastAttempt))
		}
		before := h.w.ncalls()
		h.at(now + 59*time.Minute)
		if h.w.ncalls() != before {
			t.Fatal("auth_failed polled within the hour")
		}
		now += time.Hour
		h.at(now)
	}
	h.w.set(func() {
		p := h.w.profiles["p-ws"]
		r := t0.Add(now)
		p.RotatedAt = &r
		h.w.profiles["p-ws"] = p
		delete(h.w.errs, "e")
	})
	now += refreshEvery
	h.at(now) // reads the new key
	if st := h.status(t, "ws", "h", "e"); st.State != StateUnknown || st.NextDue.Sub(t0.Add(now)) >= time.Minute {
		t.Fatalf("after rotation: %s, due in %v", st.State, st.NextDue.Sub(t0.Add(now)))
	}
	h.at(now + time.Minute)
	if st := h.status(t, "ws", "h", "e"); st.State != StateOK {
		t.Fatalf("after rotation: %s", st.State)
	}

	// no_redfish waits 6 h.
	h.w.set(func() { h.w.errs["e"] = ErrNoRedfish })
	now += time.Minute + 5*time.Minute
	h.at(now)
	if st := h.status(t, "ws", "h", "e"); st.State != StateNoRedfish || st.NextDue.Sub(st.LastAttempt) != 6*time.Hour {
		t.Fatalf("no_redfish: %s, %v", st.State, st.NextDue.Sub(st.LastAttempt))
	}

	// No wait is shorter than a long interval.
	h2 := newHarness(t, 2*time.Hour)
	for s, want := range map[State]time.Duration{StateUnreachable: 2 * time.Hour, StateAuthFailed: 2 * time.Hour,
		StateNoRedfish: 6 * time.Hour} {
		if got := h2.wait(s, 1); got != want {
			t.Errorf("wait(%s) = %v, want %v", s, got, want)
		}
	}
	if got := h2.wait(StateTimeout, 60); got != 2*time.Hour {
		t.Errorf("wait after 60 failures %v", got)
	}
}

// TestSealed: no Collect while sealed, the cache is cleared on seal, and
// the first polls after unseal are spread from the unseal.
func TestSealed(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 5*time.Minute)
	h.w.add("ws", "h", "e")
	h.w.set(func() { h.w.sealed = true })
	h.at(0)
	h.at(time.Hour)
	if h.w.ncalls() != 0 || len(h.statuses("ws")) != 0 {
		t.Fatal("collected while sealed")
	}
	h.w.set(func() { h.w.sealed = false })
	h.at(2 * time.Hour)
	if st := h.status(t, "ws", "h", "e"); st.NextDue != t0.Add(2*time.Hour+30*time.Second) {
		t.Fatalf("first poll due %v after unseal", st.NextDue.Sub(t0.Add(2*time.Hour)))
	}
	h.at(2*time.Hour + 30*time.Second)
	if st := h.status(t, "ws", "h", "e"); st.State != StateOK || st.Snapshot == nil {
		t.Fatalf("state %s", st.State)
	}
	h.w.set(func() { h.w.sealed = true })
	h.at(3 * time.Hour)
	if len(h.statuses("ws")) != 0 {
		t.Fatal("cache kept while sealed")
	}
	if h.w.ncalls() != 1 {
		t.Fatalf("%d polls", h.w.ncalls())
	}
	// A poll that meets a seal records nothing.
	h.w.set(func() { h.w.sealed = false; h.w.errs["e"] = vault.ErrSealed })
	h.at(4 * time.Hour)
	h.at(4*time.Hour + time.Minute)
	if st := h.status(t, "ws", "h", "e"); st.State != StateUnknown || st.Snapshot != nil {
		t.Fatalf("after a sealed poll: %s", st.State)
	}
}

// TestPinAndEndpointChanges: an endpoint without a confirmed pin or a
// profile is never polled; a changed pin, fingerprint, address or port
// drops the snapshot; a removed endpoint leaves the cache.
func TestPinAndEndpointChanges(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 5*time.Minute)
	h.w.add("ws", "h", "e")
	h.w.add("ws", "h2", "unpinned")
	h.w.add("ws", "h3", "noprofile")
	h.w.set(func() {
		h.w.pins["unpinned"] = ErrPinUnconfirmed
		h.w.assigned["h3"] = ""
	})
	h.at(0)
	h.at(time.Minute)
	if h.w.ncalls() != 1 || h.w.calls[0].EndpointID != "e" || h.w.calls[0].Fingerprint != "fp" ||
		h.w.calls[0].ProfileID != "p-ws" {
		t.Fatalf("calls %+v", h.w.calls)
	}
	for ep, want := range map[string]State{"unpinned": StatePinUnconfirmed, "noprofile": StateNoProfile} {
		host := map[string]string{"unpinned": "h2", "noprofile": "h3"}[ep]
		if st := h.status(t, "ws", host, ep); st.State != want || st.Snapshot != nil {
			t.Fatalf("%s: %s", ep, st.State)
		}
	}
	ok := func(d time.Duration) {
		t.Helper()
		h.at(d)
		if st := h.status(t, "ws", "h", "e"); st.State != StateOK || st.Snapshot == nil {
			t.Fatalf("state %s", st.State)
		}
	}
	dropped := func(d time.Duration, want State) {
		t.Helper()
		h.at(d)
		if st := h.status(t, "ws", "h", "e"); st.State != want || st.Snapshot != nil || !st.CollectedAt.IsZero() {
			t.Fatalf("state %s, snapshot %v", st.State, st.Snapshot != nil)
		}
	}
	h.w.set(func() { h.w.pins["e"] = ErrPinChanged })
	dropped(time.Minute+refreshEvery, StatePinChanged)
	before := h.w.ncalls()
	h.at(time.Hour)
	if h.w.ncalls() != before {
		t.Fatal("polled with a changed pin")
	}
	h.w.set(func() { delete(h.w.pins, "e"); h.w.fps["e"] = "fp2" })
	dropped(2*time.Hour, StateUnknown)
	ok(2*time.Hour + time.Minute)
	if h.w.calls[len(h.w.calls)-1].Fingerprint != "fp2" {
		t.Fatal("polled with the old fingerprint")
	}
	for i, change := range []func(e *inventory.BMCEndpoint){
		func(e *inventory.BMCEndpoint) { e.Address = "10.0.0.2" },
		func(e *inventory.BMCEndpoint) { e.Port = 8443 },
	} {
		h.w.set(func() { change(&h.w.eps[0]) })
		at := time.Duration(3+i) * time.Hour
		dropped(at, StateUnknown)
		ok(at + time.Minute)
	}
	// Collect refusing the pin drops the snapshot at once.
	h.w.set(func() { h.w.errs["e"] = ErrPin })
	h.at(10 * time.Hour)
	if st := h.status(t, "ws", "h", "e"); st.Snapshot != nil {
		t.Fatal("snapshot kept after ErrPin")
	}
	h.w.set(func() { h.w.eps = h.w.eps[1:] })
	h.at(11 * time.Hour)
	if _, err := h.lookup("ws", "h", "e"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removed endpoint: %v", err)
	}
}

// TestKeyChangeDuringPoll: a result for an old key is discarded.
func TestKeyChangeDuringPoll(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 5*time.Minute)
	h.w.add("ws", "h", "e")
	h.at(0)
	block := make(chan struct{})
	h.w.set(func() { h.w.block = block })
	h.t = t0.Add(time.Minute)
	h.step(context.Background())
	h.w.set(func() { h.w.fps["e"] = "fp2" })
	h.t = t0.Add(2 * time.Minute)
	h.step(context.Background()) // new key, old poll still running
	close(block)
	h.wg.Wait()
	if st := h.status(t, "ws", "h", "e"); st.Snapshot != nil || st.State != StateUnknown {
		t.Fatalf("old key's result kept: %s", st.State)
	}
}

// TestStale: a snapshot is stale once older than 2 × interval + 1 min,
// and still shown.
func TestStale(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 5*time.Minute)
	h.w.add("ws", "h", "e")
	h.at(0)
	h.at(30 * time.Second)
	h.w.set(func() { h.w.errs["e"] = ErrTimeout })
	limit := 30*time.Second + 11*time.Minute
	h.t = t0.Add(limit)
	if st := h.status(t, "ws", "h", "e"); st.Stale {
		t.Fatal("stale at the limit")
	}
	h.t = t0.Add(limit + time.Nanosecond)
	st := h.status(t, "ws", "h", "e")
	if !st.Stale || st.Snapshot == nil {
		t.Fatalf("stale %v, snapshot %v", st.Stale, st.Snapshot != nil)
	}
	if st.CollectedAt != t0.Add(30*time.Second) {
		t.Fatalf("collected at %v", st.CollectedAt)
	}
}

// TestConcurrency: at most 16 polls in flight, and never two for one
// endpoint.
func TestConcurrency(t *testing.T) {
	t.Parallel()
	h := newHarness(t, time.Minute)
	for k := range 40 {
		h.w.add("ws", "h", fmt.Sprintf("e%02d", k))
	}
	block := make(chan struct{})
	h.w.set(func() { h.w.block = block })
	h.at(0)
	h.t = t0.Add(time.Minute)
	h.step(context.Background())
	waitFor(t, func() bool { return h.w.ncalls() == maxConcurrent })
	// Due again, while still in flight.
	for i := 2; i < 10; i++ {
		h.t = t0.Add(time.Duration(i) * time.Minute)
		h.step(context.Background())
	}
	if n := h.w.ncalls(); n != maxConcurrent {
		t.Fatalf("%d polls started", n)
	}
	close(block)
	h.wg.Wait()
	h.at(20 * time.Minute)
	h.at(21 * time.Minute)
	h.w.mu.Lock()
	defer h.w.mu.Unlock()
	if h.w.maxConc > maxConcurrent || h.w.overlap {
		t.Fatalf("max %d in flight, overlap %v", h.w.maxConc, h.w.overlap)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(time.Millisecond)
	}
}

// TestWorkspaceScoping: the cache answers only for the workspace and host
// an endpoint belongs to (G3, T12), and a reader gets a copy.
func TestWorkspaceScoping(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 5*time.Minute)
	h.w.add("A", "hA", "eA")
	h.w.add("B", "hB", "eB")
	h.at(0)
	h.at(time.Minute)
	if sts := h.statuses("A"); len(sts) != 1 || sts[0].EndpointID != "eA" {
		t.Fatalf("A sees %+v", sts)
	}
	if sts := h.statuses("C"); len(sts) != 0 {
		t.Fatalf("C sees %+v", sts)
	}
	for _, q := range [][3]string{{"B", "hA", "eA"}, {"A", "hB", "eA"}, {"A", "hA", "eB"}, {"B", "hB", "eA"}} {
		if _, err := h.lookup(q[0], q[1], q[2]); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%v: %v", q, err)
		}
	}
	st := h.status(t, "A", "hA", "eA")
	st.Snapshot.Systems[0].ID = "changed"
	*st.Snapshot.Chassis[0].Temperatures[0].Value = 999
	again := h.status(t, "A", "hA", "eA")
	if again.Snapshot.Systems[0].ID != "S1" || *again.Snapshot.Chassis[0].Temperatures[0].Value != 40 {
		t.Fatal("a reader changed the cache")
	}
}

// TestAudit: redfish.collect on state changes only, with no user and only
// IDs and constant states.
func TestAudit(t *testing.T) {
	t.Parallel()
	h := newHarness(t, time.Minute)
	h.w.add("ws", "h", "e")
	h.w.add("ws", "h2", "unpinned")
	h.w.set(func() { h.w.pins["unpinned"] = ErrPinUnconfirmed })
	h.at(0)
	if h.w.nevents() != 1 {
		t.Fatalf("%d events after the first read", h.w.nevents())
	}
	steps := []struct {
		err  error
		want int
	}{{nil, 2}, {nil, 2}, {nil, 2}, {ErrUnreachable, 3}, {ErrUnreachable, 3}, {ErrTimeout, 4}, {nil, 5}}
	now := time.Duration(0)
	for i, s := range steps {
		h.w.set(func() {
			h.w.errs["e"] = s.err
			if s.err == nil {
				delete(h.w.errs, "e")
			}
		})
		now += 2 * time.Hour
		h.at(now)
		if h.w.nevents() != s.want {
			t.Fatalf("step %d: %d events, want %d", i, h.w.nevents(), s.want)
		}
	}
	h.w.mu.Lock()
	events := append([]audit.Event(nil), h.w.events...)
	h.w.mu.Unlock()
	transitions := []string{"unknown>pin_unconfirmed", "unknown>ok", "ok>unreachable", "unreachable>timeout",
		"timeout>ok"}
	for i, ev := range events {
		if ev.Action != "redfish.collect" || ev.UserID != "" || ev.WorkspaceID != "ws" ||
			!strings.HasPrefix(ev.Target, "endpoint:") {
			t.Fatalf("event %+v", ev)
		}
		if len(ev.Details) != 4 {
			t.Fatalf("details %v", ev.Details)
		}
		if got := fmt.Sprint(ev.Details["from"], ">", ev.Details["to"]); got != transitions[i] {
			t.Fatalf("event %d: %s, want %s", i, got, transitions[i])
		}
	}
	if events[1].Details["profile"] != "p-ws" || events[1].Details["host"] != "h" || events[1].Result != "success" ||
		events[2].Result != "failure" {
		t.Fatalf("event %+v", events[1])
	}
	raw, _ := json.Marshal(events)
	for _, never := range []string{bmcText, "10.0.0.1", "root", "fp", "redfish/v1", "http"} {
		if strings.Contains(string(raw), never) {
			t.Fatalf("audit holds %q: %s", never, raw)
		}
	}
	// A key change alone is not a state change.
	h.w.set(func() { h.w.fps["e"] = "fp2" })
	now += 2 * time.Hour
	h.at(now)
	h.at(now + time.Minute)
	if h.w.nevents() != 5 {
		t.Fatalf("%d events after a key change", h.w.nevents())
	}
}

// TestHoldSurvives: neither a vault status error nor a poll that asks for
// a re-read with an unchanged key polls an auth_failed endpoint before its
// hour (T49).
func TestHoldSurvives(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 5*time.Minute)
	h.w.add("ws", "h", "e")
	h.w.set(func() { h.w.errs["e"] = ErrAuth })
	h.at(0)
	h.at(30 * time.Second)
	if st := h.status(t, "ws", "h", "e"); st.State != StateAuthFailed {
		t.Fatalf("state %s", st.State)
	}
	h.w.set(func() { h.w.vaultErr = errors.New("database is locked") })
	h.at(time.Minute)
	h.w.set(func() { h.w.vaultErr = nil })
	h.at(2 * time.Minute)
	h.at(3 * time.Minute)
	if h.w.ncalls() != 1 {
		t.Fatalf("%d polls after a vault status error", h.w.ncalls())
	}
	if st := h.status(t, "ws", "h", "e"); st.State != StateAuthFailed {
		t.Fatalf("state %s after a vault status error", st.State)
	}
	// ErrPin with a key that stays the same keeps the hour.
	h.w.set(func() { h.w.errs["e"] = ErrPin })
	h.at(time.Hour + 30*time.Second)
	if h.w.ncalls() != 2 {
		t.Fatalf("%d polls", h.w.ncalls())
	}
	h.w.set(func() { h.w.errs["e"] = ErrAuth })
	for m := 2; m < 60; m += 5 {
		h.at(time.Hour + time.Duration(m)*time.Minute)
	}
	if h.w.ncalls() != 2 {
		t.Fatalf("%d polls within the hour after ErrPin", h.w.ncalls())
	}
}

// TestForcedRefreshGap: polls asking for a re-read cannot make the
// polled set be read more than once per minForcedGap.
func TestForcedRefreshGap(t *testing.T) {
	t.Parallel()
	h := newHarness(t, time.Minute)
	reads := 0
	h.eps = countingEndpoints{h.w, &reads}
	h.w.add("ws", "h", "e")
	h.at(0)
	for i := 1; i <= 10; i++ {
		h.mu.Lock()
		h.refresh = true
		h.mu.Unlock()
		h.at(time.Duration(i) * time.Second)
	}
	if reads != 3 { // at 0 s, 5 s and 10 s
		t.Fatalf("%d reads in 10 s", reads)
	}
}

type countingEndpoints struct {
	*world
	n *int
}

func (c countingEndpoints) BMCEndpoints(ctx context.Context) ([]inventory.BMCEndpoint, error) {
	*c.n++
	return c.world.BMCEndpoints(ctx)
}

// TestReadSetTimeout: a read of the polled set that runs out of time stops
// observing at once and drops no entry it did not reach.
func TestReadSetTimeout(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 5*time.Minute)
	h.w.add("A", "hA", "eA")
	h.at(0)
	h.w.add("A", "hA", "eB")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !h.readSet(ctx, h.t) {
		t.Fatal("the list was read")
	}
	if _, err := h.lookup("A", "hA", "eA"); err != nil {
		t.Fatalf("eA dropped: %v", err)
	}
	if _, err := h.lookup("A", "hA", "eB"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("eB observed after the deadline: %v", err)
	}
}

// statuses returns the full status of every endpoint of ws, by host and
// endpoint.
func (h *harness) statuses(ws string) []Status {
	out := []Status{}
	for _, r := range h.rows(ws) {
		if st, err := h.lookup(ws, r.HostID, r.EndpointID); err == nil {
			out = append(out, st)
		}
	}
	return out
}
