package redfish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

var (
	viewPerms  = []rbac.Permission{rbac.PermView}
	powerPerms = []rbac.Permission{rbac.PermView, rbac.PermConnect, rbac.PermPower}
)

// powerHarness is a collector on a fake clock that polled A/hA/eA and
// B/hB/eB once, with a Service: viewer and oper in A, oper in B.
func powerHarness(t *testing.T) (*harness, *Service) {
	t.Helper()
	h := newHarness(t, 5*time.Minute)
	h.w.add("A", "hA", "eA")
	h.w.add("B", "hB", "eB")
	h.at(0)
	h.at(time.Minute)
	return h, newOnService(h.Collector, roles{"viewer/A": viewPerms, "oper/A": powerPerms, "oper/B": powerPerms})
}

// powerEvents returns the redfish.power events and checks each holds only
// allowlisted details and no BMC text.
func (w *world) powerEvents(t *testing.T) []audit.Event {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []audit.Event
	for _, e := range w.events {
		if e.Action != ActionPower {
			continue
		}
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), bmcText) {
			t.Fatalf("BMC text in %s", raw)
		}
		for k := range e.Details {
			if !slices.Contains([]string{"host", "system", "reset_type", "profile", "reason", "suppressed",
				"requested_workspace"}, k) {
				t.Fatalf("detail %q outside the allowlist: %s", k, raw)
			}
		}
		out = append(out, e)
	}
	return out
}

func (w *world) nresets() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.resets)
}

// TestPowerAuthz: power needs PermPower through rbac.Authorize in the
// endpoint's own workspace before the reader is called; every refusal is
// audited (T50, G3, T12).
func TestPowerAuthz(t *testing.T) {
	t.Parallel()
	h, s := powerHarness(t)
	ctx := context.Background()
	if err := s.Power(ctx, "viewer", "A", "hA", "eA", "S1", "On"); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	if err := s.Power(ctx, "stranger", "A", "hA", "eA", "S1", "On"); !errors.Is(err, rbac.ErrNotMember) {
		t.Fatalf("stranger: %v", err)
	}
	// An operator of B cannot reach A's endpoint through B.
	if err := s.Power(ctx, "oper", "B", "hA", "eA", "S1", "On"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("through B: %v", err)
	}
	if n := h.w.nresets(); n != 0 {
		t.Fatalf("%d resets", n)
	}
	evs := h.w.powerEvents(t)
	if len(evs) != 3 {
		t.Fatalf("events %+v", evs)
	}
	want := []struct{ user, ws, reason string }{{"viewer", "A", "forbidden"}, {"stranger", "", "not_member"},
		{"oper", "B", "not_found"}}
	for i, e := range evs {
		w := want[i]
		if e.UserID != w.user || e.WorkspaceID != w.ws || e.Details["reason"] != w.reason || e.Result != "failure" ||
			e.Target != "endpoint:eA" || e.Details["reset_type"] != "On" {
			t.Errorf("event %d: %+v, want %+v", i, e, w)
		}
	}
	if evs[1].Details["requested_workspace"] != "A" {
		t.Errorf("not-member event %+v", evs[1])
	}
	if err := s.Power(ctx, "oper", "A", "hA", "eA", "S1", "On"); err != nil {
		t.Fatalf("operator: %v", err)
	}
	if n := h.w.nresets(); n != 1 {
		t.Fatalf("%d resets", n)
	}
}

// TestPowerValidation: only the four reset types and a short System ID
// pass; bad values never reach the reader and are not recorded.
func TestPowerValidation(t *testing.T) {
	t.Parallel()
	h, s := powerHarness(t)
	ctx := context.Background()
	for i, tc := range []struct {
		host, ep, system, reset string
		want                    error
	}{
		{"hA", "eA", "S1", "PowerCycle", ErrInvalidPower},
		{"hA", "eA", "S1", "", ErrInvalidPower},
		{"hA", "eA", "../x", "On", ErrInvalidPower},
		{"hA", "eA", strings.Repeat("s", 65), "On", ErrInvalidPower},
		{"hA", strings.Repeat("e", 65), "S1", "On", ErrNotFound},
		{"hA", "e\x00A", "S1", "On", ErrNotFound},
		{"hA", "nope", "S1", "On", ErrNotFound},
	} {
		h.t = h.t.Add(time.Minute) // past the refusal gate and the limits
		if err := s.Power(ctx, "oper", "A", tc.host, tc.ep, tc.system, tc.reset); !errors.Is(err, tc.want) {
			t.Errorf("%d: %v, want %v", i, err, tc.want)
		}
	}
	if n := h.w.nresets(); n != 0 {
		t.Fatalf("%d resets", n)
	}
	evs := h.w.powerEvents(t)
	if len(evs) != 7 {
		t.Fatalf("%d events", len(evs))
	}
	for _, e := range evs[:4] {
		if e.Details["reason"] != "invalid" || e.Details["system"] != nil || e.Details["reset_type"] != nil {
			t.Errorf("invalid event %+v", e)
		}
	}
	for _, e := range evs[4:6] {
		if e.Target != "endpoint:" || e.Details["reason"] != "not_found" {
			t.Errorf("bad ID event %+v", e)
		}
	}
}

// TestPowerLimits: one action in flight per endpoint, one per endpoint per
// 10 s, 20 per user per minute (T5.1 item 14).
func TestPowerLimits(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 5*time.Minute)
	for i := range 22 {
		h.w.add("A", "hA", fmt.Sprintf("e%d", i))
	}
	s := newOnService(h.Collector, roles{"oper/A": powerPerms, "other/A": powerPerms})
	ctx := context.Background()
	power := func(user, ep string) error { return s.Power(ctx, user, "A", "hA", ep, "S1", "On") }

	if err := power("oper", "e0"); err != nil {
		t.Fatal(err)
	}
	h.t = h.t.Add(9 * time.Second)
	if err := power("other", "e0"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("within 10 s: %v", err)
	}
	h.t = h.t.Add(time.Second)
	if err := power("other", "e0"); err != nil {
		t.Fatalf("after 10 s: %v", err)
	}

	// In flight: another action on the endpoint is busy, even after 10 s.
	block := make(chan struct{})
	h.w.set(func() { h.w.resetBlock = block })
	done := make(chan error)
	h.t = h.t.Add(time.Minute)
	go func() { done <- power("oper", "e1") }()
	for {
		h.w.mu.Lock()
		n := len(h.w.resetCtxErr)
		h.w.mu.Unlock()
		if n == 3 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err := power("other", "e1"); !errors.Is(err, ErrBusy) {
		t.Fatalf("in flight: %v", err)
	}
	close(block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	h.w.set(func() { h.w.resetBlock = nil })

	// 20 per user per minute, over distinct endpoints; the user's first
	// action above was more than a minute ago.
	h.t = h.t.Add(time.Minute)
	for i := 2; i < 22; i++ {
		if err := power("oper", fmt.Sprintf("e%d", i)); err != nil {
			t.Fatalf("action %d: %v", i, err)
		}
	}
	if err := power("oper", "e0"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("21st in a minute: %v", err)
	}
	if err := power("other", "e0"); err != nil {
		t.Fatalf("another user: %v", err)
	}
	h.t = h.t.Add(time.Minute)
	if err := power("oper", "e1"); err != nil {
		t.Fatalf("a minute later: %v", err)
	}
}

// TestPowerAudit: success and BMC failures are always audited with the
// host's profile and a constant reason; refusals before the BMC are gated
// to one per user, workspace and reason a minute, the next carrying the
// count held back; a failed write fails the action (G4, T18).
func TestPowerAudit(t *testing.T) {
	t.Parallel()
	h, s := powerHarness(t)
	ctx := context.Background()
	if err := s.Power(ctx, "oper", "A", "hA", "eA", "S1", "GracefulRestart"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		err    error
		reason string
	}{
		{ErrResetRefused, "refused"}, {ErrNotAllowed, "not_allowed"},
		{ErrPin, "pin_unconfirmed"}, {ErrTimeout, "unreachable"}, {vault.ErrSealed, "sealed"},
		{rbac.ErrForbidden, "forbidden"}, {fmt.Errorf("%s: %w", bmcText, errors.New("x")), "error"},
		{ErrAuth, "auth_failed"},
	} {
		h.t = h.t.Add(10 * time.Second)
		h.w.set(func() { h.w.resetErr = tc.err })
		if err := s.Power(ctx, "oper", "A", "hA", "eA", "S1", "On"); !errors.Is(err, tc.err) {
			t.Errorf("%s: %v", tc.reason, err)
		}
	}
	evs := h.w.powerEvents(t)
	if len(evs) != 9 {
		t.Fatalf("%d events", len(evs))
	}
	if e := evs[0]; e.Result != "success" || e.UserID != "oper" || e.WorkspaceID != "A" || e.Target != "endpoint:eA" ||
		e.Details["host"] != "hA" || e.Details["system"] != "S1" || e.Details["reset_type"] != "GracefulRestart" ||
		e.Details["profile"] != "p-A" || e.Details["reason"] != nil {
		t.Fatalf("success %+v", e)
	}
	for i, want := range []string{"refused", "not_allowed", "pin_unconfirmed", "unreachable",
		"sealed", "forbidden", "error", "auth_failed"} {
		if e := evs[i+1]; e.Result != "failure" || e.Details["reason"] != want || e.Details["profile"] != "p-A" {
			t.Errorf("failure %d: %+v, want %s", i, e, want)
		}
	}

	// auth_failed holds the endpoint, as a poll's would: the next attempt
	// is refused without sending the credential again (T49).
	if st := h.status(t, "A", "hA", "eA"); st.State != StateAuthFailed {
		t.Fatalf("state after a reset's auth_failed: %s", st.State)
	}
	h.t = h.t.Add(time.Minute)
	n := len(h.w.resetCtxErr)
	if err := s.Power(ctx, "oper", "A", "hA", "eA", "S1", "On"); !errors.Is(err, ErrAuth) || len(h.w.resetCtxErr) != n {
		t.Fatalf("held: %v, %d resets", err, len(h.w.resetCtxErr)-n)
	}
	if e := h.w.powerEvents(t)[9]; e.Details["reason"] != "auth_failed" || e.Details["profile"] != nil {
		t.Fatalf("held event %+v", e)
	}

	// The gate: three viewer refusals in a minute write one event; the
	// next minute's carries the two held back.
	for range 3 {
		_ = s.Power(ctx, "viewer", "A", "hA", "eA", "S1", "On")
	}
	h.t = h.t.Add(time.Minute)
	_ = s.Power(ctx, "viewer", "A", "hA", "eA", "S1", "On")
	evs = h.w.powerEvents(t)[10:]
	if len(evs) != 2 || evs[0].Details["suppressed"] != nil || evs[1].Details["suppressed"] != 2 {
		t.Fatalf("gated events %+v", evs)
	}

	// A failed write fails the action.
	h.t = h.t.Add(time.Minute)
	h.w.set(func() { h.w.resetErr, h.w.auditErr = nil, errors.New("disk full") })
	if err := s.Power(ctx, "oper", "B", "hB", "eB", "S1", "On"); !errors.Is(err, ErrNotAudited) {
		t.Fatalf("unaudited: %v", err)
	}
}

// TestPowerDetached: a reset outlives a cancelled request, so a POST is
// never cut short while the BMC acts.
func TestPowerDetached(t *testing.T) {
	t.Parallel()
	h, s := powerHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Power(ctx, "oper", "A", "hA", "eA", "S1", "On"); err != nil {
		t.Fatal(err)
	}
	h.w.mu.Lock()
	defer h.w.mu.Unlock()
	if len(h.w.resetCtxErr) != 1 || h.w.resetCtxErr[0] != nil || len(h.w.events) == 0 {
		t.Fatalf("ctx errs %v", h.w.resetCtxErr)
	}
}

// TestPowerFollowUps: a power action polls the endpoint again 15 s and 60
// s later, outside its schedule; an endpoint held after auth_failed keeps
// its hold (T5.1 item 14, T49).
func TestPowerFollowUps(t *testing.T) {
	t.Parallel()
	h, s := powerHarness(t)
	ctx := context.Background()
	h.t = t0.Add(2 * time.Minute)
	if err := s.Power(ctx, "oper", "A", "hA", "eA", "S1", "On"); err != nil {
		t.Fatal(err)
	}
	calls := func(ep string) int {
		h.w.mu.Lock()
		defer h.w.mu.Unlock()
		n := 0
		for _, c := range h.w.calls {
			if c.EndpointID == ep {
				n++
			}
		}
		return n
	}
	before := calls("eA")
	for _, tc := range []struct {
		at   time.Duration
		want int
	}{{2*time.Minute + 14*time.Second, 0}, {2*time.Minute + 15*time.Second, 1},
		{2*time.Minute + 59*time.Second, 1}, {3 * time.Minute, 2}, {3*time.Minute + 30*time.Second, 2}} {
		h.at(tc.at)
		if got := calls("eA") - before; got != tc.want {
			t.Fatalf("at %v: %d follow-up polls, want %d", tc.at, got, tc.want)
		}
	}
	if calls("eB") != 1 {
		t.Fatalf("another endpoint was polled: %d", calls("eB"))
	}

	// auth_failed: the follow-ups wait for the hold.
	h.w.set(func() { h.w.errs["eB"] = ErrAuth })
	h.at(7 * time.Minute)
	if st := h.status(t, "B", "hB", "eB"); st.State != StateAuthFailed {
		t.Fatalf("state %s", st.State)
	}
	n := calls("eB")
	if err := s.Power(ctx, "oper", "B", "hB", "eB", "S1", "On"); !errors.Is(err, ErrAuth) {
		t.Fatalf("held endpoint: %v", err)
	}
	s.c.followUp("B", "hB", "eB")
	h.at(7*time.Minute + 15*time.Second)
	h.at(8 * time.Minute)
	if calls("eB") != n {
		t.Fatal("a follow-up broke the auth_failed hold")
	}
}

// TestPowerGapAfterRefusal: a reset refused before any POST does not hold
// other users off the endpoint for 10 s; one that may have posted does.
func TestPowerGapAfterRefusal(t *testing.T) {
	t.Parallel()
	h, s := powerHarness(t)
	ctx := context.Background()
	h.w.set(func() { h.w.resetErr = ErrNotAllowed })
	_ = s.Power(ctx, "oper", "A", "hA", "eA", "S1", "On")
	h.w.set(func() { h.w.resetErr = ErrResetRefused })
	if err := s.Power(ctx, "oper", "A", "hA", "eA", "S1", "On"); !errors.Is(err, ErrResetRefused) {
		t.Fatalf("after not_allowed: %v", err)
	}
	if err := s.Power(ctx, "oper", "A", "hA", "eA", "S1", "On"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("after refused: %v", err)
	}
}

// panicReader panics in Reset.
type panicReader struct{ *world }

func (panicReader) Reset(context.Context, string, Target, string, string) (string, error) {
	panic("boom")
}

// TestPowerPanic: a reader that panics frees the endpoint and the attempt
// is audited.
func TestPowerPanic(t *testing.T) {
	t.Parallel()
	h, s := powerHarness(t)
	h.reader = panicReader{h.w}
	if err := s.Power(context.Background(), "oper", "A", "hA", "eA", "S1", "On"); err == nil {
		t.Fatal("no error")
	}
	if evs := h.w.powerEvents(t); len(evs) != 1 || evs[0].Details["reason"] != "error" {
		t.Fatalf("events %+v", evs)
	}
	h.t = h.t.Add(10 * time.Second)
	h.reader = h.w
	if err := s.Power(context.Background(), "oper", "A", "hA", "eA", "S1", "On"); err != nil {
		t.Fatalf("after a panic: %v", err)
	}
}

// TestPowerClose: Close waits for an action in flight and its audit
// event, then refuses new ones.
func TestPowerClose(t *testing.T) {
	t.Parallel()
	h, s := powerHarness(t)
	block := make(chan struct{})
	h.w.set(func() { h.w.resetBlock = block })
	done := make(chan error, 1)
	go func() { done <- s.Power(context.Background(), "oper", "A", "hA", "eA", "S1", "On") }()
	for {
		h.w.mu.Lock()
		n := len(h.w.resetCtxErr)
		h.w.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Close(context.Background()) }()
	select {
	case err := <-closed:
		t.Fatalf("Close returned with an action in flight: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if evs := h.w.powerEvents(t); len(evs) != 1 || evs[0].Result != "success" {
		t.Fatalf("events %+v", evs)
	}
	if err := s.Power(context.Background(), "oper", "B", "hB", "eB", "S1", "On"); !errors.Is(err, ErrClosing) {
		t.Fatalf("after Close: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s2 := newOnService(h.Collector, roles{})
	s2.wg.Add(1)
	if err := s2.Close(ctx); err == nil {
		t.Fatal("Close ignored its context")
	}
}
