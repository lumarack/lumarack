package redfish

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// roles grants each "user/workspace" a set of permissions; a user with no
// entry for a workspace is not a member.
type roles map[string][]rbac.Permission

func (r roles) Authorize(_ context.Context, user string, p rbac.Permission, ws string) error {
	perms, ok := r[user+"/"+ws]
	if !ok {
		return rbac.ErrNotMember
	}
	for _, x := range perms {
		if x == p {
			return nil
		}
	}
	return rbac.ErrForbidden
}

// TestServiceReads: reads need view in the endpoint's workspace (T5.1
// item 12), answer not-found for another workspace's or host's endpoint
// (G3, T12), and show reset types only to a user with power.
func TestServiceReads(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 5*time.Minute)
	h.w.add("A", "hA", "eA")
	h.w.add("B", "hB", "eB")
	h.at(0)
	h.at(time.Minute)
	h.mu.Lock()
	for _, e := range h.entries {
		e.snap.Systems[0].ResetTypes = []string{"On", "ForceOff"}
	}
	h.mu.Unlock()
	view := []rbac.Permission{rbac.PermView}
	power := []rbac.Permission{rbac.PermView, rbac.PermConnect, rbac.PermPower}
	s := NewService(h.Collector, roles{"viewer/A": view, "oper/A": power, "oper/B": power, "none/A": nil})
	ctx := context.Background()

	for _, tc := range []struct {
		user, ws string
		want     error
	}{{"none", "A", rbac.ErrForbidden}, {"viewer", "B", rbac.ErrNotMember}, {"stranger", "A", rbac.ErrNotMember}} {
		if _, err := s.Statuses(ctx, tc.user, tc.ws); !errors.Is(err, tc.want) {
			t.Errorf("Statuses %s/%s: %v, want %v", tc.user, tc.ws, err, tc.want)
		}
		if _, err := s.Status(ctx, tc.user, tc.ws, "h"+tc.ws, "e"+tc.ws); !errors.Is(err, tc.want) {
			t.Errorf("Status %s/%s: %v, want %v", tc.user, tc.ws, err, tc.want)
		}
	}
	// A member of B with power still cannot read A's endpoint through B.
	for _, q := range [][3]string{{"B", "hA", "eA"}, {"B", "hB", "eA"}, {"A", "hB", "eB"}} {
		user := "oper"
		if _, err := s.Status(ctx, user, q[0], q[1], q[2]); err == nil {
			t.Errorf("%s reads %v", user, q)
		}
	}

	rows, err := s.Statuses(ctx, "viewer", "A")
	if err != nil {
		t.Fatal(err)
	}
	want := Row{HostID: "hA", EndpointID: "eA", State: StateOK, Power: PowerOn, Health: HealthOK, Alerts: 1,
		CollectedAt: t0.Add(time.Minute)}
	if len(rows) != 1 || rows[0] != want {
		t.Fatalf("rows %+v, want %+v", rows, want)
	}
	st, err := s.Status(ctx, "viewer", "A", "hA", "eA")
	if err != nil || st.Snapshot.Systems[0].ResetTypes != nil {
		t.Fatalf("viewer status %+v, %v", st, err)
	}
	st, err = s.Status(ctx, "oper", "A", "hA", "eA")
	if err != nil || len(st.Snapshot.Systems[0].ResetTypes) != 2 {
		t.Fatalf("operator status %+v, %v", st, err)
	}
	// Hiding works on a copy: the cache keeps the reset types.
	if st := h.status(t, "A", "hA", "eA"); len(st.Snapshot.Systems[0].ResetTypes) != 2 {
		t.Fatalf("cache lost reset types: %+v", st.Snapshot.Systems[0])
	}
}

// TestServiceAuthzError: a power check that fails for a reason other than
// a refusal fails the read closed, not read as a missing permission.
func TestServiceAuthzError(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 5*time.Minute)
	h.w.add("A", "hA", "eA")
	h.at(0)
	h.at(time.Minute)
	boom := errors.New("db down")
	s := NewService(h.Collector, failPower{boom})
	if st, err := s.Status(context.Background(), "u", "A", "hA", "eA"); !errors.Is(err, boom) || st.Snapshot != nil {
		t.Fatalf("Status: %+v, %v", st, err)
	}
}

// failPower grants view and fails every power check with err.
type failPower struct{ err error }

func (f failPower) Authorize(_ context.Context, _ string, p rbac.Permission, _ string) error {
	if p == rbac.PermView {
		return nil
	}
	return f.err
}

// TestSummary: power and health are the worst known values; alerts are
// counted over Systems and Chassis.
func TestSummary(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		snap          Snapshot
		power, health string
		alerts        int
	}{
		{"empty", Snapshot{}, Unknown, Unknown, 0},
		{"unknown loses", Snapshot{Systems: []System{{PowerState: Unknown}, {PowerState: PowerOn, Health: HealthOK}}},
			PowerOn, HealthOK, 0},
		{"off wins", Snapshot{Systems: []System{{PowerState: PowerOn}, {PowerState: PowerOff}, {PowerState: PowerPaused}}},
			PowerOff, Unknown, 0},
		{"rollup and chassis", Snapshot{
			Systems: []System{{PowerState: PowerOn, Health: HealthOK, HealthRollup: HealthWarning,
				Conditions: []Condition{{}, {}}}},
			Chassis: []Chassis{{Health: HealthOK, Conditions: []Condition{{}}}, {HealthRollup: HealthCritical}}},
			PowerOn, HealthCritical, 3},
	} {
		p, hl, n := tc.snap.Summary()
		if p != tc.power || hl != tc.health || n != tc.alerts {
			t.Errorf("%s: %q %q %d, want %q %q %d", tc.name, p, hl, n, tc.power, tc.health, tc.alerts)
		}
	}
}
