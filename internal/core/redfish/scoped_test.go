package redfish

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// scopedAuthz is a folder-scoped member of one workspace: a permission on
// each host of hosts and nothing else. Workspace-wide checks answer
// ErrScoped, as rbac does; a host outside hosts is ErrNotVisible.
type scopedAuthz struct {
	user, ws string
	hosts    map[string][]rbac.Permission
}

func (a scopedAuthz) Authorize(context.Context, string, rbac.Permission, string) error {
	return rbac.ErrScoped
}

func (a scopedAuthz) AuthorizeHost(_ context.Context, user string, p rbac.Permission, ws, host string) error {
	if user != a.user || ws != a.ws {
		return rbac.ErrNotMember
	}
	perms, ok := a.hosts[host]
	if !ok {
		return rbac.ErrNotVisible
	}
	for _, x := range perms {
		if x == p {
			return nil
		}
	}
	return rbac.ErrForbidden
}

// scopedHosts is the inventory's answer for a visible set: the IDs listed.
type scopedHosts struct {
	fakeHosts
	ids map[string]bool
}

func (h scopedHosts) VisibleHostIDs(context.Context, rbac.VisibleSet) (map[string]bool, error) {
	return h.ids, nil
}

// TestScopedStatus: a folder-scoped member reads a status only for a host
// they may see, and sees reset types only with power on that host. A hidden
// host answers ErrNotFound, as a missing one does (T10.1b2b).
func TestScopedStatus(t *testing.T) {
	t.Parallel()
	view := []rbac.Permission{rbac.PermView}
	withPower := []rbac.Permission{rbac.PermView, rbac.PermPower}
	for _, tc := range []struct {
		name  string
		hosts map[string][]rbac.Permission
		host  string
		want  error
		reset bool
	}{
		{"viewer sees host", map[string][]rbac.Permission{"hA": view}, "hA", nil, false},
		{"operator sees reset types", map[string][]rbac.Permission{"hA": withPower}, "hA", nil, true},
		{"hidden host", map[string][]rbac.Permission{"hB": withPower}, "hA", ErrNotFound, false},
		{"no grants", nil, "hA", ErrNotFound, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, 5*time.Minute)
			h.w.add("A", "hA", "eA")
			h.at(0)
			h.at(time.Minute)
			h.mu.Lock()
			for _, e := range h.entries {
				e.snap.Systems[0].ResetTypes = []string{"On", "ForceOff"}
			}
			h.mu.Unlock()
			s := NewService(h.Collector, scopedAuthz{user: "m", ws: "A", hosts: tc.hosts})
			st, err := s.Status(context.Background(), "m", "A", tc.host, "eA")
			if !errors.Is(err, tc.want) {
				t.Fatalf("Status: %v, want %v", err, tc.want)
			}
			if err == nil && (st.Snapshot == nil || (len(st.Snapshot.Systems[0].ResetTypes) > 0) != tc.reset) {
				t.Fatalf("reset types shown %v, want %v", err == nil && tc.reset, tc.reset)
			}
		})
	}
}

// TestScopedStatuses: a folder-scoped member's status table holds the rows
// of the hosts the inventory lists for the set, and nothing without a list
// or for another workspace's set.
func TestScopedStatuses(t *testing.T) {
	t.Parallel()
	_, s := powerHarness(t)
	ctx := context.Background()
	if rows, err := s.Statuses(ctx, "A", rbac.VisibleSet{}); err != nil || len(rows) != 0 {
		t.Fatalf("no hosts: %+v, %v", rows, err)
	}
	s.EnableMedia(nil, scopedHosts{ids: map[string]bool{"hA": true, "hX": true}})
	rows, err := s.Statuses(ctx, "A", rbac.VisibleSet{})
	if err != nil || len(rows) != 1 || rows[0].HostID != "hA" {
		t.Fatalf("listed host: %+v, %v", rows, err)
	}
	if rows, err := s.Statuses(ctx, "B", rbac.VisibleSet{}); err != nil || len(rows) != 0 {
		t.Fatalf("other workspace: %+v, %v", rows, err)
	}
}

// TestScopedPower: power on a host needs power on that host. A host the
// member may not see is refused as a missing one, and no reset reaches the
// BMC.
func TestScopedPower(t *testing.T) {
	t.Parallel()
	view := []rbac.Permission{rbac.PermView}
	withPower := []rbac.Permission{rbac.PermView, rbac.PermPower}
	for _, tc := range []struct {
		name   string
		hosts  map[string][]rbac.Permission
		host   string
		want   error
		resets int
	}{
		{"viewer refused", map[string][]rbac.Permission{"hA": view}, "hA", rbac.ErrForbidden, 0},
		{"hidden host refused", map[string][]rbac.Permission{"hB": withPower}, "hA", ErrNotFound, 0},
		{"operator resets", map[string][]rbac.Permission{"hA": withPower}, "hA", nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, s := powerHarness(t)
			s = NewService(s.c, scopedAuthz{user: "m", ws: "A", hosts: tc.hosts})
			err := s.Power(context.Background(), "m", "A", tc.host, "eA", "S1", "On")
			if !errors.Is(err, tc.want) {
				t.Fatalf("Power: %v, want %v", err, tc.want)
			}
			if n := h.w.nresets(); n != tc.resets {
				t.Fatalf("%d resets, want %d", n, tc.resets)
			}
		})
	}
}

// TestVisibleRows: only the rows of the listed hosts survive a scoped
// member's status table.
func TestVisibleRows(t *testing.T) {
	t.Parallel()
	rows := []Row{{HostID: "hA", EndpointID: "e1"}, {HostID: "hB", EndpointID: "e2"}, {HostID: "hA", EndpointID: "e3"}}
	for _, tc := range []struct {
		ids  map[string]bool
		want int
	}{{nil, 0}, {map[string]bool{"hC": true}, 0}, {map[string]bool{"hA": true}, 2}, {map[string]bool{"hA": true, "hB": true}, 3}} {
		if got := visibleRows(rows, tc.ids); len(got) != tc.want {
			t.Errorf("ids %v: %d rows, want %d", tc.ids, len(got), tc.want)
		}
	}
}
