package redfish

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
)

// fakeSettings answers the BMC actions setting for every host.
type fakeSettings struct {
	on  *bool
	err error
}

func (f fakeSettings) HostSettings(context.Context, string, string) (org.Settings, org.ResolvedSettings, error) {
	var r org.ResolvedSettings
	r.BMCActions.Value = f.on
	return org.Settings{}, r, f.err
}

// newOnService is NewService where BMC power actions and virtual media are
// turned on for every host.
func newOnService(c *Collector, authz Authorizer) *Service {
	s := NewService(c, authz)
	on := true
	s.UseSettings(fakeSettings{on: &on})
	return s
}

// TestActionsOff (T219): no power action and no virtual media call reaches a
// BMC unless the host's settings turn them on; each refusal is audited, and
// the status offers nothing.
func TestActionsOff(t *testing.T) {
	t.Parallel()
	off := false
	broken := errors.New("database is closed")
	for _, tc := range []struct {
		name     string
		settings HostSettings
		want     error
		reason   string
	}{
		{"no settings", nil, ErrActionsOff, "actions_off"},
		{"never set", fakeSettings{}, ErrActionsOff, "actions_off"},
		{"off", fakeSettings{on: &off}, ErrActionsOff, "actions_off"},
		{"host is gone", fakeSettings{err: inventory.ErrNotFound}, ErrNotFound, "not_found"},
		{"cannot be read", fakeSettings{err: broken}, broken, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, s := powerHarness(t)
			h.mu.Lock()
			for _, e := range h.entries {
				e.snap.Systems[0].ResetTypes = []string{"On", "ForceOff"}
			}
			h.mu.Unlock()
			s.UseSettings(tc.settings)
			m := &fakeMedia{w: h.w}
			s.EnableMedia(&fakeTokens{}, fakeHosts{})
			s.media = m
			ctx := context.Background()

			for _, reset := range []string{"On", "ForceOff"} {
				if err := s.Power(ctx, "oper", "A", "hA", "eA", "S1", reset); !errors.Is(err, tc.want) {
					t.Fatalf("Power %s: %v", reset, err)
				}
			}
			if n := h.w.nresets(); n != 0 {
				t.Fatalf("%d resets", n)
			}
			evs := h.w.powerEvents(t)
			if len(evs) == 0 || evs[0].Result == "success" {
				t.Fatalf("events %+v", evs)
			}
			if tc.reason != "" && evs[0].Details["reason"] != tc.reason {
				t.Fatalf("reason %v", evs[0].Details["reason"])
			}
			if _, err := s.MediaSlots(ctx, "oper", "A", "hA", "eA", "S1"); !errors.Is(err, tc.want) {
				t.Fatalf("MediaSlots: %v", err)
			}
			if _, err := s.InsertMedia(ctx, "oper", "A", "hA", "eA", libInsert); !errors.Is(err, tc.want) {
				t.Fatalf("InsertMedia: %v", err)
			}
			if err := s.EjectMedia(ctx, "oper", "A", "hA", "eA", "S1", "1"); !errors.Is(err, tc.want) {
				t.Fatalf("EjectMedia: %v", err)
			}
			if err := s.BootMedia(ctx, "oper", "A", "hA", "eA", "S1", "host-A"); !errors.Is(err, tc.want) {
				t.Fatalf("BootMedia: %v", err)
			}
			if len(m.calls) != 0 {
				t.Fatalf("calls %v", m.calls)
			}

			st, err := s.Status(ctx, "oper", "A", "hA", "eA")
			if !errors.Is(tc.want, ErrActionsOff) {
				if !errors.Is(err, tc.want) {
					t.Fatalf("Status: %v", err)
				}
				return
			}
			if err != nil || !st.ActionsOff || len(st.Snapshot.Systems[0].ResetTypes) != 0 {
				t.Fatalf("status %+v, %v", st, err)
			}
			// A viewer has no use for the line that says they are off.
			if st, err := s.Status(ctx, "viewer", "A", "hA", "eA"); err != nil || st.ActionsOff {
				t.Fatalf("viewer: %+v, %v", st, err)
			}
			on := true
			s.UseSettings(fakeSettings{on: &on})
			st, err = s.Status(ctx, "oper", "A", "hA", "eA")
			if err != nil || st.ActionsOff || !slices.Equal(st.Snapshot.Systems[0].ResetTypes, []string{"On", "ForceOff"}) {
				t.Fatalf("on: %+v, %v", st, err)
			}
		})
	}
}
