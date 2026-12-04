package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/store"
)

// fakeRedfish serves one cached status in workspace ws, after the real
// rbac's view check, as the core service does; reset types are kept for a
// caller with power.
type fakeRedfish struct {
	authz *rbac.Service
	ws    string
}

var redfishAt = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

func (f *fakeRedfish) data(ctx context.Context, actorID string) []rf.Status {
	temp := 41.0
	snap := &rf.Snapshot{
		Systems: []rf.System{{ID: "System.Embedded.1", PowerState: rf.PowerOn, Health: rf.HealthOK,
			HealthRollup: rf.HealthWarning, Conditions: []rf.Condition{{Severity: "Warning", Message: "PSU 2 lost"}},
			ResetTypes: []string{"On", "GracefulShutdown"}}},
		Chassis: []rf.Chassis{{ID: "System.Embedded.1", Health: rf.HealthOK,
			Temperatures: []rf.Reading{{Name: "Inlet", Value: &temp, Units: "Cel", Health: rf.HealthOK}}}},
	}
	if f.authz.Authorize(ctx, actorID, rbac.PermPower, f.ws) != nil {
		snap.Systems[0].ResetTypes = nil
	}
	return []rf.Status{
		{HostID: "h1", EndpointID: "e1", State: rf.StateOK, Snapshot: snap, CollectedAt: redfishAt},
		{HostID: "h2", EndpointID: "e2", State: rf.StatePinUnconfirmed},
	}
}

func (f *fakeRedfish) Statuses(ctx context.Context, actorID, ws string) ([]rf.Row, error) {
	if err := f.authz.Authorize(ctx, actorID, rbac.PermView, ws); err != nil {
		return nil, err
	}
	out := []rf.Row{}
	if ws != f.ws {
		return out, nil
	}
	for _, st := range f.data(ctx, actorID) {
		r := rf.Row{HostID: st.HostID, EndpointID: st.EndpointID, State: st.State, CollectedAt: st.CollectedAt}
		if st.Snapshot != nil {
			r.Power, r.Health, r.Alerts = st.Snapshot.Summary()
		}
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeRedfish) Status(ctx context.Context, actorID, ws, host, ep string) (rf.Status, error) {
	if err := f.authz.Authorize(ctx, actorID, rbac.PermView, ws); err != nil {
		return rf.Status{}, err
	}
	for _, st := range f.data(ctx, actorID) {
		if ws == f.ws && st.HostID == host && st.EndpointID == ep {
			return st, nil
		}
	}
	return rf.Status{}, rf.ErrNotFound
}

func newRedfishHarness(t *testing.T) orgHarness {
	t.Helper()
	var fr *fakeRedfish
	oh := newOrgHarnessWith(t, func(cfg *Config, _ *store.DB, _ *audit.Log, authz *rbac.Service) {
		fr = &fakeRedfish{authz: authz}
		cfg.Redfish = fr
	})
	fr.ws = oh.a.ID
	return oh
}

// TestRedfishStatusRoutes: members with view read the cached status of
// their workspace, uncached, as compact rows or one endpoint's snapshot;
// reset types reach only callers with power; another workspace's members
// and endpoints answer 404 (T5.1 item 13, G3, T12).
func TestRedfishStatusRoutes(t *testing.T) {
	t.Parallel()
	oh := newRedfishHarness(t)
	list := "/api/workspaces/" + oh.a.ID + "/redfish/status"
	one := "/api/workspaces/" + oh.a.ID + "/hosts/h1/endpoints/e1/redfish"

	rec := oh.do(t, req{method: "GET", path: list, cookie: oh.viewer})
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("list: %d %q %s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body)
	}
	rows := decodeInto[[]redfishRowJSON](t, rec.Body.Bytes())
	if len(rows) != 2 {
		t.Fatalf("rows %+v", rows)
	}
	r0, r1 := rows[0], rows[1]
	if r0.HostID != "h1" || r0.State != "ok" || r0.Power != rf.PowerOn || r0.Health != rf.HealthWarning ||
		r0.Alerts != 1 || r0.CollectedAt == nil || !r0.CollectedAt.Equal(redfishAt) || r0.Stale {
		t.Fatalf("row 0 %+v", r0)
	}
	if r1.State != "pin_unconfirmed" || r1.CollectedAt != nil || r1.Power != "" || r1.Alerts != 0 {
		t.Fatalf("row 1 %+v", r1)
	}
	if strings.Contains(rec.Body.String(), "PSU 2 lost") || strings.Contains(rec.Body.String(), "allowed_reset_types") {
		t.Fatalf("rows carry snapshot detail: %s", rec.Body)
	}

	for _, tc := range []struct {
		cookie     string
		wantResets bool
	}{{oh.viewer, false}, {oh.ops, true}} {
		rec := oh.do(t, req{method: "GET", path: one, cookie: tc.cookie})
		if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("one: %d %s", rec.Code, rec.Body)
		}
		var got redfishStatusJSON
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.State != "ok" || got.Snapshot == nil || len(got.Snapshot.Chassis[0].Temperatures) != 1 ||
			got.Snapshot.Systems[0].Conditions[0].Message != "PSU 2 lost" {
			t.Fatalf("one %+v", got)
		}
		if has := strings.Contains(rec.Body.String(), `"allowed_reset_types"`); has != tc.wantResets {
			t.Fatalf("allowed_reset_types shown %v, want %v: %s", has, tc.wantResets, rec.Body)
		}
	}
	rec = oh.do(t, req{method: "GET", path: "/api/workspaces/" + oh.a.ID + "/hosts/h2/endpoints/e2/redfish", cookie: oh.viewer})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"snapshot":null`) ||
		!strings.Contains(rec.Body.String(), `"collected_at":null`) {
		t.Fatalf("no snapshot: %d %s", rec.Code, rec.Body)
	}

	// Not found: another host's endpoint, an unknown one, and another
	// workspace's member through either workspace.
	for _, tc := range []struct{ path, cookie string }{
		{"/api/workspaces/" + oh.a.ID + "/hosts/h2/endpoints/e1/redfish", oh.viewer},
		{"/api/workspaces/" + oh.a.ID + "/hosts/h1/endpoints/nope/redfish", oh.viewer},
		{one, oh.otherTeam},
		{list, oh.otherTeam},
		{"/api/workspaces/" + oh.b.ID + "/hosts/h1/endpoints/e1/redfish", oh.otherTeam},
		{"/api/workspaces/" + oh.a.ID + "/hosts/h1/endpoints/" + strings.Repeat("x", maxPathID+1) + "/redfish", oh.viewer},
	} {
		rec := oh.do(t, req{method: "GET", path: tc.path, cookie: tc.cookie})
		if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "PSU") {
			t.Errorf("%s: %d %s", tc.path, rec.Code, rec.Body)
		}
	}
	rec = oh.do(t, req{method: "GET", path: "/api/workspaces/" + oh.b.ID + "/redfish/status", cookie: oh.otherTeam})
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("workspace b: %d %s", rec.Code, rec.Body)
	}
	// Reads only: no write reaches these paths.
	rec = oh.do(t, req{method: "POST", path: list, cookie: oh.ops, body: `{}`})
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status: %d", rec.Code)
	}
}

// TestRedfishNoService: without a Redfish service the routes answer 500
// with a constant message.
func TestRedfishNoService(t *testing.T) {
	t.Parallel()
	oh := newOrgHarness(t)
	rec := oh.do(t, req{method: "GET", path: "/api/workspaces/" + oh.a.ID + "/redfish/status", cookie: oh.viewer})
	if rec.Code != http.StatusInternalServerError || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}
