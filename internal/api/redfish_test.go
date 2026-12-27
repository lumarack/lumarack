package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

// fakeBMCs is the inventory, pins, profiles, vault and BMCs behind a real
// Redfish collector and service: workspace ws holds h1/e1 (pinned, with a
// snapshot) and h2/e2 (pin unconfirmed).
type fakeBMCs struct {
	ws string

	mu       sync.Mutex
	allowed  []string      // the BMC's AllowableValues
	resets   []string      // reset types posted
	resetErr error         // returned by Reset after the checks
	block    chan struct{} // when set, Reset signals inReset and waits on it
	inReset  chan struct{}
	collects int
	// actionsOff: BMC power actions and virtual media are off (T219).
	actionsOff bool

	// Virtual media (vmedia_test.go): the slot's Image and the actions.
	slotImage string
	media     []string
}

func (f *fakeBMCs) BMCEndpoints(context.Context) ([]inventory.BMCEndpoint, error) {
	return []inventory.BMCEndpoint{{WorkspaceID: f.ws, HostID: "h1", EndpointID: "e1", Address: "10.0.0.1", Port: 443},
		{WorkspaceID: f.ws, HostID: "h2", EndpointID: "e2", Address: "10.0.0.2", Port: 443}}, nil
}

func (f *fakeBMCs) HostSettings(context.Context, string, string) (org.Settings, org.ResolvedSettings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var res org.ResolvedSettings
	p, on := "p1", !f.actionsOff
	res.BMCCredentialProfile.Value, res.BMCActions.Value = &p, &on
	return org.Settings{}, res, nil
}

func (f *fakeBMCs) Profile(_ context.Context, ws, id string) (credential.Profile, error) {
	if ws != f.ws || id != "p1" {
		return credential.Profile{}, credential.ErrNotFound
	}
	return credential.Profile{ID: "p1", WorkspaceID: ws, Username: "root", CreatedAt: redfishAt}, nil
}

func (f *fakeBMCs) PinState(_ context.Context, _, _, ep string) (string, error) {
	if ep == "e2" {
		return "", rf.ErrPinUnconfirmed
	}
	return "fp", nil
}

func (f *fakeBMCs) Status(context.Context) (vault.Status, error) {
	return vault.Status{State: vault.StateUnsealed}, nil
}

func (f *fakeBMCs) Collect(context.Context, rf.Target) (rf.Snapshot, error) {
	f.mu.Lock()
	f.collects++
	allowed := slices.Clone(f.allowed)
	f.mu.Unlock()
	temp := 41.0
	return rf.Snapshot{
		Systems: []rf.System{{ID: "System.Embedded.1", PowerState: rf.PowerOn, Health: rf.HealthOK,
			HealthRollup: rf.HealthWarning, Conditions: []rf.Condition{{Severity: "Warning", Message: "PSU 2 lost"}},
			ResetTypes: allowed}},
		Chassis: []rf.Chassis{{ID: "System.Embedded.1", Health: rf.HealthOK,
			Temperatures: []rf.Reading{{Name: "Inlet", Value: &temp, Units: "Cel", Health: rf.HealthOK}}}},
	}, nil
}

// Reset acts like the real reader after its connect check: an unknown
// endpoint is ErrNotBMC; a value the BMC does not allow, read fresh, is
// refused before any POST.
func (f *fakeBMCs) Reset(ctx context.Context, _ string, t rf.Target, system, resetType string) (string, error) {
	if t.WorkspaceID != f.ws || t.HostID != "h1" || t.EndpointID != "e1" {
		return "", rf.ErrNotBMC
	}
	f.mu.Lock()
	block, in := f.block, f.inReset
	f.mu.Unlock()
	if block != nil {
		in <- struct{}{}
		select {
		case <-block:
		case <-ctx.Done():
			return "p1", rf.ErrTimeout
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if system != "System.Embedded.1" || !slices.Contains(f.allowed, resetType) {
		return "p1", rf.ErrNotAllowed
	}
	if f.resetErr != nil {
		return "p1", f.resetErr
	}
	f.resets = append(f.resets, resetType)
	return "p1", nil
}

var redfishAt = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

// redfishHarness is the API with a real Redfish service and collector over
// fakeBMCs, after the collector's first poll of h1/e1.
type redfishHarness struct {
	orgHarness
	bmcs *fakeBMCs
}

func newRedfishHarness(t *testing.T) redfishHarness {
	t.Helper()
	return newRedfishHarnessWith(t, nil)
}

// newRedfishHarnessWith is newRedfishHarness with more set up on the
// service before the server serves.
func newRedfishHarnessWith(t *testing.T, more func(svc *rf.Service, f *fakeBMCs, db *store.DB, log *audit.Log)) redfishHarness {
	t.Helper()
	f := &fakeBMCs{allowed: []string{"On", "GracefulShutdown"}}
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		// Workspace A exists by now; the collector reads it from its first
		// step.
		if err := db.QueryRowContext(t.Context(), `SELECT id FROM workspaces WHERE name = 'A'`).Scan(&f.ws); err != nil {
			t.Fatal(err)
		}
		c, err := rf.New(rf.Config{Interval: time.Minute, Reader: f, Pins: f, Endpoints: f, Profiles: f, Vault: f,
			Audit: log, Rand: func(int64) int64 { return 0 }})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { c.Run(ctx); close(done) }()
		t.Cleanup(func() { cancel(); <-done })
		svc := rf.NewService(c, authz)
		svc.UseSettings(f)
		if more != nil {
			more(svc, f, db, log)
		}
		cfg.Redfish = svc
	})
	h := redfishHarness{orgHarness: oh, bmcs: f}
	deadline := time.Now().Add(waitBudget(t))
	for {
		rec := h.do(t, req{method: "GET", path: "/api/workspaces/" + oh.a.ID + "/hosts/h1/endpoints/e1/redfish",
			cookie: oh.viewer})
		if rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), `"state":"ok"`) {
			return h
		}
		if time.Now().After(deadline) {
			t.Fatalf("no first poll: %d %s", rec.Code, rec.Body)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestRedfishStatusRoutes: members with view read the cached status of
// their workspace, uncached, as compact rows or one endpoint's snapshot;
// reset types reach only callers with power; another workspace's members
// and endpoints answer 404 (T5.1 item 13, G3, T12). The real service and
// collector serve it.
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
		r0.Alerts != 1 || r0.CollectedAt == nil || r0.Stale {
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

// powerEvent is one redfish.power audit event.
type powerEvent struct {
	user, ws, target, result string
	details                  map[string]any
}

func (h redfishHarness) powerEvents(t *testing.T) []powerEvent {
	t.Helper()
	rows, err := h.db.QueryContext(t.Context(), `SELECT COALESCE(user_id, ''), COALESCE(workspace_id, ''), target,
		result, details FROM audit_events WHERE action = ? ORDER BY seq`, rf.ActionPower)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []powerEvent
	for rows.Next() {
		var e powerEvent
		var raw string
		if err := rows.Scan(&e.user, &e.ws, &e.target, &e.result, &raw); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(raw, "PSU") || strings.Contains(raw, "secret") {
			t.Fatalf("BMC text or a secret in the audit: %s", raw)
		}
		if err := json.Unmarshal([]byte(raw), &e.details); err != nil {
			t.Fatal(err)
		}
		for k := range e.details {
			if !slices.Contains([]string{"host", "system", "reset_type", "profile", "reason", "suppressed",
				"requested_workspace"}, k) {
				t.Fatalf("detail %q outside the allowlist: %v", k, e.details)
			}
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *fakeBMCs) posted() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.resets)
}

// TestRedfishPowerRoute: the power route needs power in the endpoint's
// workspace, the session's CSRF token and the app's Origin; refuses bad
// values and oversized bodies without a POST; holds one action per endpoint at a time and one per 10
// s; answers 202 with no BMC text; and audits each attempt as
// redfish.power with allowlisted details only (T5.1 items 14 and 15, T50).
func TestRedfishPowerRoute(t *testing.T) {
	t.Parallel()
	h := newRedfishHarness(t)
	path := "/api/workspaces/" + h.a.ID + "/hosts/h1/endpoints/e1/redfish/power"
	const ok = `{"system":"System.Embedded.1","reset_type":"GracefulShutdown"}`

	for _, tc := range []struct {
		name string
		r    req
		want int
	}{
		{"viewer", req{cookie: h.viewer, body: ok}, http.StatusForbidden},
		{"other workspace's member", req{cookie: h.otherTeam, body: ok}, http.StatusNotFound},
		{"through another workspace", req{cookie: h.otherTeam, body: ok,
			path: "/api/workspaces/" + h.b.ID + "/hosts/h1/endpoints/e1/redfish/power"}, http.StatusNotFound},
		{"no CSRF token", req{cookie: h.ops, body: ok, csrf: "-"}, http.StatusForbidden},
		{"wrong CSRF token", req{cookie: h.ops, body: ok, csrf: "x"}, http.StatusForbidden},
		{"foreign Origin", req{cookie: h.ops, body: ok, origin: "https://evil.example"}, http.StatusForbidden},
		{"no session", req{body: ok}, http.StatusUnauthorized},
		{"bad reset type", req{cookie: h.ops, body: `{"system":"System.Embedded.1","reset_type":"PowerCycle"}`},
			http.StatusBadRequest},
		{"bad system", req{cookie: h.ops, body: `{"system":"../x","reset_type":"On"}`}, http.StatusBadRequest},
		{"unknown field", req{cookie: h.ops, body: `{"system":"System.Embedded.1","reset_type":"On","x":1}`},
			http.StatusBadRequest},
		{"oversized body", req{cookie: h.ops, body: `{"system":"` + strings.Repeat("a", 1100) + `","reset_type":"On"}`},
			http.StatusRequestEntityTooLarge},
		{"unknown endpoint", req{cookie: h.ops, body: ok,
			path: "/api/workspaces/" + h.a.ID + "/hosts/h1/endpoints/nope/redfish/power"}, http.StatusNotFound},
	} {
		tc.r.method = http.MethodPost
		if tc.r.path == "" {
			tc.r.path = path
		}
		rec := h.do(t, tc.r)
		if rec.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, rec.Code, rec.Body, tc.want)
		}
	}
	if got := h.bmcs.posted(); len(got) != 0 {
		t.Fatalf("refused attempts posted %v", got)
	}
	evs := h.powerEvents(t)
	reasons := map[string]bool{}
	for _, e := range evs {
		if e.result != "failure" {
			t.Fatalf("event %+v", e)
		}
		reasons[e.details["reason"].(string)] = true
	}
	for _, want := range []string{"forbidden", "invalid", "not_found"} {
		if !reasons[want] {
			t.Errorf("no %s event in %v", want, evs)
		}
	}
	if e := evs[0]; e.user != "u-viewer" || e.ws != h.a.ID || e.target != "endpoint:e1" ||
		e.details["host"] != "h1" || e.details["reset_type"] != "GracefulShutdown" {
		t.Fatalf("viewer event %+v", e)
	}

	// One at a time per endpoint, then one per 10 s.
	block, in := make(chan struct{}), make(chan struct{}, 1)
	h.bmcs.mu.Lock()
	h.bmcs.block, h.bmcs.inReset = block, in
	h.bmcs.mu.Unlock()
	first := make(chan int, 1)
	go func() {
		rec := h.do(t, req{method: http.MethodPost, path: path, cookie: h.ops, body: ok})
		first <- rec.Code
	}()
	select {
	case <-in:
	case <-time.After(waitBudget(t)):
		t.Fatal("the first action did not reach the BMC")
	}
	if rec := h.do(t, req{method: http.MethodPost, path: path, cookie: h.ops, body: ok}); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), `"code":"busy"`) {
		t.Fatalf("in flight: %d %s", rec.Code, rec.Body)
	}
	close(block)
	if code := <-first; code != http.StatusAccepted {
		t.Fatalf("first action: %d", code)
	}
	if got := h.bmcs.posted(); len(got) != 1 || got[0] != "GracefulShutdown" {
		t.Fatalf("posted %v", got)
	}
	rec := h.do(t, req{method: http.MethodPost, path: path, cookie: h.ops, body: ok})
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), `"code":"rate_limited"`) {
		t.Fatalf("within 10 s: %d %s", rec.Code, rec.Body)
	}
	var success int
	for _, e := range h.powerEvents(t) {
		if e.result == "success" {
			success++
			if e.user != "u-ops" || e.ws != h.a.ID || e.details["profile"] != "p1" ||
				e.details["system"] != "System.Embedded.1" || e.details["reason"] != nil {
				t.Fatalf("success event %+v", e)
			}
		}
	}
	if success != 1 {
		t.Fatalf("%d success events", success)
	}
}

// TestRedfishPowerNotOffered: a reset type the BMC's fresh AllowableValues
// leave out answers 409 not_allowed with no POST, and is audited.
func TestRedfishPowerNotOffered(t *testing.T) {
	t.Parallel()
	h := newRedfishHarness(t)
	rec := h.do(t, req{method: http.MethodPost, cookie: h.ops,
		path: "/api/workspaces/" + h.a.ID + "/hosts/h1/endpoints/e1/redfish/power",
		body: `{"system":"System.Embedded.1","reset_type":"ForceOff"}`})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"not_allowed"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if got := h.bmcs.posted(); len(got) != 0 {
		t.Fatalf("posted %v", got)
	}
	evs := h.powerEvents(t)
	if len(evs) != 1 || evs[0].details["reason"] != "not_allowed" || evs[0].details["profile"] != "p1" {
		t.Fatalf("events %+v", evs)
	}
}

// TestBMCActionsOff (T219): while power actions and virtual media are off,
// the status says so to who could use them, and every call is refused with
// its own code and never reaches the BMC.
func TestBMCActionsOff(t *testing.T) {
	t.Parallel()
	h, _ := newMediaHarness(t)
	h.bmcs.mu.Lock()
	h.bmcs.actionsOff = true
	h.bmcs.mu.Unlock()
	base := "/api/workspaces/" + h.a.ID + "/hosts/h1/endpoints/e1/redfish"
	for path, body := range map[string]string{
		"/power":                `{"system":"System.Embedded.1","reset_type":"GracefulShutdown"}`,
		"/virtual-media/insert": `{"system":"System.Embedded.1","slot":"1","image":"rescue.iso","ttl_minutes":90}`,
		"/virtual-media/eject":  `{"system":"System.Embedded.1","slot":"1"}`,
		"/virtual-media/boot":   `{"system":"System.Embedded.1"}`,
	} {
		rec := h.do(t, req{method: http.MethodPost, path: base + path, cookie: h.ops, body: body})
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"actions_off"`) {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
		}
	}
	h.bmcs.mu.Lock()
	resets, media := len(h.bmcs.resets), len(h.bmcs.media)
	h.bmcs.mu.Unlock()
	if resets != 0 || media != 0 {
		t.Fatalf("%d resets, %d media actions", resets, media)
	}
	for cookie, want := range map[string]bool{h.ops: true, h.viewer: false} {
		rec := h.do(t, req{method: http.MethodGet, path: base, cookie: cookie})
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"actions_off":true`) != want {
			t.Errorf("status: %d %s, want off %v", rec.Code, rec.Body, want)
		}
	}
}

// TestBMCActionsSetting: every member reads the workspace's setting, only an
// admin changes it, and the change is audited.
func TestBMCActionsSetting(t *testing.T) {
	t.Parallel()
	h := newOrgHarness(t)
	a, b := "/api/workspaces/"+h.a.ID+"/bmc-actions", "/api/workspaces/"+h.b.ID+"/bmc-actions"
	for _, tc := range []struct {
		method, path, cookie, body string
		want                       int
		answer                     string
	}{
		{http.MethodGet, a, h.viewer, "", http.StatusOK, `{"on":false}`},
		{http.MethodGet, a, h.otherTeam, "", http.StatusNotFound, ""},
		{http.MethodPut, a, h.viewer, `{"on":true}`, http.StatusForbidden, ""},
		{http.MethodPut, a, h.ops, `{"on":true}`, http.StatusForbidden, ""},
		{http.MethodPut, a, h.otherTeam, `{"on":true}`, http.StatusNotFound, ""},
		{http.MethodPut, b, h.otherTeam, `{}`, http.StatusBadRequest, ""},
		{http.MethodPut, b, h.otherTeam, `{"on":true,"x":1}`, http.StatusBadRequest, ""},
		{http.MethodGet, b, h.otherTeam, "", http.StatusOK, `{"on":false}`},
		{http.MethodPut, b, h.otherTeam, `{"on":true}`, http.StatusOK, `{"on":true}`},
		{http.MethodGet, b, h.otherTeam, "", http.StatusOK, `{"on":true}`},
		{http.MethodGet, a, h.viewer, "", http.StatusOK, `{"on":false}`},
	} {
		rec := h.do(t, req{method: tc.method, path: tc.path, cookie: tc.cookie, body: tc.body})
		if rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.answer) {
			t.Errorf("%s %s: %d %s, want %d %s", tc.method, tc.body, rec.Code, rec.Body, tc.want, tc.answer)
		}
	}
	var details string
	if err := h.db.QueryRowContext(t.Context(), `SELECT details FROM audit_events WHERE action = 'workspace.bmc_actions' AND result = 'success'`).
		Scan(&details); err != nil || !strings.Contains(details, `"on":true,"previous":false`) {
		t.Fatalf("event %s, %v", details, err)
	}
}
