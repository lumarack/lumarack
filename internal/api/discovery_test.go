package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	dc "github.com/lumarack/lumarack/internal/core/discovery"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
)

// sshOnly answers an SSH banner on .10 and nothing elsewhere.
type sshOnly struct{}

func (sshOnly) Probe(_ context.Context, a netip.Addr, _ dc.Gate) (dc.Evidence, error) {
	if a.As4()[3] == 10 {
		return dc.Evidence{Open: []int{22}, SSHBanner: "SSH-2.0-OpenSSH_9.6"}, nil
	}
	return dc.Evidence{}, errors.New("silent")
}

func newDiscoveryHarness(t *testing.T) orgHarness {
	t.Helper()
	return newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		d := dc.New(dc.Config{DB: db.DB, Audit: log, Authz: authz, Inventory: inventory.New(db.DB, log, authz),
			Prober: sshOnly{}})
		t.Cleanup(func() { _ = d.Close(context.Background()) })
		cfg.Discovery = d
	})
}

// TestDiscoveryRoutes: every discovery route needs edit (viewers get 403),
// ranges change only for workspace admins, refusals are audited by the
// service, another workspace's run answers 404, bodies are bounded with no
// unknown fields, and writes need the CSRF token (T5.3 item 13; T12, T13,
// T19, T33).
func TestDiscoveryRoutes(t *testing.T) {
	t.Parallel()
	oh := newDiscoveryHarness(t)
	a := "/api/workspaces/" + oh.a.ID + "/discovery"
	b := "/api/workspaces/" + oh.b.ID + "/discovery"

	for _, r := range []req{
		{method: "GET", path: a + "/ranges"}, {method: "POST", path: a + "/ranges", body: `{"cidr":"10.0.0.0/24"}`},
		{method: "DELETE", path: a + "/ranges/10.0.0.0%2F24"}, {method: "POST", path: a + "/runs", body: `{"cidr":"10.0.0.0/28"}`},
		{method: "GET", path: a + "/runs"}, {method: "GET", path: a + "/runs/x"}, {method: "POST", path: a + "/runs/x/cancel"},
		{method: "POST", path: a + "/runs/x/add", body: `{"items":[]}`},
	} {
		r.cookie = oh.viewer
		if rec := oh.do(t, r); rec.Code != http.StatusForbidden {
			t.Errorf("viewer %s %s: %d", r.method, r.path, rec.Code)
		}
	}

	// Ranges: an operator reads but may not add (audited by the service);
	// B's admin adds and removes in B.
	if rec := oh.do(t, req{method: "GET", path: a + "/ranges", cookie: oh.ops}); rec.Code != http.StatusOK ||
		strings.TrimSpace(rec.Body.String()) != "[]" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("ops ranges: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "POST", path: a + "/ranges", cookie: oh.ops, body: `{"cidr":"10.0.0.0/24"}`}); rec.Code != http.StatusForbidden {
		t.Fatalf("ops adds range: %d", rec.Code)
	}
	var details string
	if err := oh.db.QueryRowContext(t.Context(), `SELECT details FROM audit_events WHERE action = ? AND result = 'failure'`,
		dc.ActionRangeAdd).Scan(&details); err != nil || !strings.Contains(details, `"reason":"forbidden"`) {
		t.Fatalf("refusal event %q %v", details, err)
	}
	for _, tc := range []struct {
		r    req
		want int
	}{
		{req{method: "POST", path: b + "/ranges", body: `{"cidr":"10.0.0.0/24","workspace":"x"}`}, http.StatusBadRequest},
		{req{method: "POST", path: b + "/ranges", body: `{"cidr":"127.0.0.0/8"}`}, http.StatusBadRequest},
		{req{method: "POST", path: b + "/ranges", body: `{"cidr":"10.0.0.0/24"}`}, http.StatusCreated},
		{req{method: "POST", path: b + "/ranges", body: `{"cidr":"10.0.0.0/24"}`}, http.StatusConflict},
		{req{method: "POST", path: b + "/ranges", body: `{"cidr":"10.0.0.0/24"}`, csrf: "-"}, http.StatusForbidden},
		{req{method: "POST", path: b + "/ranges", body: `{"cidr":"` + strings.Repeat("1", maxDiscoveryBody) + `"}`},
			http.StatusRequestEntityTooLarge},
		{req{method: "DELETE", path: b + "/ranges/10.0.0.0%2F24"}, http.StatusNoContent},
		{req{method: "DELETE", path: b + "/ranges/10.0.0.0%2F24"}, http.StatusNotFound},
		{req{method: "GET", path: a + "/ranges"}, http.StatusNotFound}, // not a member of A
	} {
		tc.r.cookie = oh.otherTeam
		if rec := oh.do(t, tc.r); rec.Code != tc.want {
			t.Errorf("%s %s %s: %d %s, want %d", tc.r.method, tc.r.path, tc.r.body, rec.Code, rec.Body, tc.want)
		}
	}

	// Runs: refused with no range, then a scan inside A's range.
	rec := oh.do(t, req{method: "POST", path: a + "/runs", cookie: oh.ops, body: `{"cidr":"10.0.0.0/28"}`})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"no_ranges"`) {
		t.Fatalf("no ranges: %d %s", rec.Code, rec.Body)
	}
	if _, err := oh.db.ExecContext(t.Context(), `INSERT INTO discovery_ranges (workspace_id, cidr, created_at, created_by)
		VALUES (?, '10.0.0.0/24', 't', 'u-root')`, oh.a.ID); err != nil {
		t.Fatal(err)
	}
	rec = oh.do(t, req{method: "POST", path: a + "/runs", cookie: oh.ops, body: `{"cidr":"10.0.1.0/28"}`})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"out_of_range"`) {
		t.Fatalf("out of range: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "POST", path: a + "/runs", cookie: oh.ops, body: `{"cidr":"10.0.0.0/28"}`, csrf: "-"}); rec.Code != http.StatusForbidden {
		t.Fatalf("no CSRF: %d", rec.Code)
	}
	rec = oh.do(t, req{method: "POST", path: a + "/runs", cookie: oh.ops, body: `{"cidr":"10.0.0.0/28"}`})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
	run := decodeInto[runJSON](t, rec.Body.Bytes())
	if run.Status != dc.StatusRunning || run.Total != 14 || run.StartedAt == nil {
		t.Fatalf("started %+v", run)
	}
	one := a + "/runs/" + run.ID
	deadline := time.Now().Add(10 * time.Second)
	for run.Status == dc.StatusRunning {
		if time.Now().After(deadline) {
			t.Fatal("run did not finish")
		}
		time.Sleep(5 * time.Millisecond)
		rec = oh.do(t, req{method: "GET", path: one, cookie: oh.ops})
		run = decodeInto[runJSON](t, rec.Body.Bytes())
	}
	if run.Status != dc.StatusDone || len(run.Rows) != 1 || run.Rows[0].Type != dc.TypeSSH ||
		!strings.Contains(rec.Body.String(), `"in_inventory":false`) {
		t.Fatalf("done %s", rec.Body)
	}
	if rec := oh.do(t, req{method: "GET", path: a + "/runs", cookie: oh.ops}); rec.Code != http.StatusOK ||
		strings.Contains(rec.Body.String(), `"rows"`) || !strings.Contains(rec.Body.String(), run.ID) {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "GET", path: b + "/runs/" + run.ID, cookie: oh.otherTeam}); rec.Code != http.StatusNotFound {
		t.Fatalf("run through B: %d", rec.Code)
	}
	if rec := oh.do(t, req{method: "POST", path: one + "/cancel", cookie: oh.ops}); rec.Code != http.StatusConflict {
		t.Fatalf("cancel finished: %d", rec.Code)
	}

	// Add: the client names no port or driver.
	if rec := oh.do(t, req{method: "POST", path: one + "/add", cookie: oh.ops,
		body: `{"items":[{"address":"10.0.0.10","port":2222}]}`}); rec.Code != http.StatusBadRequest {
		t.Fatalf("add with a port: %d", rec.Code)
	}
	rec = oh.do(t, req{method: "POST", path: one + "/add", cookie: oh.ops,
		body: `{"folder_id":"","items":[{"address":"10.0.0.10","name":"web-1"},{"address":"10.0.0.9"}]}`})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"outcome":"added"`) ||
		!strings.Contains(rec.Body.String(), `"outcome":"not_in_run"`) {
		t.Fatalf("add: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "GET", path: one, cookie: oh.ops}); !strings.Contains(rec.Body.String(), `"in_inventory":true`) {
		t.Fatalf("after add: %s", rec.Body)
	}
}

// TestDiscoveryNoService answers 500 without a service.
func TestDiscoveryNoService(t *testing.T) {
	t.Parallel()
	oh := newOrgHarness(t)
	rec := oh.do(t, req{method: "GET", path: "/api/workspaces/" + oh.a.ID + "/discovery/runs", cookie: oh.ops})
	if rec.Code != http.StatusInternalServerError || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}
