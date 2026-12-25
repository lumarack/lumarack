package api

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/alerts"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/netguard"
	"github.com/lumarack/lumarack/internal/core/notify"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/schedule"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

type fixedNames struct{}

func (fixedNames) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
}

// TestAlertRoutes: only workspace admins set up what logs in by itself and
// where messages go, and no answer holds a channel's secret (T202, T205).
func TestAlertRoutes(t *testing.T) {
	t.Parallel()
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		v := vault.New(db.DB)
		if err := v.Initialize(t.Context(), vault.InitOptions{Key: make([]byte, 32)}); err != nil {
			t.Fatal(err)
		}
		cfg.Channels = notify.New(notify.Config{DB: db.DB, Audit: log, Authz: authz, Vault: v, Guard: netguard.Guard{Resolver: fixedNames{},
			Own: func() ([]netip.Prefix, error) { return nil, nil }, Timeout: time.Second}})
		cfg.Alerts = alerts.New(alerts.Config{DB: db.DB, Audit: log, Authz: authz, Inventory: inventory.New(db.DB, log, authz), Vault: v})
		cfg.Schedules = schedule.New(schedule.Config{DB: db.DB, Audit: log, Authz: authz, Vault: v})
	})
	if _, err := oh.db.ExecContext(t.Context(), `INSERT INTO memberships (user_id, workspace_id, role) VALUES ('u-root', ?, 'admin')`, oh.a.ID); err != nil {
		t.Fatal(err)
	}
	base := "/api/workspaces/" + oh.a.ID
	const channel = `{"name":"Ops","kind":"slack","enabled":true,"secret":"https://hooks.example/T0/very-secret"}`
	for _, rt := range []struct{ method, path, body string }{
		{"GET", "/alerts", ""}, {"PUT", "/alerts", `{}`}, {"POST", "/alerts/targets", `{}`}, {"GET", "/alerts/problems", ""}, {"POST", "/alerts/hosts/x/retry", `{}`},
		{"GET", "/channels", ""}, {"POST", "/channels", channel}, {"PUT", "/channels/x", channel}, {"DELETE", "/channels/x", ""}, {"POST", "/channels/x/test", `{}`},
		{"POST", "/schedule-hosts", `{"hosts":["x"],"allow":true}`},
	} {
		for who, cookie := range map[string]string{"operator": oh.ops, "viewer": oh.viewer, "another team": oh.otherTeam} {
			if rec := oh.do(t, req{method: rt.method, path: base + rt.path, cookie: cookie, body: rt.body}); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
				t.Errorf("%s: %s %s: %d", who, rt.method, rt.path, rec.Code)
			}
		}
	}
	rec := oh.do(t, req{method: "POST", path: base + "/channels", cookie: oh.root, body: channel})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"server":"hooks.example"`) {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	list := oh.do(t, req{method: "GET", path: base + "/channels", cookie: oh.root})
	if s := rec.Body.String() + list.Body.String() + oh.logs.String(); strings.Contains(s, "very-secret") {
		t.Error("the webhook's address came back or was logged")
	}
	rec = oh.do(t, req{method: "PUT", path: base + "/alerts", cookie: oh.root,
		body: `{"enabled":true,"rules":{"reachable":{"on":true,"level":0},"unchecked":{"on":true,"level":0},"disk":{"on":true,"level":90},"memory":{"on":true,"level":95},"cpu":{"on":true,"level":95},` +
			`"services":{"on":true,"level":0},"cron":{"on":true,"level":0},"security":{"on":true,"level":0},"restart":{"on":false,"level":0},"hardware":{"on":true,"level":0},"certificate":{"on":true,"level":14}},` +
			`"quietFrom":-1,"quietTo":-1,"zone":"Europe/Berlin"}`})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("settings: %d %s", rec.Code, rec.Body)
	}
	if rec = oh.do(t, req{method: "GET", path: base + "/alerts", cookie: oh.root}); !strings.Contains(rec.Body.String(), `"ownerIsYou":true`) || !strings.Contains(rec.Body.String(), `"restart":{"on":false`) {
		t.Errorf("settings: %s", rec.Body)
	}
	// Everybody in the workspace sees the overview.
	if rec = oh.do(t, req{method: "GET", path: base + "/overview", cookie: oh.viewer}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Errorf("overview: %d %s", rec.Code, rec.Body)
	}
	if rec = oh.do(t, req{method: "GET", path: base + "/schedules", cookie: oh.viewer}); rec.Code != http.StatusForbidden {
		t.Errorf("schedules without run_fleet: %d", rec.Code)
	}
	rec = oh.do(t, req{method: "POST", path: base + "/schedules/explain", cookie: oh.root, body: `{"cron":"0 2 * * 1","zone":"UTC"}`})
	if rec.Code != http.StatusOK || strings.Count(rec.Body.String(), "T02:00:00Z") != 5 {
		t.Errorf("explain: %d %s", rec.Code, rec.Body)
	}
	if rec = oh.do(t, req{method: "POST", path: base + "/schedules/explain", cookie: oh.root, body: `{"cron":"* * * * *","zone":"UTC"}`}); rec.Code != http.StatusBadRequest {
		t.Errorf("every minute: %d", rec.Code)
	}
	rec = oh.do(t, req{method: "POST", path: base + "/schedules/explain", cookie: oh.root, body: `{"once":"2020-01-01T04:00","zone":"UTC"}`})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"past"`) {
		t.Errorf("a time that is over: %d %s", rec.Code, rec.Body)
	}
}
