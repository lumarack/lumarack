package redfish_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/drivers/drivertest"
	bmcredfish "github.com/lumarack/lumarack/internal/bmc/redfish"
	"github.com/lumarack/lumarack/internal/bmc/redfish/redfishtest"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
)

// TestEndToEnd runs the collector as cmd/server wires it, over the real
// reader, pinned client, credentials, vault and audit log, against the fake
// Redfish service: the endpoint reaches ok with the fixture's power and
// health, one redfish.collect event is written, nothing secret reaches the
// log or the audit row, and Run returns once cancelled.
func TestEndToEnd(t *testing.T) {
	t.Parallel()
	e := drivertest.NewEnv(t)
	e.BMC.Serve(redfishtest.New("root", drivertest.Password).ServeHTTP)
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	reader := bmcredfish.New(e.Pins, e.Inventory, e.Creds)
	c, err := rf.New(rf.Config{Interval: rf.MinInterval, Reader: reader, Pins: reader, Endpoints: e.Inventory,
		Profiles: e.Creds, Vault: e.Vault, Audit: e.Audit, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	rf.SetRand(c, func(int64) int64 { return 0 }) // the first poll is due at once
	svc := rf.NewService(c, e.RBAC)
	svc.UseSettings(e.Inventory)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx)
	}()
	var st rf.Status
	for deadline := time.Now().Add(time.Minute); ; {
		if st, err = svc.Status(ctx, e.Admin, e.WS, e.Host.ID, e.Endpoint.ID); err == nil && st.State == rf.StateOK {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("state %q, err %v", st.State, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	if st.Snapshot == nil || len(st.Snapshot.Systems) != 1 || st.Snapshot.Systems[0].PowerState != rf.PowerOn ||
		st.Snapshot.Systems[0].Health != rf.HealthWarning || len(st.Snapshot.Chassis) != 2 || st.Stale {
		t.Fatalf("status %+v", st)
	}
	if _, err := svc.Status(context.Background(), e.Admin, "other", e.Host.ID, e.Endpoint.ID); err == nil {
		t.Fatal("another workspace reads the cache")
	}

	rows, err := e.DB.QueryContext(context.Background(),
		`SELECT coalesce(user_id, ''), workspace_id, target, result, details FROM audit_events WHERE action = 'redfish.collect'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var events []string
	for rows.Next() {
		var user, ws, target, result, details string
		if err := rows.Scan(&user, &ws, &target, &result, &details); err != nil {
			t.Fatal(err)
		}
		if user != "" || ws != e.WS || target != "endpoint:"+e.Endpoint.ID || result != "success" {
			t.Fatalf("event %q %q %q %q", user, ws, target, result)
		}
		events = append(events, details)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("%d redfish.collect events, want 1", len(events))
	}
	for _, out := range []string{logs.String(), events[0]} {
		for _, never := range []string{drivertest.Password, "Basic", "Authorization", "/redfish/v1", "https://",
			drivertest.Addr} {
			if strings.Contains(out, never) {
				t.Fatalf("%q leaked into %s", never, out)
			}
		}
	}
	if !strings.Contains(logs.String(), `"state":"ok"`) {
		t.Fatalf("no debug line for the poll: %s", logs.String())
	}
}
