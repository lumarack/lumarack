package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// TestStartCollector: the collector starts with the server and its stop
// function returns promptly, before the database closes; an interval of 0
// starts nothing but still returns the collector, whose cache the API
// reads.
func TestStartCollector(t *testing.T) {
	t.Parallel()
	db, err := openStore(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	lg := audit.New(db.DB)
	vlt := vault.New(db.DB)
	authz := rbac.New(db.DB, lg)
	inv := inventory.New(db.DB, lg, authz)
	creds := credential.New(db.DB, lg, vlt, authz)
	pins := tlslegacy.NewPinService(tlslegacy.PinConfig{DB: db.DB, Audit: lg, Authz: authz, Inventory: inv,
		Credentials: creds, Vault: vlt})
	for _, tc := range []struct {
		interval time.Duration
		want     string
	}{{0, "Redfish collector off"}, {time.Minute, "Redfish collector on"}} {
		var logs bytes.Buffer
		c, stop, err := startCollector(t.Context(), tc.interval, pins, inv, creds, vlt, lg,
			slog.New(slog.NewTextHandler(&logs, nil)))
		if err != nil {
			t.Fatal(err)
		}
		if c == nil || c.Interval() != tc.interval {
			t.Fatalf("interval %v: collector %v", tc.interval, c)
		}
		done := make(chan struct{})
		go func() { stop(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("interval %v: stop did not return", tc.interval)
		}
		if !strings.Contains(logs.String(), tc.want) {
			t.Fatalf("log %q, want %q", logs.String(), tc.want)
		}
	}
}
