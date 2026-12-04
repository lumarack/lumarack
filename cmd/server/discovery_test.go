package main

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// TestStartDiscovery: a run left running by the last process is marked
// interrupted at start, and Close returns.
func TestStartDiscovery(t *testing.T) {
	t.Parallel()
	db, err := openStore(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(t.Context(), `INSERT INTO workspaces (id, name) VALUES ('ws', 'A');
		INSERT INTO discovery_runs (id, workspace_id, cidr, status) VALUES ('r1', 'ws', '10.0.0.0/28', 'running')`); err != nil {
		t.Fatal(err)
	}
	lg := audit.New(db.DB)
	authz := rbac.New(db.DB, lg)
	var logs bytes.Buffer
	d, err := startDiscovery(t.Context(), db.DB, lg, authz, inventory.New(db.DB, lg, authz),
		slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := db.QueryRowContext(t.Context(), `SELECT status FROM discovery_runs WHERE id = 'r1'`).Scan(&status); err != nil ||
		status != "interrupted" || !strings.Contains(logs.String(), "runs=1") {
		t.Fatalf("status %q %v, log %q", status, err, logs.String())
	}
}

// TestOwnPrefixes: the server's addresses come with their prefix lengths,
// IPv4 ones unmapped, so NewPlan can skip their subnets' broadcast.
func TestOwnPrefixes(t *testing.T) {
	t.Parallel()
	own, err := ownPrefixes()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range own {
		if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Is4() && p.Bits() > 32 {
			t.Errorf("prefix %v", p)
		}
	}
}
