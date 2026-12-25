package fleet

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"

	"github.com/lumarack/lumarack/internal/core/vault/vaulttest"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
)

// TestFrozen: a schedule repeats what its owner confirmed, and refuses once a
// host, its address or its environment is another (T207).
func TestFrozen(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	h1, ep := e.mkHost(t, "one", "lab")
	h2, _ := e.mkHost(t, "two", "lab")
	var mu sync.Mutex
	var ended []Ended
	e.svc.OnEnd(func(_ context.Context, x Ended) { mu.Lock(); ended = append(ended, x); mu.Unlock() })
	me := e.caller("u-ops")
	if _, err := e.svc.Freeze(ctx, e.caller("u-ops2"), e.ws, e.preview(t, "u-ops", "true", h1).ID, Confirm{}); !errors.Is(err, ErrPreviewNotFound) {
		t.Errorf("somebody else's preview: %v", err)
	}
	if _, err := e.svc.Freeze(ctx, me, e.ws, e.preview(t, "u-ops", "rm -rf /tmp/x", h1).ID, Confirm{}); !errors.Is(err, ErrConfirmDestruct) {
		t.Errorf("a destructive command unconfirmed: %v", err)
	}
	p := e.preview(t, "u-ops", "backup now", h1, h2)
	f, err := e.svc.Freeze(ctx, me, e.ws, p.ID, Confirm{})
	if err != nil || len(f.Hosts) != 2 || f.Command != "backup now" {
		t.Fatalf("%+v, %v", f, err)
	}
	if _, err := e.svc.Start(ctx, me, e.ws, p.ID, Confirm{}); !errors.Is(err, ErrPreviewNotFound) {
		t.Errorf("the preview was used twice: %v", err)
	}
	if _, err := e.svc.StartFrozen(ctx, me, e.ws, f); err == nil {
		t.Error("ran without a schedule")
	}
	me.ScheduleID = "s1"
	e.setExec(func(_ context.Context, hostID string, _ io.Writer, connected func(string)) (int, error) {
		connected("c")
		if hostID == h2 {
			return 3, nil
		}
		return 0, nil
	})
	run, err := e.svc.StartFrozen(ctx, me, e.ws, f)
	if err != nil {
		t.Fatal(err)
	}
	e.wait(t, run)
	list, err := e.svc.List(ctx, "u-ops", e.ws)
	if err != nil || len(list) != 1 || list[0].ScheduleID != "s1" {
		t.Errorf("%+v, %v", list, err)
	}
	vaulttest.Owns(t, e.db.DB, e.vlt, StoredSecrets, 1+2) // the command and an output key for each host
	mu.Lock()
	if len(ended) != 1 || ended[0].RunID != run || ended[0].Bad != 1 || ended[0].Hosts != 2 || ended[0].Status != StatusComplete {
		t.Errorf("ended %+v", ended)
	}
	mu.Unlock()

	execs := e.execs.Load()
	refused := func(name string) {
		t.Helper()
		if _, err := e.svc.StartFrozen(ctx, me, e.ws, f); !errors.Is(err, ErrFrozenChanged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	address := "198.51.100.77"
	if _, err := e.inv.UpdateEndpoint(ctx, "u-admin", e.ws, h1, ep, inventory.EndpointUpdate{Address: &address}); err != nil {
		t.Fatal(err)
	}
	refused("another address")
	address = "198.51.100.10"
	if _, err := e.inv.UpdateEndpoint(ctx, "u-admin", e.ws, h1, ep, inventory.EndpointUpdate{Address: &address}); err != nil {
		t.Fatal(err)
	}
	e.ssh.mu.Lock()
	e.ssh.ways = map[string]string{h2: "another key or login"}
	e.ssh.mu.Unlock()
	refused("another host key or login")
	e.ssh.mu.Lock()
	e.ssh.ways = nil
	e.ssh.mu.Unlock()
	prod := "prod"
	if err := e.inv.SetHostSettings(ctx, "u-admin", e.ws, h2, org.Settings{SSHCredentialProfile: &e.profile, Environment: &prod}); err != nil {
		t.Fatal(err)
	}
	refused("a host that moved to prod")
	if err := e.inv.DeleteHost(ctx, "u-admin", e.ws, h2); err != nil {
		t.Fatal(err)
	}
	refused("a host that is gone")
	if e.execs.Load() != execs {
		t.Error("something ran")
	}
}
