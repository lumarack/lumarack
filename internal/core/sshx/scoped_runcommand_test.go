package sshx

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// TestScopedRunCommand (T10.1b2c): a folder-scoped operator connects to a
// host in their grant, and RunCommand on that connection needs run_fleet on
// the host: refused without it, allowed with the fleet grant, and refused
// again once the grant is removed, as the connection's recheck sees it.
func TestScopedRunCommand(t *testing.T) {
	t.Parallel()
	d := &device{run: func(_ string, _ ssh.Channel) (uint32, bool) { return 0, true }}
	e, _ := terminalEnv(t, d)
	ctx := t.Context()
	f, err := e.org.CreateFolder(ctx, "actor", e.ws, org.NewFolder{Name: "RC"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.inv.MoveHost(ctx, "actor", e.ws, e.host.ID, f.ID); err != nil {
		t.Fatal(err)
	}
	u := e.scopedMember(t, map[string]rbac.Role{f.ID: rbac.RoleOperator})
	c, err := e.s.Connect(ctx, u, e.ws, e.host.ID, e.ep.ID)
	if err != nil {
		t.Fatalf("connect inside the grant: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	var out syncBuffer
	if _, err := e.s.RunCommand(ctx, u, e.ws, c, "uptime", time.Minute, &out); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("without run_fleet: %v", err)
	}
	if err := e.rbac.SetGrant(ctx, "actor", u, e.ws, f.ID, rbac.RoleOperator, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.RunCommand(ctx, u, e.ws, c, "uptime", time.Minute, &out); err != nil {
		t.Fatalf("with run_fleet: %v", err)
	}
	if err := e.rbac.RemoveGrant(ctx, "actor", u, e.ws, f.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.RunCommand(ctx, u, e.ws, c, "uptime", time.Minute, &out); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("after the grant is removed: %v", err)
	}
}
