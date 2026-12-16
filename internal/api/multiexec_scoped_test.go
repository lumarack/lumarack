package api

import (
	"testing"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// TestMultiExecScoped (T10.1b2c): a folder-scoped operator joins MultiExec on
// a terminal of a host in their grant only with run_fleet on that host. Once
// the grant is removed, a line removes them from the group as revoked.
func TestMultiExecScoped(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	ctx := t.Context()
	f, err := th.org.CreateFolder(ctx, "u-root", th.a.ID, org.NewFolder{Name: "FS"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := th.inv.MoveHost(ctx, "u-root", th.a.ID, th.host.ID, f.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := th.db.ExecContext(ctx, `INSERT INTO users (id, username) VALUES ('u-scoped', 'scoped')`); err != nil {
		t.Fatal(err)
	}
	if err := th.rbac.SetScopedMembership(ctx, "u-root", "u-scoped", th.a.ID, rbac.RoleNone); err != nil {
		t.Fatal(err)
	}
	if err := th.rbac.SetGrant(ctx, "u-root", "u-scoped", th.a.ID, f.ID, rbac.RoleOperator, false); err != nil {
		t.Fatal(err)
	}
	tok, _ := th.auth.newSession("scoped", false)
	g := gid(3)
	if m := joinGroup(t, th.open(t, tok), g, ""); m.State != "refused" || m.Code != "forbidden" {
		t.Fatalf("join without run_fleet %+v", m)
	}
	if err := th.rbac.SetGrant(ctx, "u-root", "u-scoped", th.a.ID, f.ID, rbac.RoleOperator, true); err != nil {
		t.Fatal(err)
	}
	c := th.open(t, tok)
	if m := joinGroup(t, c, g, ""); m.State != "joined" {
		t.Fatalf("join with run_fleet %+v", m)
	}
	if err := th.rbac.RemoveGrant(ctx, "u-root", "u-scoped", th.a.ID, f.ID); err != nil {
		t.Fatal(err)
	}
	code, a := th.sendLine(t, tok, th.a.ID, lineBody(g, "after-revoke"))
	if code != 200 || len(a.Members) != 1 || a.Members[0].Result != lineRefused {
		t.Fatalf("line after revoke %d %+v", code, a)
	}
	if m := decodeInto[groupMessage](t, readText(t, c)); m.State != "left" || m.Reason != leaveRevoked {
		t.Fatalf("revoked member %+v", m)
	}
}
