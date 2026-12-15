package telnetx

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// TestScopedOpen (T10.1b2a): a folder-scoped operator opens Telnet
// sessions to targets of hosts inside their grant, directly and through a
// jump host outside it (transit), and to nothing else; a hidden host
// answers as a missing one; a viewer grant is forbidden; a revoked grant
// or a host moved out of the grant ends the session as access revoked.
func TestScopedOpen(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.on(t)
	e.net.serve = (&device{}).serve
	o := org.New(e.db.DB, audit.New(e.db.DB), allowAll{})
	folder := func(name string) string {
		f, err := o.CreateFolder(t.Context(), "actor", e.ws, org.NewFolder{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	fa, fb := folder("FA"), folder("FB")
	if _, err := e.inv.MoveHost(t.Context(), "actor", e.ws, e.host, fa); err != nil {
		t.Fatal(err)
	}
	hidden, err := e.inv.CreateHost(t.Context(), "actor", e.ws, inventory.NewHost{FolderID: fb, Name: "switch-hidden"})
	if err != nil {
		t.Fatal(err)
	}
	tg := e.target(t, deviceIP)
	hiddenTarget, err := e.s.CreateTarget(t.Context(), e.admin, e.ws, hidden.ID, deviceIP, 0)
	if err != nil {
		t.Fatal(err)
	}
	e.net.answers[deviceIP] = [][]netip.Addr{{netip.MustParseAddr(deviceIP)}}
	scoped := func(role rbac.Role) string {
		u := e.member(t, e.ws, rbac.RoleViewer)
		if err := e.rbac.SetScopedMembership(t.Context(), "actor", u, e.ws, rbac.RoleNone); err != nil {
			t.Fatal(err)
		}
		if err := e.rbac.SetGrant(t.Context(), "actor", u, e.ws, fa, role, false); err != nil {
			t.Fatal(err)
		}
		return u
	}
	oper, viewer := scoped(rbac.RoleOperator), scoped(rbac.RoleViewer)

	sess, err := e.s.Open(t.Context(), oper, e.ws, e.host, tg.ID, Size{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatalf("inside the grant: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close(EndClientClosed) })
	if r, err := e.s.Recheck(t.Context(), sess); r != "" || err != nil {
		t.Fatalf("recheck %q, %v", r, err)
	}

	_, hiddenErr := e.s.Open(t.Context(), oper, e.ws, hidden.ID, hiddenTarget.ID, Size{})
	_, missingErr := e.s.Open(t.Context(), oper, e.ws, id.New(), hiddenTarget.ID, Size{})
	if !errors.Is(hiddenErr, ErrNotFound) || !errors.Is(missingErr, ErrNotFound) || hiddenErr.Error() != missingErr.Error() {
		t.Fatalf("hidden %v, missing %v", hiddenErr, missingErr)
	}
	// A hidden host's target on a granted host's path is not that host's.
	if _, err := e.s.Open(t.Context(), oper, e.ws, e.host, hiddenTarget.ID, Size{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hidden target on a granted host: %v", err)
	}
	if _, err := e.s.Open(t.Context(), viewer, e.ws, e.host, tg.ID, Size{}); !errors.Is(err, rbac.ErrForbidden) ||
		errors.Is(err, rbac.ErrNotVisible) {
		t.Fatalf("viewer grant: %v", err)
	}
	// Targets and the policy stay workspace-wide (T10.1 Decision 6).
	if err := e.s.SetPolicy(t.Context(), oper, e.ws, ModeOff); !errors.Is(err, rbac.ErrScoped) {
		t.Fatalf("policy: %v", err)
	}
	if _, err := e.s.CreateTarget(t.Context(), oper, e.ws, e.host, "198.51.100.99", 0); !errors.Is(err, rbac.ErrScoped) {
		t.Fatalf("create target: %v", err)
	}

	// Through a jump host the member cannot see: the tunnel is for the
	// granted host.
	if err := e.inv.SetHostSettings(t.Context(), "actor", e.ws, e.host, org.Settings{JumpHost: &hidden.ID}); err != nil {
		t.Fatal(err)
	}
	viaJump, err := e.s.Open(t.Context(), oper, e.ws, e.host, tg.ID, Size{})
	if err != nil {
		t.Fatalf("through a hidden jump host: %v", err)
	}
	t.Cleanup(func() { _ = viaJump.Close(EndClientClosed) })
	if n := len(e.ssh.forHosts); n == 0 || e.ssh.forHosts[n-1] != e.host {
		t.Fatalf("for hosts %v", e.ssh.forHosts)
	}

	if err := e.rbac.RemoveGrant(t.Context(), "actor", oper, e.ws, fa); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Session{sess, viaJump} {
		if r, err := e.s.Recheck(t.Context(), s); r != EndAccessRevoked || !errors.Is(err, rbac.ErrForbidden) {
			t.Fatalf("after revoke: %q, %v", r, err)
		}
	}

	// Moving the host out of the grant ends a session the same way.
	if err := e.rbac.SetGrant(t.Context(), "actor", oper, e.ws, fa, rbac.RoleOperator, false); err != nil {
		t.Fatal(err)
	}
	moved, err := e.s.Open(t.Context(), oper, e.ws, e.host, tg.ID, Size{})
	if err != nil {
		t.Fatalf("after the new grant: %v", err)
	}
	t.Cleanup(func() { _ = moved.Close(EndClientClosed) })
	if _, err := e.inv.MoveHost(t.Context(), "actor", e.ws, e.host, fb); err != nil {
		t.Fatal(err)
	}
	if r, _ := e.s.Recheck(t.Context(), moved); r != EndAccessRevoked {
		t.Fatalf("after the move: %q", r)
	}
}
