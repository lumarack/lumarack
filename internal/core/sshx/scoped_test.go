package sshx

import (
	"errors"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// scopedMember adds a folder-scoped member of e.ws with base role none and
// the given grants (folder ID to role, operators with run_fleet off).
func (e *env) scopedMember(t *testing.T, grants map[string]rbac.Role) string {
	t.Helper()
	u := "u-" + id.New()
	if _, err := e.db.ExecContext(t.Context(), `INSERT INTO users (id, username) VALUES (?, ?)`, u, u); err != nil {
		t.Fatal(err)
	}
	if err := e.rbac.SetScopedMembership(t.Context(), "actor", u, e.ws, rbac.RoleNone); err != nil {
		t.Fatal(err)
	}
	for f, r := range grants {
		if err := e.rbac.SetGrant(t.Context(), "actor", u, e.ws, f, r, false); err != nil {
			t.Fatal(err)
		}
	}
	return u
}

// hiddenFolder adds a top-level folder no scoped member is granted.
func (e *env) hiddenFolder(t *testing.T, name string) string {
	t.Helper()
	f, err := e.org.CreateFolder(t.Context(), "actor", e.ws, org.NewFolder{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return f.ID
}

// hostIn adds a host with one SSH endpoint at addr in folder.
func (e *env) hostIn(t *testing.T, folder, name, addr string) (inventory.Host, inventory.Endpoint) {
	t.Helper()
	h, err := e.inv.CreateHost(t.Context(), "actor", e.ws, inventory.NewHost{FolderID: folder, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	ep, err := e.inv.CreateEndpoint(t.Context(), "actor", e.ws, h.ID, inventory.NewEndpoint{Kind: "ssh", Address: addr})
	if err != nil {
		t.Fatal(err)
	}
	return h, ep
}

// TestScopedConnections (T10.1b2a): a folder-scoped operator opens
// terminals, SFTP and forwards on hosts inside their grant and on nothing
// else; a hidden host answers exactly as a missing one; a viewer grant is
// refused as forbidden; host keys stay with workspace-wide members; and a
// revoked grant or a host moved out of the grant ends what is open at the
// next recheck.
func TestScopedConnections(t *testing.T) {
	t.Parallel()
	e, _ := filesEnv(t)
	dc2 := e.hiddenFolder(t, "DC2")
	hb, hbEP := e.hostIn(t, dc2, "db-hidden", "198.51.100.40")
	scoped := e.scopedMember(t, map[string]rbac.Role{e.folder: rbac.RoleOperator})
	viewerGrant := e.scopedMember(t, map[string]rbac.Role{e.folder: rbac.RoleViewer})
	size := TerminalSize{Cols: 80, Rows: 24}

	term, err := e.open(t, scoped, size)
	if err != nil {
		t.Fatalf("terminal inside the grant: %v", err)
	}
	if err := term.Recheck(t.Context()); err != nil {
		t.Fatalf("recheck: %v", err)
	}
	files := e.files(t, scoped)
	if err := files.Recheck(t.Context()); err != nil {
		t.Fatalf("files recheck: %v", err)
	}
	fw, err := e.forward(t, scoped, ForwardOptions{})
	if err != nil {
		t.Fatalf("forward inside the grant: %v", err)
	}
	if r := fw.recheck(t.Context()); r != "" {
		t.Fatalf("forward recheck: %s", r)
	}

	// Outside the grant: the hidden host and a missing one answer alike.
	_, hidden := e.s.OpenTerminal(t.Context(), scoped, e.ws, hb.ID, hbEP.ID, size)
	_, missing := e.s.OpenTerminal(t.Context(), scoped, e.ws, id.New(), hbEP.ID, size)
	if !errors.Is(hidden, ErrNotFound) || !errors.Is(missing, ErrNotFound) || hidden.Error() != missing.Error() {
		t.Fatalf("hidden %v, missing %v", hidden, missing)
	}
	if _, err := e.s.OpenFiles(t.Context(), scoped, e.ws, hb.ID, hbEP.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("files outside the grant: %v", err)
	}
	if _, err := e.s.OpenForward(t.Context(), scoped, e.ws, hb.ID, hbEP.ID,
		ForwardOptions{Listener: loopback(t), Destination: Destination{Host: "db.internal", Port: 5432}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("forward outside the grant: %v", err)
	}
	// The endpoint of a hidden host on a granted host's path is not the
	// granted host's.
	if _, err := e.s.OpenTerminal(t.Context(), scoped, e.ws, e.host.ID, hbEP.ID, size); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hidden endpoint on a granted host: %v", err)
	}
	ev := e.wantEvent(t, ActionConnect, "failure")
	if ev.details["error"] != ErrNotFound.Error() {
		t.Errorf("refusal event: %s", ev.raw)
	}

	// A viewer grant shows the host but gives no connect.
	if _, err := e.open(t, viewerGrant, size); !errors.Is(err, rbac.ErrForbidden) || errors.Is(err, rbac.ErrNotVisible) {
		t.Fatalf("viewer grant: %v", err)
	}
	// Host keys stay workspace-wide (T10.1 Decision 6).
	if _, err := e.s.ScanHostKey(t.Context(), scoped, e.ws, e.host.ID, e.ep.ID); !errors.Is(err, rbac.ErrScoped) {
		t.Fatalf("scan: %v", err)
	}

	// Revoking the grant ends the terminal, SFTP and the forward at the
	// next recheck, as access revoked.
	if err := e.rbac.RemoveGrant(t.Context(), "actor", scoped, e.ws, e.folder); err != nil {
		t.Fatal(err)
	}
	if err := term.Recheck(t.Context()); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("terminal after revoke: %v", err)
	}
	if err := files.Recheck(t.Context()); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("files after revoke: %v", err)
	}
	if r := fw.recheck(t.Context()); r != EndAccessRevoked {
		t.Fatalf("forward after revoke: %s", r)
	}

	// Moving the host out of the grant ends a terminal the same way.
	if err := e.rbac.SetGrant(t.Context(), "actor", scoped, e.ws, e.folder, rbac.RoleOperator, false); err != nil {
		t.Fatal(err)
	}
	term2, err := e.open(t, scoped, size)
	if err != nil {
		t.Fatalf("terminal after the new grant: %v", err)
	}
	if _, err := e.inv.MoveHost(t.Context(), "actor", e.ws, e.host.ID, dc2); err != nil {
		t.Fatal(err)
	}
	if err := term2.Recheck(t.Context()); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("terminal after the move: %v", err)
	}
}

// TestScopedJumpTransit (T10.1 Decision 5): a folder-scoped operator
// connects to a granted host through a jump host outside their grant. The
// jump host is transit: its credential is used, but the member can open
// nothing on it, and no refusal names it.
func TestScopedJumpTransit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	dc2 := e.hiddenFolder(t, "DC2")
	const jAddr = "198.51.100.31"
	j, jEP := e.hostIn(t, dc2, "jump-hidden", jAddr)
	pT := e.profile(t, "target", "root", credential.SecretPassword, []byte("pw-target"))
	pJ := e.profile(t, "jump", "jump", credential.SecretPassword, []byte("pw-jump"))
	e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &pT, JumpHost: &j.ID})
	e.override(t, j.ID, org.Settings{SSHCredentialProfile: &pJ})
	e.at(jAddr+":22", &device{key: edKey(t), user: "jump", password: "pw-jump"})
	e.at(epAddr+":22", &device{key: edKey(t), user: "root", password: "pw-target"})
	for _, hop := range []struct{ host, ep string }{{j.ID, jEP.ID}, {e.host.ID, e.ep.ID}} {
		if _, err := e.connect(t, e.oper, e.host.ID, e.ep.ID); !errors.Is(err, ErrHostKeyUnconfirmed) {
			t.Fatalf("before confirming %s: %v", hop.host, err)
		}
		e.confirmPending(t, hop.host, hop.ep)
	}
	scoped := e.scopedMember(t, map[string]rbac.Role{e.folder: rbac.RoleOperator})

	before := e.cc.count()
	c, err := e.connect(t, scoped, e.host.ID, e.ep.ID)
	if err != nil {
		t.Fatalf("through a hidden jump host: %v", err)
	}
	if len(c.Hops) != 2 || c.Hops[0].HostID != j.ID || e.cc.count() != before+2 {
		t.Fatalf("hops %v, credential uses %d", c.Hops, e.cc.count()-before)
	}
	if err := e.s.recheck(t.Context(), scoped, e.ws, c); err != nil {
		t.Fatalf("recheck: %v", err)
	}
	// The jump host itself is not the member's to open.
	if _, err := e.connect(t, scoped, j.ID, jEP.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("connect to the jump host: %v", err)
	}
	if _, err := e.s.DialThrough(t.Context(), scoped, e.ws, j.ID, j.ID, Destination{Host: "db.internal", Port: 23}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("dial through the jump host for itself: %v", err)
	}

	// A refusal at the jump host names neither it nor its address.
	e.at(jAddr+":22", &device{key: edKey(t), user: "jump", password: "pw-jump"})
	_, err = e.connect(t, scoped, e.host.ID, e.ep.ID)
	if !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("changed jump host key: %v", err)
	}
	for _, leak := range []string{j.ID, "jump-hidden", jAddr, jEP.ID} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("refusal %q names %q", err, leak)
		}
	}
}

// TestScopedDialThrough (T10.1b2a): the Telnet path through a jump host
// needs connect on the Telnet target's host, not on the jump host, records
// that host as for_host, and its recheck asks about it.
func TestScopedDialThrough(t *testing.T) {
	t.Parallel()
	e := forwardEnv(t)
	dc2 := e.hiddenFolder(t, "DC2")
	telnetHost, _ := e.hostIn(t, e.folder, "switch-01", "198.51.100.50")
	hidden, _ := e.hostIn(t, dc2, "switch-hidden", "198.51.100.51")
	if _, err := e.inv.MoveHost(t.Context(), "actor", e.ws, e.host.ID, dc2); err != nil {
		t.Fatal(err)
	}
	e.override(t, telnetHost.ID, org.Settings{JumpHost: &e.host.ID})
	e.override(t, hidden.ID, org.Settings{JumpHost: &e.host.ID})
	scoped := e.scopedMember(t, map[string]rbac.Role{e.folder: rbac.RoleOperator})
	dest := Destination{Host: "db.internal", Port: 5432}

	tc, err := e.s.DialThrough(t.Context(), scoped, e.ws, telnetHost.ID, e.host.ID, dest)
	if err != nil {
		t.Fatalf("through the hidden jump host for a granted host: %v", err)
	}
	t.Cleanup(func() { _ = tc.Close() })
	ev := e.wantEvent(t, ActionConnect, "success")
	if ev.details["host"] != e.host.ID || ev.details["for_host"] != telnetHost.ID {
		t.Errorf("event %s", ev.raw)
	}
	if err := tc.Recheck(t.Context()); err != nil {
		t.Fatalf("recheck: %v", err)
	}
	if _, err := e.s.DialThrough(t.Context(), scoped, e.ws, hidden.ID, e.host.ID, dest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("for a hidden host: %v", err)
	}
	// The caller cannot pick another jump host for a granted host: a hidden
	// one and a missing one are refused alike (review M1).
	_, viaHidden := e.s.DialThrough(t.Context(), scoped, e.ws, telnetHost.ID, hidden.ID, dest)
	_, viaMissing := e.s.DialThrough(t.Context(), scoped, e.ws, telnetHost.ID, id.New(), dest)
	if !errors.Is(viaHidden, ErrJumpChain) || !errors.Is(viaMissing, ErrJumpChain) {
		t.Fatalf("another jump host: %v, %v", viaHidden, viaMissing)
	}
	if err := e.rbac.RemoveGrant(t.Context(), "actor", scoped, e.ws, e.folder); err != nil {
		t.Fatal(err)
	}
	if err := tc.Recheck(t.Context()); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("recheck after revoke: %v", err)
	}
}
