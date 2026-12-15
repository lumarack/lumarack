package sshx

import (
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// DialThrough opens a direct-tcpip channel through the host's pinned SSH
// connection, written as ssh.connect, and closing it closes the SSH
// connection; an unpinned host, a host without an SSH endpoint and a
// denied IP literal are refused before any channel opens (T9.7
// Decision 4).
func TestDialThrough(t *testing.T) {
	t.Parallel()
	e := forwardEnv(t)
	sw := e.throughHost(t)
	seq := e.lastSeq(t)
	c, err := e.s.DialThrough(t.Context(), e.oper, e.ws, sw, e.host.ID, Destination{Host: "db.internal", Port: 5432})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("read %q, %v", buf, err)
	}
	evs := e.eventsAfter(t, seq)
	if len(evs) != 1 || evs[0].action != ActionConnect || evs[0].result != "success" || evs[0].details["connection"] != c.Connection {
		t.Fatalf("events %+v", evs)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if _, _, err := c.client.client.SendRequest("ping", true, nil); err == nil {
		t.Fatal("the SSH connection is still open after Close")
	}

	for _, tc := range []struct {
		name string
		dest Destination
		want error
	}{
		{"loopback literal", Destination{Host: "127.0.0.1", Port: 23}, ErrDeniedAddress},
		{"metadata literal", Destination{Host: "169.254.169.254", Port: 80}, ErrDeniedAddress},
		{"bad name", Destination{Host: "DB.internal", Port: 23}, ErrBadDestination},
		{"bad port", Destination{Host: "db.internal", Port: 0}, ErrBadDestination},
	} {
		if _, err := e.s.DialThrough(t.Context(), e.oper, e.ws, sw, e.host.ID, tc.dest); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if _, err := e.s.DialThrough(t.Context(), e.oper, e.ws, "no-such-host", "no-such-host", Destination{Host: "db.internal", Port: 23}); !errors.Is(err, ErrJumpChain) {
		t.Errorf("unknown host: %v", err)
	}
	// A destination nothing listens on is unreachable, with no text from
	// the jump host.
	_, err = e.s.DialThrough(t.Context(), e.oper, e.ws, sw, e.host.ID, Destination{Host: "nothing.internal", Port: 23})
	if !errors.Is(err, ErrUnreachable) || strings.Contains(err.Error(), "nothing") {
		t.Errorf("closed destination: %v", err)
	}
}

// An unpinned jump host's key refuses the path before its credential is
// used.
func TestDialThroughUnpinned(t *testing.T) {
	t.Parallel()
	e := forwardEnv(t)
	sw := e.throughHost(t)
	if _, err := e.db.ExecContext(t.Context(), `DELETE FROM ssh_host_keys`); err != nil {
		t.Fatal(err)
	}
	_, err := e.s.DialThrough(t.Context(), e.oper, e.ws, sw, e.host.ID, Destination{Host: "db.internal", Port: 5432})
	if !errors.Is(err, ErrHostKeyUnconfirmed) {
		t.Fatalf("unpinned: %v", err)
	}
	var _ net.Conn = &ThroughConn{}
}

// DialThrough authorizes before it reads the jump host: a viewer or a
// member of another workspace is refused as such, and a sealed vault
// dials nothing. A pin reset ends the path at the next Recheck (G7).
func TestDialThroughRefusals(t *testing.T) {
	t.Parallel()
	e := forwardEnv(t)
	sw := e.throughHost(t)
	dest := Destination{Host: "db.internal", Port: 5432}
	if _, err := e.s.DialThrough(t.Context(), e.viewer, e.ws, sw, e.host.ID, dest); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	other := e.workspace(t, "w2")
	outsider := e.member(t, other, rbac.RoleAdmin)
	if _, err := e.s.DialThrough(t.Context(), outsider, e.ws, "no-such-host", "no-such-host", dest); !errors.Is(err, rbac.ErrNotMember) {
		t.Fatalf("outsider: %v", err)
	}
	if _, err := e.s.DialThrough(t.Context(), outsider, other, sw, e.host.ID, dest); !errors.Is(err, ErrJumpChain) {
		t.Fatalf("another workspace's host: %v", err)
	}
	c, err := e.s.DialThrough(t.Context(), e.oper, e.ws, sw, e.host.ID, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Recheck(t.Context()); err != nil {
		t.Fatalf("recheck: %v", err)
	}
	if err := e.s.ResetHostKey(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID); err != nil {
		t.Fatal(err)
	}
	if err := c.Recheck(t.Context()); !errors.Is(err, ErrPinRevoked) {
		t.Fatalf("recheck after reset: %v", err)
	}
	dials := e.net.dialCount()
	e.vault.Seal()
	if _, err := e.s.DialThrough(t.Context(), e.oper, e.ws, sw, e.host.ID, dest); !errors.Is(err, ErrSealed) {
		t.Fatalf("sealed: %v", err)
	}
	if e.net.dialCount() != dials {
		t.Fatal("dialed while sealed")
	}
}

// throughHost adds a host whose resolved jump host is e.host, as a Telnet
// target's host on the jump path, and returns its ID.
func (e *env) throughHost(t *testing.T) string {
	t.Helper()
	h, err := e.inv.CreateHost(t.Context(), "actor", e.ws, inventory.NewHost{FolderID: e.folder, Name: "switch-" + id.New()})
	if err != nil {
		t.Fatal(err)
	}
	e.override(t, h.ID, org.Settings{JumpHost: &e.host.ID})
	return h.ID
}

// DialThrough refuses a jump host that is not the one the host it is for
// resolves, and a host with none: the caller cannot choose the jump host
// (T10.1b2a review M1).
func TestDialThroughResolvedJumpHostOnly(t *testing.T) {
	t.Parallel()
	e := forwardEnv(t)
	sw := e.throughHost(t)
	other, _ := e.hostIn(t, e.folder, "bastion-2", "198.51.100.60")
	plain, _ := e.hostIn(t, e.folder, "plain", "198.51.100.61")
	dest := Destination{Host: "db.internal", Port: 5432}
	for _, tc := range []struct{ name, forHost, jump string }{
		{"another jump host", sw, other.ID},
		{"the host itself", e.host.ID, e.host.ID},
		{"no jump host set", plain.ID, e.host.ID},
	} {
		if _, err := e.s.DialThrough(t.Context(), e.oper, e.ws, tc.forHost, tc.jump, dest); !errors.Is(err, ErrJumpChain) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
