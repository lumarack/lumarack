package sshx

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// TestTestConnection: an unsaved address answers with its host key, compared
// with the pins of the same address; nothing is pinned or stored, no
// credential is offered, and refused addresses and roles stay refused
// (T107).
func TestTestConnection(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	key := edKey(t)
	e.pin(t, key)
	req := TestRequest{Address: epAddr, Port: 22, SSH: true}
	res, err := e.s.TestConnection(t.Context(), e.oper, e.ws, req)
	if err != nil || res.Fingerprint != ssh.FingerprintSHA256(key.PublicKey()) || !slices.Equal(res.SameKeyAs, []string{"db-01"}) {
		t.Fatalf("same key: %+v %v", res, err)
	}
	e.wantEvent(t, ActionConnectionTest, "success")

	e.net.serve(net.JoinHostPort(epAddr, "22"), sshServer(edKey(t)))
	res, err = e.s.TestConnection(t.Context(), e.oper, e.ws, req)
	if err != nil || len(res.SameKeyAs) != 0 || !slices.Equal(res.OtherKeyThan, []string{"db-01"}) {
		t.Fatalf("other key: %+v %v", res, err)
	}
	if _, err := e.scan(t, e.oper); !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("the test must not have replaced the pin: %v", err)
	}
	if n := e.cc.count(); n != 0 {
		t.Fatalf("a credential was used %d times", n)
	}
	for _, bad := range []TestRequest{{Address: "127.0.0.1", Port: 22, SSH: true}, {Address: "169.254.169.254", Port: 80},
		{Address: epAddr, Port: 0}} {
		if _, err := e.s.TestConnection(t.Context(), e.oper, e.ws, bad); !errors.Is(err, ErrDeniedAddress) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if _, err := e.s.TestConnection(t.Context(), e.viewer, e.ws, req); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("viewer: %v", err)
	}
	e.wantEvent(t, ActionConnectionTest, "failure")
}

// What the connection test refuses: a sealed vault, a folder-scoped member,
// a name that resolves to a denied address and a jump host whose key is not
// confirmed or has changed (T107).
func TestTestConnectionRefusals(t *testing.T) {
	t.Parallel()
	e, _ := terminalEnv(t, &device{})
	e.net.names["rebound.example"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	if _, err := e.s.TestConnection(t.Context(), e.oper, e.ws,
		TestRequest{Address: "rebound.example", Port: 22, SSH: true}); !errors.Is(err, ErrDeniedAddress) {
		t.Errorf("a name for loopback: %v", err)
	}
	scoped := e.scopedMember(t, map[string]rbac.Role{e.folder: rbac.RoleOperator})
	req := TestRequest{Address: epAddr, Port: 22, SSH: true}
	if _, err := e.s.TestConnection(t.Context(), scoped, e.ws, req); !errors.Is(err, rbac.ErrForbidden) &&
		!errors.Is(err, rbac.ErrNotVisible) {
		t.Errorf("folder-scoped member: %v", err)
	}
	// e.host's key is pinned and it has a credential (terminalEnv); another
	// jump host has the credential but no confirmed key.
	fresh, _ := e.mkHost(t, e.ws, "fresh", "198.51.100.20")
	p := e.profile(t, "other", "root", credential.SecretPassword, []byte("right"))
	e.override(t, fresh.ID, org.Settings{SSHCredentialProfile: &p})
	e.net.serve("198.51.100.20:22", sshServer(edKey(t)))
	jumped := TestRequest{Address: "10.9.9.9", Port: 22, SSH: true, JumpHostID: fresh.ID}
	if _, err := e.s.TestConnection(t.Context(), e.oper, e.ws, jumped); !errors.Is(err, ErrHostKeyUnconfirmed) {
		t.Errorf("unconfirmed jump key: %v", err)
	}
	jumped.JumpHostID = e.host.ID
	e.net.serve(net.JoinHostPort(epAddr, "22"), sshServer(edKey(t)))
	if _, err := e.s.TestConnection(t.Context(), e.oper, e.ws, jumped); !errors.Is(err, ErrHostKeyChanged) {
		t.Errorf("changed jump key: %v", err)
	}
	if n := e.cc.count(); n != 0 {
		t.Errorf("a credential was used %d times", n)
	}
	e.vault.Seal()
	if _, err := e.s.TestConnection(t.Context(), e.oper, e.ws, req); !errors.Is(err, ErrSealed) {
		t.Errorf("sealed: %v", err)
	}
	e.wantEvent(t, ActionConnectionTest, "failure")
}
