package sshx

import (
	"errors"
	"net"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"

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
