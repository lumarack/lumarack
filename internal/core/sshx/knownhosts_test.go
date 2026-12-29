package sshx

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx/knownkeys"
)

// TestKnownHostsImport (T223): only a host without a confirmed key takes one
// from a file, only as it was shown, and the server's own key still decides.
func TestKnownHostsImport(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	right, wrong := edKey(t), edKey(t)
	line := func(addr string, k ssh.Signer) string {
		return addr + " " + string(ssh.MarshalAuthorizedKey(k.PublicKey()))
	}
	d := e.at(epAddr+":22", &device{key: right, user: "root", password: "pw"})
	p := e.profile(t, "root", "root", credential.SecretPassword, []byte("pw"))
	e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &p})

	pinned, pinnedEP := e.mkHost(t, e.ws, "pinned", "198.51.100.31")
	seen, seenEP := e.mkHost(t, e.ws, "seen", "198.51.100.32")
	twice, _ := e.mkHost(t, e.ws, "twice", "198.51.100.33")
	liar, liarEP := e.mkHost(t, e.ws, "liar", "198.51.100.34")
	revoked, _ := e.mkHost(t, e.ws, "revoked", "198.51.100.35")
	e.mkHost(t, e.ws, "unknown", "198.51.100.36")
	other := e.workspace(t, "w2")
	_, foreignEP := e.mkHost(t, other, "foreign", epAddr)
	e.at("198.51.100.31:22", &device{key: right})
	e.at("198.51.100.32:22", &device{key: right})
	stolen := e.at("198.51.100.34:22", &device{key: right, user: "root", password: "pw"})
	e.override(t, liar.ID, org.Settings{SSHCredentialProfile: &p})
	for _, h := range []struct{ host, ep string }{{pinned.ID, pinnedEP.ID}, {seen.ID, seenEP.ID}} {
		if _, err := e.s.ScanHostKey(t.Context(), e.admin, e.ws, h.host, h.ep); !errors.Is(err, ErrHostKeyUnconfirmed) {
			t.Fatal(err)
		}
	}
	e.confirmPending(t, pinned.ID, pinnedEP.ID)

	file := []byte(line(epAddr, right) + line("198.51.100.31", wrong) + line("198.51.100.32", wrong) + line("198.51.100.33", right) +
		line("198.51.100.33", wrong) + line("198.51.100.34", wrong) + line("198.51.100.35", right) + "@revoked " + line("198.51.100.35", right))
	for _, u := range []string{e.oper, e.viewer} {
		if _, err := e.s.PlanKnownHosts(t.Context(), u, e.ws, file); !errors.Is(err, rbac.ErrForbidden) {
			t.Fatalf("plan: %v", err)
		}
		if _, err := e.s.ConfirmKnownHosts(t.Context(), u, e.ws, file, nil); !errors.Is(err, rbac.ErrForbidden) {
			t.Fatalf("confirm: %v", err)
		}
	}
	plan, err := e.s.PlanKnownHosts(t.Context(), e.admin, e.ws, file)
	if err != nil || plan.Unmatched != 1 {
		t.Fatalf("%+v, %v", plan, err)
	}
	want := map[string]string{e.host.ID: KnownNew, pinned.ID: KnownDiffers, seen.ID: KnownDiffers, twice.ID: KnownUnclear, liar.ID: KnownNew, revoked.ID: KnownRevoked}
	chosen := []KnownChoice{{EndpointID: foreignEP.ID, Fingerprint: ssh.FingerprintSHA256(right.PublicKey())}}
	for _, h := range plan.Hosts {
		if h.State != want[h.HostID] {
			t.Errorf("%s: %s, want %s", h.HostName, h.State, want[h.HostID])
		}
		delete(want, h.HostID)
		chosen = append(chosen, KnownChoice{EndpointID: h.EndpointID, Fingerprint: h.Fingerprint})
	}
	if len(want) != 0 {
		t.Errorf("not listed: %v", want)
	}
	if n, err := e.s.ConfirmKnownHosts(t.Context(), e.admin, e.ws, file, []KnownChoice{{EndpointID: e.ep.ID, Fingerprint: "SHA256:other"}}); err != nil || n != 0 {
		t.Fatalf("another fingerprint: %d, %v", n, err)
	}
	// Everything is asked for; only what is new is taken.
	if n, err := e.s.ConfirmKnownHosts(t.Context(), e.admin, e.ws, file, chosen); err != nil || n != 2 {
		t.Fatalf("confirmed %d, %v", n, err)
	}
	if ev := e.wantEvent(t, ActionHostKeyImport, "success"); !strings.Contains(ev.raw, `"confirmed":2`) {
		t.Fatalf("event %s", ev.raw)
	}
	v, err := e.s.HostKey(t.Context(), e.admin, e.ws, pinned.ID, pinnedEP.ID)
	if err != nil || v.Pinned.Fingerprint != ssh.FingerprintSHA256(right.PublicKey()) {
		t.Fatalf("a confirmed key was replaced: %+v, %v", v, err)
	}
	if _, err := e.connect(t, e.oper, e.host.ID, e.ep.ID); err != nil || d.authTries() == 0 {
		t.Fatalf("connect: %v", err)
	}
	if _, err := e.connect(t, e.oper, liar.ID, liarEP.ID); !errors.Is(err, ErrHostKeyChanged) || stolen.authTries() != 0 {
		t.Fatalf("the file named another key: %v, %d tries", err, stolen.authTries())
	}
	if _, err := e.s.PlanKnownHosts(t.Context(), e.admin, e.ws, []byte("x")); !errors.Is(err, knownkeys.ErrFormat) {
		t.Fatal(err)
	}
}
