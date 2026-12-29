package inventory

import (
	"errors"
	"testing"
)

// TestBMCEndpointsCaps: each workspace keeps at most its share of the
// polled set, so a large one cannot push the others out, and the whole set
// is capped; SSH and HTTPS endpoints never count. The caps are small here;
// the production values are the constants.
func TestBMCEndpointsCaps(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	big, small := e.workspace(t, "big"), e.workspace(t, "small")
	add := func(ws string, n int, kind string) {
		h := e.host(t, ws, "", kind+"-"+ws)
		for i := range n {
			if _, err := e.s.CreateEndpoint(t.Context(), "u", ws, h.ID,
				NewEndpoint{Kind: kind, Address: "10.0.0." + string(rune('1'+i))}); err != nil {
				t.Fatal(err)
			}
		}
	}
	add(big, 5, "bmc")
	add(big, 3, "ssh")
	add(small, 2, "bmc")
	add(small, 1, "https")

	count := func(list []BMCEndpoint) map[string]int {
		n := map[string]int{}
		for _, ep := range list {
			n[ep.WorkspaceID]++
		}
		return n
	}
	all, err := e.s.BMCEndpoints(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if n := count(all); len(all) != 7 || n[big] != 5 || n[small] != 2 {
		t.Fatalf("uncapped: %v", n)
	}
	per, err := e.s.bmcEndpoints(t.Context(), 3, 100)
	if err != nil {
		t.Fatal(err)
	}
	if n := count(per); n[big] != 3 || n[small] != 2 {
		t.Fatalf("per-workspace cap: %v", n)
	}
	total, err := e.s.bmcEndpoints(t.Context(), 3, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(total) != 4 {
		t.Fatalf("total cap: %d", len(total))
	}
}

// BMCEndpointAddress reads only BMC endpoints of the given workspace, so
// the virtual media listener cannot match another workspace's endpoint
// (T9.9a, T12).
func TestBMCEndpointAddress(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, b := e.workspace(t, "a"), e.workspace(t, "b")
	h := e.host(t, a, "", "server-a")
	bmc, err := e.s.CreateEndpoint(t.Context(), "u", a, h.ID, NewEndpoint{Kind: "bmc", Address: "10.0.0.7"})
	if err != nil {
		t.Fatal(err)
	}
	ssh, err := e.s.CreateEndpoint(t.Context(), "u", a, h.ID, NewEndpoint{Kind: "ssh", Address: "10.0.0.8"})
	if err != nil {
		t.Fatal(err)
	}
	// While BMC actions are off no image is served, and no token is lost.
	if _, err := e.s.BMCEndpointAddress(t.Context(), a, bmc.ID); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("actions off: %v", err)
	}
	e.exec(t, `UPDATE workspaces SET bmc_actions = 1 WHERE id = ?`, a)
	if got, err := e.s.BMCEndpointAddress(t.Context(), a, bmc.ID); err != nil || got != "10.0.0.7" {
		t.Fatalf("BMC endpoint: %q, %v", got, err)
	}
	for name, c := range map[string][2]string{
		"other workspace": {b, bmc.ID},
		"ssh endpoint":    {a, ssh.ID},
		"unknown":         {a, "nope"},
	} {
		if _, err := e.s.BMCEndpointAddress(t.Context(), c[0], c[1]); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v, want ErrNotFound", name, err)
		}
	}
}
