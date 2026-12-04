package discovery

import (
	"context"
	"net/netip"
	"testing"
	"time"

	core "github.com/lumarack/lumarack/internal/core/discovery"
)

// TestScanEndToEnd runs core.Scan over the real prober and fake devices.
func TestScanEndToEnd(t *testing.T) {
	t.Parallel()
	n := newFakeNet(t)
	n.add("10.9.0.5", device{https: true, root: idracRoot, ipmi: ipmi20, ssh: "SSH-2.0-OpenSSH_8.0"})
	n.add("10.9.0.6", device{ssh: "SSH-2.0-OpenSSH_9.6"})
	n.add("10.9.0.7", device{silent: true})
	pl, err := core.NewPlan("10.9.0.0/28", []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")},
		[]netip.Prefix{netip.MustParsePrefix("10.9.0.1/16")})
	if err != nil {
		t.Fatal(err)
	}
	var last core.Progress
	res := core.Scan(t.Context(), pl, testProber(n), core.Limits{Workers: 4, PerSecond: 1000,
		PerAddress: 3 * time.Second}, nil, func(p core.Progress) { last = p })
	if res.Status != core.StatusDone || res.Total != 13 || res.Scanned != 13 || res.Found != 2 || last != res.Progress {
		t.Fatalf("result %+v, last %+v", res.Progress, last)
	}
	if r := res.Rows[0]; r.Address != "10.9.0.5" || r.Type != core.TypeBMC || r.Vendor != core.VendorDell {
		t.Errorf("row 0 = %+v", r)
	}
	if r := res.Rows[1]; r.Address != "10.9.0.6" || r.Type != core.TypeSSH || r.Suggest.Kind != "ssh" {
		t.Errorf("row 1 = %+v", r)
	}
	// The server's own address and the network and broadcast addresses
	// were never dialed.
	for _, a := range []string{"10.9.0.0", "10.9.0.1", "10.9.0.15"} {
		if n.dialed(a) {
			t.Errorf("%s dialed", a)
		}
	}
	if !n.dialed("10.9.0.2") {
		t.Error("10.9.0.2 not dialed")
	}
}

// TestScanCancel: cancelling a scan of silent devices returns within a
// second, with every dial ended and the scan marked cancelled.
func TestScanCancel(t *testing.T) {
	t.Parallel()
	n := newFakeNet(t)
	pl, err := core.NewPlan("10.8.0.0/24", []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for a := range pl.Addrs() {
		n.add(a.String(), device{silent: true})
	}
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(300*time.Millisecond, cancel)
	start := time.Now()
	res := core.Scan(ctx, pl, New(Config{Dialer: n}), core.Limits{}, nil, nil)
	if d := time.Since(start); d > 1300*time.Millisecond {
		t.Errorf("cancel took %v", d)
	}
	if res.Status != core.StatusCancelled || res.Scanned != 0 || n.inFlight.Load() != 0 {
		t.Errorf("status %s, scanned %d, in flight %d", res.Status, res.Scanned, n.inFlight.Load())
	}
	if d := n.dials.Load(); d == 0 || d > 32*4 {
		t.Errorf("%d dials started (32 workers × 4 probes at most)", d)
	}
}
