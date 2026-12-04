package discovery

import (
	"context"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeProber answers from a table, or waits until its context ends.
type fakeProber struct {
	mu       sync.Mutex
	inFlight int
	maxSeen  int
	answers  map[string]Evidence
	delay    time.Duration
	calls    atomic.Int64
	gateUses int // Wait calls per probe
}

func (f *fakeProber) Probe(ctx context.Context, addr netip.Addr, gate Gate) (Evidence, error) {
	f.calls.Add(1)
	f.mu.Lock()
	f.inFlight++
	f.maxSeen = max(f.maxSeen, f.inFlight)
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.inFlight--
		f.mu.Unlock()
	}()
	for range f.gateUses {
		if err := gate.Wait(ctx); err != nil {
			return Evidence{}, err
		}
	}
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return Evidence{}, ctx.Err()
		}
	}
	return f.answers[addr.String()], nil
}

func plan(t *testing.T, cidr string) Plan {
	t.Helper()
	pl, err := NewPlan(cidr, prefixes("10.0.0.0/8"), nil)
	if err != nil {
		t.Fatal(err)
	}
	return pl
}

func TestScanWorkers(t *testing.T) {
	t.Parallel()
	f := &fakeProber{delay: 20 * time.Millisecond, answers: map[string]Evidence{
		"10.0.0.9": {Open: []int{22}, SSHBanner: "SSH-2.0-x"}, "10.0.0.3": {IPMI: "2.0"},
	}}
	res := Scan(t.Context(), plan(t, "10.0.0.0/24"), f, Limits{PerSecond: 100000}, nil, nil)
	if res.Status != StatusDone || res.Scanned != 254 || res.Found != 2 || f.maxSeen > 32 || f.maxSeen < 16 {
		t.Fatalf("status %s scanned %d found %d max in flight %d", res.Status, res.Scanned, res.Found, f.maxSeen)
	}
	if res.Rows[0].Address != "10.0.0.3" || res.Rows[1].Address != "10.0.0.9" {
		t.Errorf("rows not sorted: %+v", res.Rows)
	}
}

// TestScanRate: the scan's own rate spaces connection attempts.
func TestScanRate(t *testing.T) {
	t.Parallel()
	f := &fakeProber{gateUses: 2}
	start := time.Now()
	res := Scan(t.Context(), plan(t, "10.0.0.0/28"), f, Limits{PerSecond: 50}, nil, nil)
	// 14 addresses × 2 attempts at 50 a second: at least 26 gaps of 20 ms.
	if d := time.Since(start); res.Scanned != 14 || d < 500*time.Millisecond {
		t.Errorf("scanned %d in %v", res.Scanned, d)
	}
	// A shared gate is waited on as well.
	shared := NewBucket(25, nil, nil)
	start = time.Now()
	Scan(t.Context(), plan(t, "10.0.0.0/29"), f, Limits{PerSecond: 100000}, []Gate{shared}, nil)
	if d := time.Since(start); d < 400*time.Millisecond {
		t.Errorf("shared rate: %v", d)
	}
}

func TestBucket(t *testing.T) {
	t.Parallel()
	now := time.Unix(0, 0)
	var slept []time.Duration
	b := NewBucket(100, func() time.Time { return now }, func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		return nil
	})
	for range 3 {
		if err := b.Wait(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(slept) != 2 || slept[0] != 10*time.Millisecond || slept[1] != 20*time.Millisecond {
		t.Errorf("slept %v", slept)
	}
	now = now.Add(time.Second) // idle time grants no burst
	slept = nil
	_ = b.Wait(t.Context())
	_ = b.Wait(t.Context())
	if len(slept) != 1 || slept[0] != 10*time.Millisecond {
		t.Errorf("after idle slept %v", slept)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := b.Wait(ctx); err == nil {
		t.Error("cancelled wait succeeded")
	}
}

func TestScanTimeouts(t *testing.T) {
	t.Parallel()
	f := &fakeProber{delay: time.Hour, answers: map[string]Evidence{"10.0.0.1": {Open: []int{80}}}}
	// Per address: each probe is cut at PerAddress and counts as scanned.
	res := Scan(t.Context(), plan(t, "10.0.0.0/30"), f, Limits{PerAddress: 50 * time.Millisecond}, nil, nil)
	if res.Status != StatusDone || res.Scanned != 2 || res.Found != 0 {
		t.Errorf("per address: %+v", res)
	}
	// Per scan: the scan ends timed_out with what it had.
	f2 := &fakeProber{delay: 30 * time.Millisecond, answers: map[string]Evidence{"10.0.0.1": {Open: []int{80}}}}
	res = Scan(t.Context(), plan(t, "10.0.0.0/24"), f2, Limits{Workers: 1, PerSecond: 100000,
		PerScan: 200 * time.Millisecond}, nil, nil)
	if res.Status != StatusTimedOut || res.Scanned == 0 || res.Scanned >= 254 || res.Found != 1 {
		t.Errorf("per scan: status %s scanned %d found %d", res.Status, res.Scanned, res.Found)
	}
}

func TestScanCancel(t *testing.T) {
	t.Parallel()
	f := &fakeProber{delay: time.Hour}
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	res := Scan(ctx, plan(t, "10.0.0.0/22"), f, Limits{}, nil, nil)
	if d := time.Since(start); d > time.Second || res.Status != StatusCancelled || res.Scanned != 0 {
		t.Errorf("after %v: %+v", d, res)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.inFlight != 0 || f.calls.Load() > 32 {
		t.Errorf("in flight %d, calls %d", f.inFlight, f.calls.Load())
	}
}

func TestFingerprint(t *testing.T) {
	t.Parallel()
	a := netip.MustParseAddr("10.0.0.1")
	bidi := "\u202e<img src=x onerror=alert(1)>" + strings.Repeat("y", 100)
	for _, c := range []struct {
		name           string
		ev             Evidence
		typ, vendor    string
		kind, driver   string
		ports          []int
		ok             bool
		wantTitleClean bool
	}{
		{name: "nothing", ev: Evidence{}, ok: false},
		{name: "dell root", ev: Evidence{Open: []int{443}, Redfish: &RedfishRoot{Vendor: "Dell", RedfishVersion: "1.17"}},
			typ: TypeBMC, vendor: VendorDell, kind: "bmc", driver: "idrac", ports: []int{443}, ok: true},
		{name: "hpe by oem", ev: Evidence{Redfish: &RedfishRoot{RedfishVersion: "1.6", OEM: []string{"Hpe"}}},
			typ: TypeBMC, vendor: VendorHPE, kind: "bmc", driver: "ilo", ok: true},
		{name: "supermicro", ev: Evidence{Redfish: &RedfishRoot{Vendor: "Supermicro", RedfishVersion: "1.0"}},
			typ: TypeBMC, vendor: VendorSupermicro, kind: "bmc", driver: "supermicro", ok: true},
		{name: "other redfish", ev: Evidence{Redfish: &RedfishRoot{Vendor: "Lenovo", RedfishVersion: "1.0"}},
			typ: TypeBMC, vendor: VendorRedfish, kind: "bmc", driver: "redfish", ok: true},
		{name: "root without version", ev: Evidence{Open: []int{443}, Redfish: &RedfishRoot{Vendor: "Dell"},
			HTTPS: &HTTPAnswer{Status: 200}}, typ: TypeHTTPS, kind: "https", ports: []int{443}, ok: true},
		{name: "ipmi only", ev: Evidence{IPMI: "2.0"}, typ: TypeBMC, kind: "bmc", ports: []int{623}, ok: true},
		{name: "ilo title", ev: Evidence{Open: []int{443}, HTTPS: &HTTPAnswer{Status: 200, Title: "iLO 5"}},
			typ: TypeBMC, vendor: VendorHPE, kind: "bmc", driver: "ilo", ports: []int{443}, ok: true},
		{name: "kilo is not ilo", ev: Evidence{Open: []int{443}, HTTPS: &HTTPAnswer{Status: 200, Title: "Kilo panel"}},
			typ: TypeHTTPS, kind: "https", ports: []int{443}, ok: true},
		{name: "megarac", ev: Evidence{HTTPS: &HTTPAnswer{Status: 200, Server: "MegaRAC"}},
			typ: TypeBMC, kind: "bmc", ok: true},
		{name: "idrac server header on 80", ev: Evidence{Open: []int{80}, HTTP: &HTTPAnswer{Status: 302, Title: "iDRAC"}},
			typ: TypeBMC, vendor: VendorDell, kind: "bmc", driver: "idrac", ports: []int{80}, ok: true},
		{name: "plain http", ev: Evidence{Open: []int{80}, HTTP: &HTTPAnswer{Status: 200}}, typ: TypeHTTPS,
			ports: []int{80}, ok: true},
		{name: "ssh", ev: Evidence{Open: []int{22}, SSHBanner: "SSH-2.0-OpenSSH"}, typ: TypeSSH, kind: "ssh",
			ports: []int{22}, ok: true},
		{name: "open port only", ev: Evidence{Open: []int{22, 22, 9999}}, typ: TypeUnknown, ports: []int{22}, ok: true},
		{name: "bad ipmi value", ev: Evidence{IPMI: "<b>"}, ok: false},
		{name: "hostile", ev: Evidence{Open: []int{443}, HTTPS: &HTTPAnswer{Status: 200, Title: bidi, Server: bidi}},
			typ: TypeHTTPS, kind: "https", ports: []int{443}, ok: true, wantTitleClean: true},
	} {
		r, ok := Fingerprint(a, c.ev)
		if ok != c.ok {
			t.Errorf("%s: ok %v", c.name, ok)
			continue
		}
		if !ok {
			continue
		}
		kind, driver := "", ""
		if r.Suggest != nil {
			kind, driver = r.Suggest.Kind, r.Suggest.Driver
		}
		if r.Type != c.typ || r.Vendor != c.vendor || kind != c.kind || driver != c.driver ||
			len(r.Ports) != len(c.ports) {
			t.Errorf("%s: %+v (suggest %s/%s)", c.name, r, kind, driver)
		}
		if c.wantTitleClean && (len(r.HTTPS.Title) != MaxText || !strings.HasPrefix(r.HTTPS.Title, "???<img")) {
			t.Errorf("%s: title %q", c.name, r.HTTPS.Title)
		}
	}
}

func TestClean(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"  iDRAC 9 ":             "iDRAC 9",
		"a\x00b\x1bc\x7fd":       "a?b?c?d",
		"é":                      "??",
		strings.Repeat("z", 100): strings.Repeat("z", 64),
		"\u202eevil\u2066":       "???evil???",
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestScanNoLeak: after a cancelled scan returns, no goroutine of it is
// left. Not parallel, so other tests' goroutines do not count.
func TestScanNoLeak(t *testing.T) { //nolint:paralleltest // counts goroutines
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	Scan(ctx, plan(t, "10.0.0.0/22"), &fakeProber{delay: time.Hour, gateUses: 1}, Limits{}, nil, nil)
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Errorf("%d goroutines left (before %d)", n, before)
	}
}
