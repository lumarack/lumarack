package compose

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"
)

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

// The configured listen and advertised addresses, trusted proxies and the
// container's gateways are Lumarack's own (T9.7 deferred L4).
func TestSelfAddrs(t *testing.T) {
	t.Parallel()
	s := &SelfAddrs{
		Listen:  []string{"0.0.0.0:8443", "192.0.2.10:9090", "[2001:db8::10]:443", "lumarack.internal:8443"},
		Hosts:   []string{"lumarack.example.com", "lumarack.example.com:8443", "[2001:db8::20]:8443", "198.51.100.7", "gone.example.com"},
		Proxies: []netip.Prefix{netip.MustParsePrefix("10.9.0.0/30")},
		Gateway: true,
		resolver: fakeResolver{"lumarack.example.com": {netip.MustParseAddr("203.0.113.5")},
			"lumarack.internal": {netip.MustParseAddr("::ffff:172.17.0.2")}},
		routes: func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("172.17.0.1")}, nil },
	}
	got, err := s.Prefixes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var strs []string
	for _, p := range got {
		strs = append(strs, p.String())
	}
	for _, want := range []string{"10.9.0.0/30", "192.0.2.10/32", "2001:db8::10/128", "172.17.0.2/32", "203.0.113.5/32",
		"2001:db8::20/128", "198.51.100.7/32", "172.17.0.1/32"} {
		if !slices.Contains(strs, want) {
			t.Errorf("missing %s in %v", want, strs)
		}
	}
	for _, p := range got {
		if p.Addr().IsUnspecified() {
			t.Errorf("unspecified listen address added: %v", strs)
		}
	}
	s.routes = func() ([]netip.Addr, error) { return nil, errors.New("no /proc") }
	if _, err := s.Prefixes(t.Context()); err == nil {
		t.Error("an unreadable route table did not refuse")
	}
}

// A name that resolved once keeps its addresses when a later lookup fails
// or is slow, and names are looked up concurrently, each in its own time,
// with no cap (security review M1).
func TestSelfAddrsKeepsKnownAnswers(t *testing.T) {
	t.Parallel()
	r := &flakyResolver{answers: map[string][]netip.Addr{}}
	var hosts []string
	for i := range 20 {
		n := "h" + strconv.Itoa(i) + ".example.com"
		hosts = append(hosts, n)
		r.answers[n] = []netip.Addr{netip.AddrFrom4([4]byte{203, 0, 113, byte(i)})}
	}
	r.slow = "h0.example.com"
	s := &SelfAddrs{Hosts: hosts, resolver: r}
	got, err := s.Prefixes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 20 {
		t.Fatalf("first pass: %v", got)
	}
	r.mu.Lock()
	r.fail = true
	r.mu.Unlock()
	got, err = s.Prefixes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 20 || !slices.Contains(got, netip.MustParsePrefix("203.0.113.19/32")) {
		t.Fatalf("after DNS failure: %v", got)
	}
}

// flakyResolver answers from a table; slow waits for the context first,
// unless it times out, and fail makes every lookup fail.
type flakyResolver struct {
	mu      sync.Mutex
	answers map[string][]netip.Addr
	slow    string
	fail    bool
}

func (f *flakyResolver) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	fail, a := f.fail, f.answers[host]
	f.mu.Unlock()
	if fail {
		if host == f.slow {
			<-ctx.Done()
		}
		return nil, errors.New("timeout")
	}
	return a, nil
}

func TestGatewayTables(t *testing.T) {
	t.Parallel()
	v4 := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\nb\neth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\n" +
		"eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n"
	if got := gateways4(v4); len(got) != 1 || got[0] != netip.MustParseAddr("172.17.0.1") {
		t.Errorf("v4: %v", got)
	}
	v6 := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n" +
		"20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n"
	if got := gateways6(v6); len(got) != 1 || got[0] != netip.MustParseAddr("2001:db8::1") {
		t.Errorf("v6: %v", got)
	}
}
