package discovery

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func prefixes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func TestPlan(t *testing.T) {
	t.Parallel()
	allowed := prefixes("10.0.0.0/16", "192.168.1.0/24", "fd00:1::/64", "169.254.0.0/16", "127.0.0.0/8",
		"224.0.0.0/4", "0.0.0.0/8", "64:ff9b::/96")
	own := prefixes("10.0.5.10/24", "10.0.8.7/23", "fd00:1::1/64")
	for _, c := range []struct {
		cidr    string
		total   int
		skipped map[string]int
		err     error
	}{
		{cidr: "10.0.5.0/24", total: 253, skipped: map[string]int{SkipNetwork: 2, SkipOwn: 1}},
		{cidr: "10.0.4.0/22", total: 1020, skipped: map[string]int{SkipNetwork: 3, SkipOwn: 1}}, // + 10.0.5.255
		{cidr: "10.0.5.7/32", total: 1, skipped: map[string]int{}},
		{cidr: "10.0.5.6/31", total: 2, skipped: map[string]int{}},
		// The broadcast of the server's 10.0.8.0/23 is a /32 here.
		{cidr: "10.0.9.255/32", err: ErrNoAddresses},
		{cidr: "10.0.9.0/24", total: 254, skipped: map[string]int{SkipNetwork: 2}},
		{cidr: "fd00:1::/118", total: 1023, skipped: map[string]int{SkipOwn: 1}},
		{cidr: "10.0.0.0/21", err: ErrTooLarge},
		{cidr: "fd00:1::/117", err: ErrTooLarge},
		{cidr: "10.1.0.0/24", err: ErrOutOfRange},
		{cidr: "192.168.0.0/23", err: ErrOutOfRange}, // straddles the allowed /24
		{cidr: "fd00:2::/120", err: ErrOutOfRange},
		{cidr: "::ffff:10.0.5.0/120", err: ErrInvalidCIDR},
		{cidr: "10.0.5.5/24", err: ErrInvalidCIDR}, // not masked: refused, not guessed
		{cidr: "10.0.5.0", err: ErrInvalidCIDR},
		{cidr: " 10.0.5.0/24", err: ErrInvalidCIDR},
		{cidr: "10.0.5.0/24,10.0.6.0/24", err: ErrInvalidCIDR},
		{cidr: "bmc.example/24", err: ErrInvalidCIDR},
		{cidr: "fe80::%eth0/120", err: ErrInvalidCIDR},
		// Every address refused: a range an admin allowed by mistake
		// still reaches nothing.
		{cidr: "169.254.169.0/24", err: ErrNoAddresses},
		{cidr: "127.0.0.0/24", err: ErrNoAddresses},
		{cidr: "224.0.0.0/24", err: ErrNoAddresses},
		{cidr: "0.0.0.0/24", err: ErrNoAddresses},
		{cidr: "64:ff9b::7f00:0/120", err: ErrNoAddresses}, // NAT64 of loopback
	} {
		pl, err := NewPlan(c.cidr, allowed, own)
		if !errors.Is(err, c.err) {
			t.Errorf("%s: err %v, want %v", c.cidr, err, c.err)
			continue
		}
		if err != nil {
			continue
		}
		if pl.Total != c.total || len(pl.Skipped) != len(c.skipped) {
			t.Errorf("%s: total %d skipped %v", c.cidr, pl.Total, pl.Skipped)
		}
		for k, v := range c.skipped {
			if pl.Skipped[k] != v {
				t.Errorf("%s: skipped %v, want %v", c.cidr, pl.Skipped, c.skipped)
			}
		}
		n := 0
		for range pl.Addrs() {
			n++
		}
		if n != pl.Total {
			t.Errorf("%s: Addrs yields %d, Total %d", c.cidr, n, pl.Total)
		}
	}
	if _, err := NewPlan("10.0.5.0/24", nil, nil); !errors.Is(err, ErrNoRanges) {
		t.Errorf("no ranges: %v", err)
	}
}

// TestPlanSkipsDenied: denied addresses inside an allowed range are never
// yielded, including metadata and IPv4 embedded in IPv6.
func TestPlanSkipsDenied(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ cidr, addr string }{
		{"100.100.100.0/24", "100.100.100.200"},
		{"fd00:ec2::200/120", "fd00:ec2::254"},
		{"64:ff9b::6464:6400/120", "64:ff9b::6464:64c8"}, // NAT64 of 100.100.100.200
	} {
		pl, err := NewPlan(c.cidr, prefixes(c.cidr), nil)
		if err != nil {
			t.Fatalf("%s: %v", c.cidr, err)
		}
		if slices.Contains(slices.Collect(pl.Addrs()), netip.MustParseAddr(c.addr)) || pl.Skipped[SkipDenied] == 0 {
			t.Errorf("%s yields %s (skipped %v)", c.cidr, c.addr, pl.Skipped)
		}
	}
	// The last IPv6 prefix of the space ends without wrapping.
	pl, err := NewPlan("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00/120", prefixes("ff00::/8"), nil)
	if err == nil || pl.Total != 0 {
		t.Errorf("multicast: %v %+v", err, pl)
	}
}
