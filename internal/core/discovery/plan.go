package discovery

import (
	"errors"
	"iter"
	"net/netip"
	"slices"
	"strings"

	"github.com/lumarack/lumarack/internal/core/inventory"
)

// Size bounds of one scan (T5.3 Decision 3): at most MaxAddresses.
const (
	MaxAddresses = 1024
	minBitsV4    = 22
	minBitsV6    = 118
)

// Errors of Plan. Their texts are constant.
var (
	ErrInvalidCIDR = errors.New("the range must be one CIDR such as 10.0.0.0/24")
	ErrTooLarge    = errors.New("the range is larger than 1,024 addresses")
	ErrOutOfRange  = errors.New("the range is not inside a range allowed for discovery")
	ErrNoRanges    = errors.New("no range is allowed for discovery in this workspace")
	ErrNoAddresses = errors.New("the range holds no address that may be scanned")
)

// Skip reasons counted by Plan.
const (
	SkipDenied  = "denied"  // inventory.DeniedAddr: loopback, link-local, multicast, metadata…
	SkipOwn     = "own"     // one of the server's own addresses
	SkipNetwork = "network" // an IPv4 network or broadcast address
)

// Plan is a checked scan: the canonical prefix, the number of addresses
// to probe and the skipped ones by reason.
type Plan struct {
	Prefix  netip.Prefix
	Total   int
	Skipped map[string]int
	own     []netip.Addr
	// bcast are the broadcast addresses of the server's IPv4 subnets.
	bcast []netip.Addr
}

// ParseCIDR parses one CIDR in canonical form: a masked prefix with no
// zone and no IPv4-mapped IPv6 address. "10.0.0.5/24" is refused rather
// than guessed at.
func ParseCIDR(s string) (netip.Prefix, error) {
	if len(s) > 64 || strings.TrimSpace(s) != s {
		return netip.Prefix{}, ErrInvalidCIDR
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Zone() != "" || p.Addr().Is4In6() || p != p.Masked() {
		return netip.Prefix{}, ErrInvalidCIDR
	}
	return p, nil
}

// NewPlan checks cidr against the workspace's allowed ranges and the size
// bound, and counts the addresses to probe: every address of the prefix
// except those inventory.DeniedAddr refuses, the server's own addresses,
// and the network and broadcast addresses of IPv4 prefixes of /30 or
// shorter: the scanned one's, and the broadcast address of each of the
// server's own IPv4 subnets, so that no probe is a directed broadcast
// reaching hosts outside the range. own holds the server's interface
// addresses with their prefix lengths (net.InterfaceAddrs).
func NewPlan(cidr string, allowed []netip.Prefix, own []netip.Prefix) (Plan, error) {
	p, err := ParseCIDR(cidr)
	if err != nil {
		return Plan{}, err
	}
	if p.Addr().Is4() && p.Bits() < minBitsV4 || p.Addr().Is6() && p.Bits() < minBitsV6 {
		return Plan{}, ErrTooLarge
	}
	if len(allowed) == 0 {
		return Plan{}, ErrNoRanges
	}
	if !inside(p, allowed) {
		return Plan{}, ErrOutOfRange
	}
	pl := Plan{Prefix: p, Skipped: map[string]int{}}
	for _, o := range own {
		a := o.Addr().WithZone("").Unmap()
		pl.own = append(pl.own, a)
		if a.Is4() && o.Bits() >= 0 && o.Bits() <= 30 {
			pl.bcast = append(pl.bcast, lastAddr(netip.PrefixFrom(a, o.Bits()).Masked()))
		}
	}
	for a := p.Addr(); p.Contains(a); a = a.Next() {
		if reason := pl.skip(a); reason != "" {
			pl.Skipped[reason]++
		} else {
			pl.Total++
		}
		if !a.Next().IsValid() {
			break
		}
	}
	if pl.Total == 0 {
		return Plan{}, ErrNoAddresses
	}
	return pl, nil
}

// inside reports whether p lies entirely within one of allowed.
func inside(p netip.Prefix, allowed []netip.Prefix) bool {
	for _, r := range allowed {
		if r.Addr().Is4() == p.Addr().Is4() && r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func (pl Plan) skip(a netip.Addr) string {
	switch {
	case inventory.DeniedAddr(a):
		return SkipDenied
	case pl.isOwn(a):
		return SkipOwn
	case a.Is4() && pl.Prefix.Bits() <= 30 && (a == pl.Prefix.Addr() || a == lastAddr(pl.Prefix)),
		slices.Contains(pl.bcast, a):
		return SkipNetwork
	}
	return ""
}

func (pl Plan) isOwn(a netip.Addr) bool { return slices.Contains(pl.own, a) }

// lastAddr is the highest address of an IPv4 prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	for i := range b {
		// Bits of byte i that belong to the host part.
		if host := 32 - p.Bits() - 8*(3-i); host >= 8 {
			b[i] = 0xff
		} else if host > 0 {
			b[i] |= 0xff >> (8 - host)
		}
	}
	return netip.AddrFrom4(b)
}

// Addrs yields the addresses to probe, in order.
func (pl Plan) Addrs() iter.Seq[netip.Addr] {
	return func(yield func(netip.Addr) bool) {
		p := pl.Prefix
		for a := p.Addr(); a.IsValid() && p.Contains(a); a = a.Next() {
			if pl.skip(a) == "" && !yield(a) {
				return
			}
		}
	}
}
