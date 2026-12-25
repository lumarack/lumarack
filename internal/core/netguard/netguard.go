// Package netguard dials addresses a user chose, from the server's network
// position (T12, T26, T77, T119): one resolution, every resolved address
// checked against inventory.DeniedAddr and the server's own addresses, and
// only the checked address dialled, so DNS rebinding cannot swap it.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/lumarack/lumarack/internal/core/inventory"
)

// maxResolvedAddrs bounds the addresses of a name that are tried.
const maxResolvedAddrs = 8

// Errors.
var (
	ErrDenied      = errors.New("the address is not allowed")
	ErrUnreachable = errors.New("the address cannot be reached")
	// ErrPrivate: an internal address where only public ones were expected.
	ErrPrivate = errors.New("the address is an internal one")
)

// Resolver looks up a name's addresses; *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Dialer opens a TCP connection; *net.Dialer implements it.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Guard checks and dials addresses. Own returns the server's interface
// addresses; it is required, and an error from it refuses. Reserved returns
// further addresses of Lumarack itself, or is nil. Timeout bounds the
// lookup and each dial.
type Guard struct {
	Resolver Resolver
	Dialer   Dialer
	Own      func() ([]netip.Prefix, error)
	Reserved func(ctx context.Context) ([]netip.Prefix, error)
	Timeout  time.Duration
}

// Self returns a test for the server's own addresses: its interface
// addresses exactly, and every address inside a Reserved prefix. Addresses
// are compared unmapped and without zones.
func (g Guard) Self(ctx context.Context) (func(netip.Addr) bool, error) {
	if g.Own == nil {
		return nil, errors.New("listing interface addresses: not configured")
	}
	prefixes, err := g.Own()
	if err != nil {
		return nil, fmt.Errorf("listing interface addresses: %w", err)
	}
	own := make(map[netip.Addr]bool, len(prefixes))
	for _, p := range prefixes {
		own[p.Addr().WithZone("").Unmap()] = true
	}
	var reserved []netip.Prefix
	if g.Reserved != nil {
		got, err := g.Reserved(ctx)
		if err != nil {
			return nil, fmt.Errorf("listing reserved addresses: %w", err)
		}
		for _, p := range got {
			reserved = append(reserved, unmapPrefix(p))
		}
	}
	return func(a netip.Addr) bool {
		a = a.WithZone("").Unmap()
		if own[a] {
			return true
		}
		for _, p := range reserved {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}, nil
}

// unmapPrefix returns p masked, with an IPv4-mapped address as IPv4.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	a := p.Addr().WithZone("")
	if a.Is4In6() {
		return netip.PrefixFrom(a.Unmap(), max(p.Bits()-96, 0)).Masked()
	}
	return netip.PrefixFrom(a, p.Bits()).Masked()
}

// resolve returns the checked addresses for address: an IP literal as it
// is, or a name resolved once, every address of which must pass.
func (g Guard) resolve(ctx context.Context, address string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(address); err == nil {
		if ip.Zone() != "" || inventory.DeniedAddr(ip) {
			return nil, ErrDenied
		}
		return []netip.Addr{ip.Unmap()}, nil
	}
	rctx, cancel := context.WithTimeout(ctx, g.Timeout)
	defer cancel()
	addrs, err := g.Resolver.LookupNetIP(rctx, "ip", address)
	if err != nil || len(addrs) == 0 {
		return nil, ErrUnreachable
	}
	out := make([]netip.Addr, 0, min(len(addrs), maxResolvedAddrs))
	for _, a := range addrs {
		if a.Zone() != "" || inventory.DeniedAddr(a) {
			return nil, ErrDenied
		}
		if len(out) < maxResolvedAddrs {
			out = append(out, a.Unmap())
		}
	}
	return out, nil
}

// Dial connects to address and port. It also returns the address dialled
// last, for the record, "" if none was tried.
func (g Guard) Dial(ctx context.Context, address string, port int) (net.Conn, string, error) {
	if port < 1 || port > 65535 {
		return nil, "", ErrDenied
	}
	addrs, err := g.resolve(ctx, address)
	if err != nil {
		return nil, "", err
	}
	self, err := g.Self(ctx)
	if err != nil {
		return nil, "", err
	}
	for _, a := range addrs {
		if self(a) {
			return nil, "", ErrDenied
		}
	}
	last := ""
	for _, a := range addrs {
		last = netip.AddrPortFrom(a, uint16(port)).String() // #nosec G115 -- checked above
		dctx, cancel := context.WithTimeout(ctx, g.Timeout)
		c, err := g.Dialer.DialContext(dctx, "tcp", last)
		cancel()
		if err == nil {
			return c, last, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last, ErrUnreachable
}

// sharedPrefix is the address space of carriers' NAT, internal as well.
var sharedPrefix = netip.MustParsePrefix("100.64.0.0/10")

// CheckOutside resolves address and applies the rules of DialOutside.
func (g Guard) CheckOutside(ctx context.Context, address string, internal bool) error {
	_, err := g.outside(ctx, address, internal)
	return err
}

func (g Guard) outside(ctx context.Context, address string, internal bool) ([]netip.Addr, error) {
	addrs, err := g.resolve(ctx, address)
	if err != nil {
		return nil, err
	}
	self, err := g.Self(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if self(a) {
			return nil, ErrDenied
		}
		v4, _ := inventory.EmbeddedV4(a)
		if !internal && (a.IsPrivate() || sharedPrefix.Contains(a) || v4.IsPrivate() || v4.IsValid() && sharedPrefix.Contains(v4)) {
			return nil, ErrPrivate
		}
	}
	return addrs, nil
}

// DialOutside is Dial for a server that an administrator named to send
// something to (R0.17, T205): the server's own, loopback, link-local and
// metadata addresses are refused always, and an internal one unless the
// administrator said that it is meant (internal), so that a public name which
// points inside is noticed.
func (g Guard) DialOutside(ctx context.Context, address string, port int, internal bool) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, ErrDenied
	}
	addrs, err := g.outside(ctx, address, internal)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		dctx, cancel := context.WithTimeout(ctx, g.Timeout)
		c, err := g.Dialer.DialContext(dctx, "tcp", netip.AddrPortFrom(a, uint16(port)).String()) // #nosec G115 -- checked above
		cancel()
		if err == nil {
			return c, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, ErrUnreachable
}

// DialLocal is Dial for a service an administrator deliberately placed on
// this computer or its private network, such as a local language model
// (R0.12, T151): every resolved address must be loopback or private, and a
// metadata address is refused even there. It never reaches the internet.
func (g Guard) DialLocal(ctx context.Context, address string, port int) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, ErrDenied
	}
	addrs, err := g.localAddrs(ctx, address)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		dctx, cancel := context.WithTimeout(ctx, g.Timeout)
		c, err := g.Dialer.DialContext(dctx, "tcp", netip.AddrPortFrom(a, uint16(port)).String()) // #nosec G115 -- checked above
		cancel()
		if err == nil {
			return c, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, ErrUnreachable
}

// Check resolves address and applies the rules of Dial, or of DialLocal when
// local, without connecting.
func (g Guard) Check(ctx context.Context, address string, local bool) error {
	if local {
		_, err := g.localAddrs(ctx, address)
		return err
	}
	addrs, err := g.resolve(ctx, address)
	if err != nil {
		return err
	}
	self, err := g.Self(ctx)
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if self(a) {
			return ErrDenied
		}
	}
	return nil
}

// localAddrs resolves address for DialLocal.
func (g Guard) localAddrs(ctx context.Context, address string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(address); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		rctx, cancel := context.WithTimeout(ctx, g.Timeout)
		defer cancel()
		got, err := g.Resolver.LookupNetIP(rctx, "ip", address)
		if err != nil || len(got) == 0 {
			return nil, ErrUnreachable
		}
		addrs = got
	}
	out := make([]netip.Addr, 0, min(len(addrs), maxResolvedAddrs))
	for _, a := range addrs {
		if a.Zone() != "" || !a.Unmap().IsLoopback() && (!a.Unmap().IsPrivate() || inventory.DeniedAddr(a)) {
			return nil, ErrDenied
		}
		if len(out) < maxResolvedAddrs {
			out = append(out, a.Unmap())
		}
	}
	return out, nil
}
