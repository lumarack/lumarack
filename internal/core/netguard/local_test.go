package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

type one string

func (o one) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr(string(o))}, nil
}

type noDial struct{ t *testing.T }

func (d noDial) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	d.t.Log("dialled", address)
	return nil, errors.New("refused")
}

func TestDialLocal(t *testing.T) {
	t.Parallel()
	for ip, allowed := range map[string]bool{
		"127.0.0.1": true, "::1": true, "10.1.2.3": true, "192.168.1.9": true, "fd12::1": true,
		"::ffff:127.0.0.1": true,
		"203.0.113.7":      false, "8.8.8.8": false, "169.254.169.254": false, "fd00:ec2::254": false,
		"0.0.0.0": false, "224.0.0.1": false, "fe80::1": false, "100.100.100.200": false,
	} {
		g := Guard{Resolver: one(ip), Dialer: noDial{t}, Timeout: time.Second,
			Own: func() ([]netip.Prefix, error) { return nil, nil }}
		_, err := g.DialLocal(t.Context(), "name", 11434)
		if got := errors.Is(err, ErrUnreachable); got != allowed {
			t.Errorf("%s: %v", ip, err)
		}
		if got := g.Check(t.Context(), "name", true) == nil; got != allowed {
			t.Errorf("check %s: %v", ip, got)
		}
	}
}

func TestDialOutside(t *testing.T) {
	t.Parallel()
	for ip, want := range map[string][2]error{ // without and with the tick for internal ones
		"203.0.113.7": {ErrUnreachable, ErrUnreachable}, "2001:db9::1": {ErrUnreachable, ErrUnreachable},
		"10.1.2.3": {ErrPrivate, ErrUnreachable}, "192.168.1.9": {ErrPrivate, ErrUnreachable}, "fd12::1": {ErrPrivate, ErrUnreachable},
		"64:ff9b::a01:203": {ErrPrivate, ErrUnreachable}, "100.64.0.9": {ErrPrivate, ErrUnreachable}, "::ffff:10.1.2.3": {ErrPrivate, ErrUnreachable},
		"127.0.0.1": {ErrDenied, ErrDenied}, "::1": {ErrDenied, ErrDenied}, "169.254.169.254": {ErrDenied, ErrDenied},
		"fe80::1": {ErrDenied, ErrDenied}, "0.0.0.0": {ErrDenied, ErrDenied}, "10.9.9.9": {ErrDenied, ErrDenied},
	} {
		g := Guard{Resolver: one(ip), Dialer: noDial{t}, Timeout: time.Second,
			Own: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("10.9.9.9/24")}, nil }}
		for i, internal := range []bool{false, true} {
			if _, err := g.DialOutside(t.Context(), "name", 443, internal); !errors.Is(err, want[i]) {
				t.Errorf("%s, internal %v: %v, want %v", ip, internal, err, want[i])
			}
			if err := g.CheckOutside(t.Context(), "name", internal); (err == nil) != (want[i] == ErrUnreachable) { //nolint:errorlint // the table's own values
				t.Errorf("check %s, internal %v: %v", ip, internal, err)
			}
		}
	}
}
