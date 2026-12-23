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
