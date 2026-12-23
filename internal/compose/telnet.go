package compose

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/telnetx"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Bounds on resolving the configured names of Lumarack itself.
const (
	// reservedResolveTimeout bounds each name's lookup; names are looked
	// up concurrently.
	reservedResolveTimeout = 2 * time.Second
	// maxRouteBytes bounds reading a /proc route table; a longer table
	// refuses the check.
	maxRouteBytes = 256 << 10
)

// TelnetConfig holds what the Telnet service needs from a shell.
type TelnetConfig struct {
	DB    *sql.DB
	Audit *audit.Log
	Authz *rbac.Service
	Inv   *inventory.Service
	SSH   *sshx.Service
	Vault *vault.Service
	// Self lists Lumarack's own configured addresses beyond its
	// interfaces (T9.7 deferred L4); nil adds none.
	Self *SelfAddrs
	// Creds answers a VNC server with a stored password (R0.12).
	Creds *credential.Service
}

// Telnet builds the Telnet service (T9.7): the server's interface
// addresses (OwnPrefixes) and the configured ones (Self) are refused as
// targets and after resolution.
func Telnet(c TelnetConfig) *telnetx.Service {
	cfg := telnetx.Config{DB: c.DB, Audit: c.Audit, Authz: c.Authz, Inventory: c.Inv,
		SSH: telnetx.SSHDialer{S: c.SSH}, Vault: c.Vault, Own: OwnPrefixes}
	if c.Self != nil {
		cfg.Reserved = c.Self.Prefixes
	}
	return telnetx.New(cfg)
}

// SelfAddrs are addresses at which Lumarack itself can be reached that are
// not interface addresses: in a container or behind NAT, the address a
// client uses is not the container's. A Telnet target there would reach
// Lumarack's own listeners from the server's position. Use it by pointer:
// it remembers each name's last answer.
type SelfAddrs struct {
	// Listen are listener addresses (host:port), such as the app's and the
	// metrics listener's; an unspecified host adds nothing.
	Listen []string
	// Hosts are names or addresses clients use for Lumarack, with or
	// without a port (allowed_hosts, the BMC proxy domain). Names are
	// resolved on every check, concurrently, each within 2 s.
	Hosts []string
	// Proxies are the trusted reverse proxies' prefixes.
	Proxies []netip.Prefix
	// Gateway adds the default gateways when running in a container: the
	// container host, which publishes Lumarack's ports.
	Gateway bool
	// Logger is told once per name that fails to resolve; nil logs nothing.
	Logger *slog.Logger

	// resolver and routes are replaced in tests.
	resolver interface {
		LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	}
	routes func() ([]netip.Addr, error)

	mu sync.Mutex
	// known is each name's addresses from any earlier answer, so that a
	// passing DNS failure never shrinks the set (security review M1).
	known map[string][]netip.Addr
	// warned are the names whose failure was logged.
	warned map[string]bool
}

// Prefixes returns the addresses as prefixes. A name that does not resolve
// in time keeps the addresses it resolved to before; one that never
// resolved adds nothing (and is logged once), so that a DNS problem does
// not stop Telnet.
func (s *SelfAddrs) Prefixes(ctx context.Context) ([]netip.Prefix, error) {
	out := append([]netip.Prefix(nil), s.Proxies...)
	var names []string
	seen := map[string]bool{}
	add := func(host string) {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
		if host == "" {
			return
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			if !ip.IsUnspecified() {
				ip = ip.WithZone("").Unmap()
				out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
			}
			return
		}
		if n := strings.ToLower(host); !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	for _, l := range s.Listen {
		if h, _, err := net.SplitHostPort(l); err == nil {
			add(h)
		}
	}
	for _, h := range s.Hosts {
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
		add(h)
	}
	for _, a := range s.resolve(ctx, names) {
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	if s.Gateway {
		routes := s.routes
		if routes == nil {
			routes = defaultGateways
		}
		gws, err := routes()
		if err != nil {
			return nil, err
		}
		for _, g := range gws {
			out = append(out, netip.PrefixFrom(g, g.BitLen()))
		}
	}
	return out, nil
}

// resolve looks every name up at once, each within reservedResolveTimeout,
// and returns the new answers together with every earlier one.
func (s *SelfAddrs) resolve(ctx context.Context, names []string) []netip.Addr {
	if len(names) == 0 {
		return nil
	}
	r := s.resolver
	if r == nil {
		r = net.DefaultResolver
	}
	answers := make([][]netip.Addr, len(names))
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Go(func() {
			rctx, cancel := context.WithTimeout(ctx, reservedResolveTimeout)
			defer cancel()
			answers[i], errs[i] = r.LookupNetIP(rctx, "ip", n)
		})
	}
	wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.known == nil {
		s.known, s.warned = map[string][]netip.Addr{}, map[string]bool{}
	}
	var out []netip.Addr
	for i, n := range names {
		for _, a := range answers[i] {
			a = a.WithZone("").Unmap()
			if !slices.Contains(s.known[n], a) {
				s.known[n] = append(s.known[n], a)
			}
		}
		if errs[i] != nil && len(s.known[n]) == 0 && !s.warned[n] && s.Logger != nil {
			s.warned[n] = true
			s.Logger.Warn("a configured name of Lumarack does not resolve; Telnet targets at its address are not refused",
				"name", n)
		}
		out = append(out, s.known[n]...)
	}
	return out
}

// InContainer reports whether the process runs in a Docker or Podman
// container or a Kubernetes pod.
func InContainer() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}
	for _, f := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(f); err == nil {
			return true
		}
	}
	return false
}

// defaultGateways reads the default routes' gateways from /proc. A missing
// IPv6 table is not an error.
func defaultGateways() ([]netip.Addr, error) {
	v4, err := readBounded("/proc/net/route")
	if err != nil {
		return nil, err
	}
	gws := gateways4(v4)
	if v6, err := readBounded("/proc/net/ipv6_route"); err == nil {
		gws = append(gws, gateways6(v6)...)
	}
	return gws, nil
}

func readBounded(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- a fixed /proc path
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	// A seq_file answers about a page per read: read to the end, and refuse
	// a table so long that a default route could be cut off.
	b, err := io.ReadAll(io.LimitReader(f, maxRouteBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxRouteBytes {
		return "", fmt.Errorf("reading %s: longer than %d bytes", path, maxRouteBytes)
	}
	return string(b), nil
}

// gateways4 returns the gateways of the default routes in a /proc/net/route
// table: "Iface Destination Gateway …", addresses in little-endian hex.
func gateways4(table string) []netip.Addr {
	var out []netip.Addr
	for i, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 3 || f[1] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil || len(b) != 4 {
			continue
		}
		a := netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]})
		if !a.IsUnspecified() {
			out = append(out, a)
		}
	}
	return out
}

// gateways6 returns the next hops of the default routes in a
// /proc/net/ipv6_route table: "dest dest_len src src_len next_hop …", in
// hex.
func gateways6(table string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != strings.Repeat("0", 32) || f[1] != "00" {
			continue
		}
		b, err := hex.DecodeString(f[4])
		if err != nil || len(b) != 16 {
			continue
		}
		a := netip.AddrFrom16([16]byte(b))
		if !a.IsUnspecified() {
			out = append(out, a)
		}
	}
	return out
}
