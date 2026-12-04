// Package discovery holds discovery's network probes (T5.3): TCP connects,
// the SSH banner, one unauthenticated GET of the Redfish service root and
// of /, and one IPMI Get Channel Authentication Capabilities datagram. It
// sends only fixed bytes built from the scanned address (requestBytes,
// ipmiRequest), so no probe can carry a credential, cookie or session
// (T31); it imports no vault or credential package (TestNoSecretsImports).
// HTTPS goes through tlslegacy.ProbeTLS, which never pins (T44).
package discovery

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	core "github.com/lumarack/lumarack/internal/core/discovery"
	"github.com/lumarack/lumarack/internal/core/inventory"
)

// Ports probed. Nothing else is touched.
const (
	portSSH   = 22
	portHTTP  = 80
	portHTTPS = 443
	portIPMI  = 623
)

// ipmiRequest is an RMCP / IPMI v1.5 Get Channel Authentication
// Capabilities request: RMCP header, a session-less header (auth type
// NONE, sequence 0, session 0), then rsAddr 0x20, NetFn App, rqAddr 0x81,
// command 0x38 for the current channel with the IPMI 2.0 bit, maximum
// privilege Administrator, and both checksums. It names no user. RAKP and
// Open Session are never sent: they take a user name and return a hash
// of that user's password.
var ipmiRequest = [23]byte{
	0x06, 0x00, 0xff, 0x07,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09,
	0x20, 0x18, 0xc8, 0x81, 0x00, 0x38, 0x8e, 0x04, 0xb5,
}

// Bounds on the SSH and IPMI reads.
const (
	maxBanner = 255
	maxIPMI   = 512
)

// Dialer opens TCP and UDP connections; *net.Dialer implements it.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Config holds a Prober's dialer and timeouts. Zero timeouts take the
// defaults of T5.3 Decision 3.
type Config struct {
	Dialer Dialer
	// Connect bounds a TCP connect (1.5 s), Handshake a TLS handshake
	// (4 s), Read an HTTP exchange after connecting (6 s), Banner the SSH
	// banner (3 s) and IPMI the wait for a reply (2 s).
	Connect, Handshake, Read, Banner, IPMI time.Duration
}

// Prober implements core.Prober.
type Prober struct{ cfg Config }

// New returns a Prober.
func New(cfg Config) *Prober {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&cfg.Connect, 1500*time.Millisecond)
	def(&cfg.Handshake, 4*time.Second)
	def(&cfg.Read, 6*time.Second)
	def(&cfg.Banner, 3*time.Second)
	def(&cfg.IPMI, 2*time.Second)
	return &Prober{cfg: cfg}
}

var errDenied = errors.New("address not allowed")

// Probe runs the probes of one address. Every dial waits on gate first.
// It returns once every probe has ended, with their connections closed.
func (p *Prober) Probe(ctx context.Context, addr netip.Addr, gate core.Gate) (core.Evidence, error) {
	if !addr.IsValid() || addr.Zone() != "" || inventory.DeniedAddr(addr) {
		return core.Evidence{}, errDenied
	}
	addr = addr.Unmap()
	d := gated{d: p.cfg.Dialer, gate: gate, parent: ctx, timeout: p.cfg.Connect}
	var (
		mu sync.Mutex
		ev core.Evidence
		wg sync.WaitGroup
	)
	open := func(port int) {
		mu.Lock()
		ev.Open = append(ev.Open, port)
		mu.Unlock()
	}
	wg.Go(func() {
		if banner, ok := p.ssh(ctx, d, addr); ok {
			open(portSSH)
			mu.Lock()
			ev.SSHBanner = banner
			mu.Unlock()
		}
	})
	wg.Go(func() {
		if a, ok := p.http(ctx, d, addr); ok {
			open(portHTTP)
			mu.Lock()
			ev.HTTP = a
			mu.Unlock()
		}
	})
	wg.Go(func() {
		https, root, info, ok := p.https(ctx, d, addr)
		if ok {
			open(portHTTPS)
		}
		mu.Lock()
		ev.HTTPS, ev.Redfish, ev.TLS = https, root, info
		mu.Unlock()
	})
	wg.Go(func() {
		v := p.ipmi(ctx, d, addr)
		mu.Lock()
		ev.IPMI = v
		mu.Unlock()
	})
	wg.Wait()
	// A cancelled scan keeps nothing; the per-address deadline keeps what
	// the probes saw before it.
	if errors.Is(ctx.Err(), context.Canceled) {
		return core.Evidence{}, ctx.Err()
	}
	return ev, nil
}

// gated waits on its gate before every dial, bounded only by the probe's
// own context (parent), and then gives the dial its full connect bound,
// so waiting for the rate limit never eats the connect time. The
// caller's ctx is ignored: it carries the same bound, started before the
// wait.
type gated struct {
	d       Dialer
	gate    core.Gate
	parent  context.Context //nolint:containedctx // the probe's context, see above
	timeout time.Duration
}

func (g gated) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	if err := g.gate.Wait(g.parent); err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(g.parent, g.timeout)
	defer cancel()
	return g.d.DialContext(dctx, network, address)
}

// connect dials one TCP port within the connect bound (set by gated).
// The returned connection closes when ctx ends.
func (p *Prober) connect(ctx context.Context, d Dialer, addr netip.Addr, port int) (net.Conn, func(), bool) {
	c, err := d.DialContext(ctx, "tcp", hostPort(addr, port))
	if err != nil {
		return nil, nil, false
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	return c, func() { stop(); _ = c.Close() }, true
}

func hostPort(addr netip.Addr, port int) string {
	return net.JoinHostPort(addr.String(), strconv.Itoa(port))
}

// ssh reads the server's identification line and closes before sending
// anything: no client version, no key exchange, so no host key is seen
// or stored. ok reports an open port.
func (p *Prober) ssh(ctx context.Context, d Dialer, addr netip.Addr) (string, bool) {
	c, done, ok := p.connect(ctx, d, addr, portSSH)
	if !ok {
		return "", false
	}
	defer done()
	_ = c.SetReadDeadline(time.Now().Add(p.cfg.Banner))
	buf := make([]byte, 0, maxBanner)
	for len(buf) < maxBanner && bytes.IndexByte(buf, '\n') < 0 {
		n, err := c.Read(buf[len(buf):maxBanner])
		buf = buf[:len(buf)+n]
		if err != nil {
			break
		}
	}
	line, _, _ := bytes.Cut(buf, []byte("\n"))
	line = bytes.TrimRight(line, "\r")
	if !bytes.HasPrefix(line, []byte("SSH-")) {
		return "", true
	}
	return core.Clean(string(line)), true
}

// http sends GET / on port 80. A redirect is reported, never followed.
func (p *Prober) http(ctx context.Context, d Dialer, addr netip.Addr) (*core.HTTPAnswer, bool) {
	c, done, ok := p.connect(ctx, d, addr, portHTTP)
	if !ok {
		return nil, false
	}
	defer done()
	_ = c.SetDeadline(time.Now().Add(p.cfg.Read))
	if _, err := c.Write(requestBytes(pathRoot, addr)); err != nil {
		return nil, true
	}
	raw, _ := readUpTo(c, maxAnswer)
	a, err := parseHTTP(raw)
	if err != nil {
		return nil, true
	}
	return httpAnswer(a), true
}

// readUpTo reads c until EOF, an error, a deadline or limit bytes.
func readUpTo(c net.Conn, limit int) ([]byte, error) {
	buf := make([]byte, 0, 4<<10)
	for len(buf) < limit {
		if len(buf) == cap(buf) {
			buf = append(buf, make([]byte, min(cap(buf), limit-len(buf)))...)[:len(buf)]
		}
		n, err := c.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err != nil {
			return buf, err
		}
	}
	return buf, nil
}

// https asks 443 for the Redfish service root and, unless it is one, for
// /, over tlslegacy.ProbeTLS. ok reports a TCP answer on 443.
func (p *Prober) https(ctx context.Context, d Dialer, addr netip.Addr) (*core.HTTPAnswer, *core.RedfishRoot, *core.TLSInfo, bool) {
	cfg := tlslegacy.ProbeConfig{Dialer: d, Addr: netip.AddrPortFrom(addr, portHTTPS),
		Request: requestBytes(pathRedfish, addr), DialTimeout: p.cfg.Connect,
		HandshakeTimeout: p.cfg.Handshake, ReadTimeout: p.cfg.Read, MaxRead: maxAnswer}
	res, err := tlslegacy.ProbeTLS(ctx, cfg)
	if errors.Is(err, tlslegacy.ErrUnreachable) || errors.Is(err, tlslegacy.ErrDeniedAddress) || ctx.Err() != nil {
		return nil, nil, nil, false
	}
	if err != nil {
		return nil, nil, nil, true // open, but no TLS
	}
	info := &core.TLSInfo{Fingerprint: res.Fingerprint, KeyType: res.KeyType, Version: res.Version,
		Legacy: res.Profile == tlslegacy.Legacy}
	a, err := parseHTTP(res.Response)
	if err != nil {
		return nil, nil, info, true
	}
	if root := redfishRoot(a); root != nil {
		return httpAnswer(a), root, info, true
	}
	// A device asking for authentication gets no further request (T31).
	if a.status == http.StatusUnauthorized || a.status == http.StatusForbidden {
		return httpAnswer(a), nil, info, true
	}
	cfg.Request, cfg.Profile = requestBytes(pathRoot, addr), res.Profile
	if res, err = tlslegacy.ProbeTLS(ctx, cfg); err == nil {
		if b, err := parseHTTP(res.Response); err == nil {
			a = b
		}
	}
	return httpAnswer(a), nil, info, true
}

// ipmi sends ipmiRequest to 623/UDP on a connected socket, so replies
// from any other address or port are dropped by the system, and reads one
// reply of at most maxIPMI bytes.
func (p *Prober) ipmi(ctx context.Context, d Dialer, addr netip.Addr) string {
	c, err := d.DialContext(ctx, "udp", hostPort(addr, portIPMI))
	if err != nil {
		return ""
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(p.cfg.IPMI))
	if _, err := c.Write(ipmiRequest[:]); err != nil {
		return ""
	}
	buf := make([]byte, maxIPMI)
	n, err := c.Read(buf)
	if err != nil {
		return ""
	}
	return ipmiVersion(buf[:n])
}

// ipmiVersion reads a Get Channel Authentication Capabilities reply:
// "2.0" or "1.5" for a well-formed one, "yes" for another RMCP answer,
// "" for anything else.
func ipmiVersion(b []byte) string {
	if len(b) < 4 || !bytes.Equal(b[:4], ipmiRequest[:4]) {
		return ""
	}
	// Session-less reply: auth type 0 at 4, message from 14; completion
	// code at 20, then channel, auth support, auth status, extended.
	if len(b) < 23 || b[4] != 0 || b[19] != 0x38 || b[20] != 0 {
		return "yes"
	}
	if b[22]&0x80 != 0 && len(b) >= 25 && b[24]&0x02 != 0 {
		return "2.0"
	}
	return "1.5"
}
