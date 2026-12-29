package tlslegacy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Bounds on the HTTP client.
const (
	// ResponseHeaderTimeout bounds the wait for a response's headers.
	ResponseHeaderTimeout = 30 * time.Second
	// MaxResponseHeaderBytes bounds a response's headers.
	MaxResponseHeaderBytes = 64 << 10
	// IdleConnTimeout closes idle pooled connections.
	IdleConnTimeout = 90 * time.Second
	// MaxConnsPerEndpoint bounds open connections to one endpoint.
	MaxConnsPerEndpoint = 4
	// DefaultMaxBodyBytes bounds a response body unless the caller sets
	// another limit.
	DefaultMaxBodyBytes = 16 << 20
	// MaxBodyLimit is the highest limit a caller may set: the BMC proxy's
	// 64 MiB (T4.2, T30).
	MaxBodyLimit = 64 << 20
	// DefaultRequestTimeout bounds a whole request, body included, when
	// its context has no deadline.
	DefaultRequestTimeout = 60 * time.Second
)

// Errors of the HTTP client.
var (
	ErrForeignURL   = errors.New("the request is not for the endpoint's own https address")
	ErrBodyTooLarge = errors.New("the response body exceeds the limit")
	ErrClientConfig = errors.New("invalid BMC client configuration")
	ErrHTTP         = errors.New("the endpoint's HTTP response was invalid or the connection failed")
	ErrHTTPTimeout  = errors.New("the endpoint did not answer in time")
)

// clientErrors are the errors the client returns as they are; any other
// error, which may carry peer data, becomes ErrHTTP or ErrHTTPTimeout.
var clientErrors = []error{ErrForeignURL, ErrBodyTooLarge, ErrUnpinned, ErrPinMismatch, ErrKeyType,
	ErrCertificate, ErrHandshake, ErrTimeout, ErrProfile, ErrNotFound, ErrDeniedAddress, ErrUnreachable,
	ErrEndpointChanged, ErrPinRevoked, vault.ErrSealed, rbac.ErrForbidden, rbac.ErrNotMember, context.Canceled,
	context.DeadlineExceeded, ErrHTTPTimeout}

// cleanErr maps err to a constant error without peer data.
func cleanErr(err error) error {
	for _, e := range clientErrors {
		if errors.Is(err, e) {
			for _, x := range []error{ErrPendingNotStored, ErrNotAudited} {
				if errors.Is(err, x) {
					e = errors.Join(e, x)
				}
			}
			return e
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return ErrHTTPTimeout
	}
	return ErrHTTP
}

// CleanErr maps an error of a client's Do to a constant one. http.Client adds
// errors of its own that quote the address asked for, or the one a card
// redirects to, and either may hold a session's tokens.
func CleanErr(err error) error {
	if err == nil {
		return nil
	}
	return cleanErr(err)
}

// DialFunc opens a pinned TLS connection to the endpoint, from the TCP
// dial through Handshake, which alone builds a usable Conn. The pin
// service supplies it.
type DialFunc func(ctx context.Context) (*Conn, error)

// ClientConfig configures NewClient.
type ClientConfig struct {
	// Address and Port are the endpoint's, as stored in inventory. The
	// client accepts only https://Address:Port URLs.
	Address string
	Port    int
	Dial    DialFunc
	// MaxBodyBytes bounds each response body; zero means
	// DefaultMaxBodyBytes, and more than MaxBodyLimit means MaxBodyLimit.
	MaxBodyBytes int64
	// RequestTimeout bounds a request whose context has no deadline, body
	// included; zero means DefaultRequestTimeout. A context deadline, which
	// may be longer, replaces it.
	RequestTimeout time.Duration
	// Fingerprint, when set, is the only pin PinService.Client goes on with:
	// that of the certificate a password was checked for.
	Fingerprint string
}

// NewClient returns an HTTP client for one endpoint. Every connection
// comes from cfg.Dial, so no request is written before the endpoint's
// certificate matched its pin. It refuses other URLs, follows no
// redirects, ignores proxy settings, keeps no cookies, speaks HTTP/1.1
// only and bounds headers, bodies and waits.
func NewClient(cfg ClientConfig) (*http.Client, error) {
	if cfg.Dial == nil || cfg.Port < 1 || cfg.Port > 65535 || cfg.Address == "" {
		return nil, ErrClientConfig
	}
	own := hostPort(cfg.Address, strconv.Itoa(cfg.Port))
	tr := newTransport(own, cfg.Dial, nil)
	return newClient(own, cfg, &guard{next: tr}), nil
}

// newClient returns a client for own with cfg's limits, completing g.
func newClient(own string, cfg ClientConfig, g *guard) *http.Client {
	limit := cfg.MaxBodyBytes
	switch {
	case limit <= 0:
		limit = DefaultMaxBodyBytes
	case limit > MaxBodyLimit:
		limit = MaxBodyLimit
	}
	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = DefaultRequestTimeout
	}
	g.own, g.limit, g.timeout = own, limit, timeout
	return &http.Client{
		Transport: g,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// newTransport returns the bounded transport whose every connection comes
// from dial. track, if set, wraps each connection, or refuses it.
func newTransport(own string, dial DialFunc, track func(net.Conn) (net.Conn, error)) *http.Transport {
	return &http.Transport{
		Proxy: nil,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, ErrForeignURL
		},
		DialTLSContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			h, p, err := net.SplitHostPort(addr)
			if err != nil || hostPort(h, p) != own {
				return nil, ErrForeignURL
			}
			ctx, cancel := context.WithTimeout(ctx, DialTimeout+HandshakeTimeout)
			defer cancel()
			c, err := dial(ctx)
			if err != nil {
				return nil, err
			}
			nc, err := c.netConn()
			if err == nil && track != nil {
				nc, err = track(nc)
			}
			if err != nil {
				_ = c.Close()
			}
			return nc, err
		},
		ForceAttemptHTTP2:      false,
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableCompression:     true,
		MaxResponseHeaderBytes: MaxResponseHeaderBytes,
		ResponseHeaderTimeout:  ResponseHeaderTimeout,
		IdleConnTimeout:        IdleConnTimeout,
		MaxConnsPerHost:        MaxConnsPerEndpoint,
		MaxIdleConnsPerHost:    MaxConnsPerEndpoint,
	}
}

// hostPort is a comparable host:port; IP literals are normalized and
// names lowercased.
func hostPort(host, port string) string {
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.Unmap().String()
	} else {
		host = strings.ToLower(host)
	}
	return net.JoinHostPort(host, port)
}

// urlHostPort is u's host:port with https's default port.
func urlHostPort(u *url.URL) string {
	p := u.Port()
	if p == "" {
		p = "443"
	}
	return hostPort(u.Hostname(), p)
}

// guard refuses requests for anything but the endpoint's own https
// address, bounds response bodies and requests without a deadline, and
// keeps peer data out of errors.
type guard struct {
	own     string
	next    *http.Transport
	limit   int64
	timeout time.Duration
	// pick, if set, checks each request again and returns the request's
	// context and the transport to send it on, replacing next
	// (PinService.Client).
	pick func(ctx context.Context) (context.Context, *http.Transport, error)
	// closeIdle, if set, replaces next's CloseIdleConnections.
	closeIdle func()
}

// CloseIdleConnections closes the pooled connections, for example after
// the endpoint's pin changed.
func (g *guard) CloseIdleConnections() {
	if g.closeIdle != nil {
		g.closeIdle()
		return
	}
	g.next.CloseIdleConnections()
}

func (g *guard) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL == nil || r.URL.Scheme != "https" || r.URL.User != nil || urlHostPort(r.URL) != g.own {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, ErrForeignURL
	}
	next := g.next
	if g.pick != nil {
		ctx, tr, err := g.pick(r.Context())
		if err != nil {
			if r.Body != nil {
				_ = r.Body.Close()
			}
			return nil, cleanErr(err)
		}
		next, r = tr, r.WithContext(ctx)
	}
	cancel := context.CancelFunc(func() {})
	if _, ok := r.Context().Deadline(); !ok {
		var ctx context.Context
		ctx, cancel = context.WithTimeout(r.Context(), g.timeout)
		r = r.WithContext(ctx)
	}
	resp, err := next.RoundTrip(r)
	if err != nil {
		cancel()
		return nil, cleanErr(err)
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		// The upgraded connection is the tracked pool connection, still
		// closed by retiring; it is passed only for a WebSocket upgrade
		// the request asked for (T4.2c).
		rwc, ok := resp.Body.(io.ReadWriteCloser)
		if !ok || !hasToken(r.Header, "Upgrade", "websocket") || !hasToken(resp.Header, "Upgrade", "websocket") {
			_ = resp.Body.Close()
			cancel()
			return nil, ErrHTTP
		}
		resp.Body = &upgradedBody{ReadWriteCloser: rwc, cancel: cancel}
		return resp, nil
	}
	if resp.ContentLength > g.limit {
		_ = resp.Body.Close()
		cancel()
		return nil, ErrBodyTooLarge
	}
	resp.Body = &limitedBody{rc: resp.Body, left: g.limit, cancel: cancel}
	return resp, nil
}

// hasToken reports whether a comma-separated header of h holds token,
// ignoring case.
func hasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// upgradedBody is the connection of a WebSocket upgrade. Close releases
// the request's deadline too.
type upgradedBody struct {
	io.ReadWriteCloser
	cancel context.CancelFunc
}

func (b *upgradedBody) Close() error {
	err := b.ReadWriteCloser.Close()
	b.cancel()
	return err
}

// limitedBody fails with ErrBodyTooLarge, rather than truncating, once
// more than its limit was read.
// Read errors other than io.EOF are mapped by cleanErr. Close releases the
// request's deadline.
type limitedBody struct {
	rc     io.ReadCloser
	left   int64
	cancel context.CancelFunc
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.left < 0 {
		return 0, ErrBodyTooLarge
	}
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.rc.Read(p)
	if int64(n) > b.left {
		n, b.left = int(b.left), -1
		return n, ErrBodyTooLarge
	}
	b.left -= int64(n)
	if err != nil && !errors.Is(err, io.EOF) {
		err = cleanErr(err)
	}
	return n, err
}

func (b *limitedBody) Close() error {
	err := b.rc.Close()
	if b.cancel != nil {
		b.cancel()
	}
	return err
}
