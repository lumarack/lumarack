package proxy

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
)

// Session describes a proxy session to its upstream: who opened which
// endpoint, and the endpoint as it was checked when the session started.
type Session struct {
	// ID links the session's audit events; it is not the cookie.
	ID                              string
	UserID                          string
	WorkspaceID, HostID, EndpointID string
	Ready                           tlslegacy.Ready
}

// Upstreams opens the BMC side of a proxy session (T4.2 to T4.3).
type Upstreams interface {
	Open(ctx context.Context, s Session) (Upstream, error)
}

// Upstream is the BMC side of one proxy session. Only tlslegacy
// connections carry anything to a BMC (G7).
type Upstream interface {
	// RoundTrip sends one rewritten request; the upstream adds the BMC's
	// cookies and stores the BMC's Set-Cookie server-side.
	RoundTrip(ctx context.Context, r *http.Request) (*http.Response, error)
	// DialWebSocket opens a WebSocket to the BMC for a rewritten upgrade
	// request: r's URL, Host and headers, with the browser's offered
	// protocols in Sec-WebSocket-Protocol. Compression is off (T4.2c).
	DialWebSocket(ctx context.Context, r *http.Request) (*websocket.Conn, *http.Response, error)
	// ResponseHeaders names extra BMC response headers the browser may
	// see.
	ResponseHeaders() []string
	// Close ends the upstream when its proxy session ends.
	Close(reason string)
}

// Clients makes the pinned HTTP clients of endpoints; the pin service is
// one.
type Clients interface {
	Client(ctx context.Context, actorID, workspaceID, hostID, endpointID string, cfg tlslegacy.ClientConfig) (*http.Client, error)
}

// Direct returns the upstreams of T4.2: one pinned client per proxy
// session with its own cookie jar in memory, and no BMC login; the user
// signs in on the BMC's own page through the proxy.
func Direct(c Clients) Upstreams { return direct{c} }

type direct struct{ clients Clients }

func (d direct) Open(ctx context.Context, s Session) (Upstream, error) {
	c, err := d.clients.Client(ctx, s.UserID, s.WorkspaceID, s.HostID, s.EndpointID,
		tlslegacy.ClientConfig{MaxBodyBytes: maxResponseBytes})
	if err != nil {
		return nil, err
	}
	c.Jar = NewJar(s.Ready.Address)
	return &directUpstream{c: c}, nil
}

type directUpstream struct{ c *http.Client }

func (u *directUpstream) RoundTrip(ctx context.Context, r *http.Request) (*http.Response, error) {
	return u.c.Do(r.WithContext(ctx))
}

// DialWebSocket upgrades over the session's pinned client, so the relay's
// BMC side is a tracked pool connection that retiring closes (G7).
func (u *directUpstream) DialWebSocket(ctx context.Context, r *http.Request) (*websocket.Conn, *http.Response, error) {
	h := r.Header.Clone()
	protocols := OfferedProtocols(h)
	h.Del("Sec-WebSocket-Protocol")
	return websocket.Dial(ctx, r.URL.String(), &websocket.DialOptions{HTTPClient: u.c, HTTPHeader: h, Host: r.Host,
		Subprotocols: protocols, CompressionMode: websocket.CompressionDisabled})
}

func (*directUpstream) ResponseHeaders() []string { return nil }

func (u *directUpstream) Close(string) {
	if j, ok := u.c.Jar.(*Jar); ok {
		j.Clear()
	}
}

// Bounds on a session's cookie jar.
const (
	maxJarCookies    = 64
	maxJarCookieSize = 4 << 10
)

// Jar keeps a BMC's cookies server-side: for one proxy session (direct),
// or for one shared BMC session (T4.3). It keeps only host-only cookies
// of the BMC's own address, or cookies whose Domain is exactly that
// address; a Domain for any other name is dropped (T28). It holds at most
// 64 cookies of at most 4 KiB.
type Jar struct {
	host string

	mu      sync.Mutex
	cookies map[string]*http.Cookie // by name and path
}

// NewJar returns an empty jar for a BMC's address.
func NewJar(address string) *Jar {
	return &Jar{host: canonHost(address), cookies: map[string]*http.Cookie{}}
}

// canonHost lower-cases a name and normalizes an IP literal.
func canonHost(h string) string {
	h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().String()
	}
	return strings.ToLower(h)
}

// SetCookies implements http.CookieJar.
func (j *Jar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if canonHost(u.Hostname()) != j.host {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	for _, c := range cookies {
		if c.Domain != "" && canonHost(strings.TrimPrefix(c.Domain, ".")) != j.host {
			continue
		}
		if len(c.Name)+len(c.Value) > maxJarCookieSize {
			continue
		}
		p := c.Path
		if !strings.HasPrefix(p, "/") {
			p = defaultPath(u.Path)
		}
		key := c.Name + "\x00" + p
		if c.MaxAge < 0 || (!c.Expires.IsZero() && !c.Expires.After(now)) {
			delete(j.cookies, key)
			continue
		}
		if _, ok := j.cookies[key]; !ok && len(j.cookies) >= maxJarCookies {
			continue
		}
		exp := c.Expires
		if c.MaxAge > 0 {
			exp = now.Add(time.Duration(c.MaxAge) * time.Second)
		}
		j.cookies[key] = &http.Cookie{Name: c.Name, Value: c.Value, Path: p, Expires: exp} // #nosec G124 -- server-side jar, never sent to a browser
	}
}

// Cookies implements http.CookieJar.
func (j *Jar) Cookies(u *url.URL) []*http.Cookie {
	if canonHost(u.Hostname()) != j.host {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	var out []*http.Cookie
	for k, c := range j.cookies {
		if !c.Expires.IsZero() && !c.Expires.After(now) {
			delete(j.cookies, k)
			continue
		}
		if pathMatch(u.Path, c.Path) {
			out = append(out, &http.Cookie{Name: c.Name, Value: c.Value}) // #nosec G124 -- request side, to the BMC
		}
	}
	return out
}

// Names returns the names of the cookies held.
func (j *Jar) Names() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]string, 0, len(j.cookies))
	for _, c := range j.cookies {
		out = append(out, c.Name)
	}
	return out
}

// Values returns the values of the cookies held, to check that none
// reaches the browser (G5).
func (j *Jar) Values() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]string, 0, len(j.cookies))
	for _, c := range j.cookies {
		out = append(out, c.Value)
	}
	return out
}

// Clear drops every cookie.
func (j *Jar) Clear() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.cookies = map[string]*http.Cookie{}
}

// defaultPath is RFC 6265's default cookie path of a request path.
func defaultPath(p string) string {
	i := strings.LastIndex(p, "/")
	if !strings.HasPrefix(p, "/") || i <= 0 {
		return "/"
	}
	return p[:i]
}

// pathMatch is RFC 6265's path-match.
func pathMatch(reqPath, cookiePath string) bool {
	if reqPath == "" {
		reqPath = "/"
	}
	if !strings.HasPrefix(reqPath, cookiePath) {
		return false
	}
	return len(reqPath) == len(cookiePath) || strings.HasSuffix(cookiePath, "/") || reqPath[len(cookiePath)] == '/'
}

// ValuesOf are the values of the cookies in names.
func (j *Jar) ValuesOf(names map[string]bool) []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []string
	for _, c := range j.cookies {
		if names[c.Name] {
			out = append(out, c.Value)
		}
	}
	return out
}
