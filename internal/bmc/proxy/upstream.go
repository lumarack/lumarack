package proxy

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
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
	// Manual asks for the card's own login form, without an automatic login.
	Manual bool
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
	// ResponseHeaders names extra BMC response headers the browser may see
	// in the answer to r with the given status.
	ResponseHeaders(r *http.Request, status int) []string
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
func Direct(c Clients) Upstreams { return &direct{clients: c} }

type direct struct {
	clients Clients
	// ending counts the logouts that are on their way to a card.
	ending sync.WaitGroup
}

// Close waits, at shutdown, for the logouts of sessions that ended.
func (d *direct) Close(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		d.ending.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (d *direct) Open(ctx context.Context, s Session) (Upstream, error) {
	c, err := d.clients.Client(ctx, s.UserID, s.WorkspaceID, s.HostID, s.EndpointID,
		tlslegacy.ClientConfig{MaxBodyBytes: maxResponseBytes})
	if err != nil {
		return nil, err
	}
	c.Jar = NewJar(s.Ready.Address)
	return &directUpstream{c: c, ending: &d.ending}, nil
}

type directUpstream struct {
	c      *http.Client
	ending *sync.WaitGroup

	mu sync.Mutex
	// logouts end the card's sessions of the logins by hand: what the
	// browser was told of them is worth nothing after that (T217).
	logouts []cardSession
	closed  bool
}

// cardSession is a request that ends a session on the card, and the cookies
// that go with it.
type cardSession struct {
	end *http.Request
	jar *Jar
}

// maxCardSessions bounds the logins by hand that one panel remembers.
const maxCardSessions = 8

// cardLogout bounds the logout of a login by hand.
const cardLogout = 10 * time.Second

// remember keeps how the card's session of a login that worked is ended.
func (u *directUpstream) remember(at *url.URL, resp *http.Response) {
	path := loginPath(&http.Request{URL: at})
	h := tokenLogins[path]
	token := resp.Header.Get(h)
	if h == "" || token == "" || resp.StatusCode < 200 || resp.StatusCode > 299 {
		return
	}
	end := *at
	end.RawQuery = ""
	if h == "X-Auth-Token" {
		// Redfish names the session it made; only its last part is taken.
		loc, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			return
		}
		p := strings.TrimSuffix(loc.Path, "/")
		id := p[strings.LastIndex(p, "/")+1:]
		if !redfishID.MatchString(id) {
			return
		}
		end.Path = strings.TrimSuffix(end.Path, "/") + "/" + id
	}
	u.endWith(&http.Request{Method: http.MethodDelete, URL: &end, Host: end.Host, Header: http.Header{h: {token}}})
}

var redfishID = regexp.MustCompile(`^[0-9A-Za-z_-]{1,64}$`)

// endWith keeps r, with the cookies of now, for the end of the panel. A login
// that worked only after that is logged out at once.
func (u *directUpstream) endWith(r *http.Request) {
	jar, ok := u.c.Jar.(*Jar)
	if !ok {
		return
	}
	cs := cardSession{end: r, jar: jar.copy()}
	u.mu.Lock()
	defer u.mu.Unlock()
	switch {
	case u.closed:
		u.end(cs)
	case len(u.logouts) < maxCardSessions:
		u.logouts = append(u.logouts, cs)
	}
}

// end logs out one session in the background, within cardLogout.
func (u *directUpstream) end(cs cardSession) {
	c := *u.c
	c.Jar = cs.jar
	u.ending.Add(1)
	go func() {
		defer u.ending.Done()
		ctx, cancel := context.WithTimeout(context.Background(), cardLogout)
		defer cancel()
		// A card that does not answer, or may not be asked any more, ends the
		// session by its own timeout.
		if resp, err := c.Do(cs.end.WithContext(ctx)); err == nil {
			_ = resp.Body.Close()
		}
	}()
}

func (u *directUpstream) RoundTrip(ctx context.Context, r *http.Request) (*http.Response, error) {
	login := r.Method == http.MethodPost && loginPath(r) == iloLogin
	if login {
		r.Header.Set("Accept-Encoding", "identity")
	}
	at := *r.URL
	resp, err := u.c.Do(r.WithContext(ctx))
	if err == nil && r.Method == http.MethodPost {
		u.remember(&at, resp)
	}
	if err == nil && login && resp.StatusCode == http.StatusOK {
		u.learnKey(r.URL, resp)
	}
	return resp, tlslegacy.CleanErr(err)
}

// iloLogin is where an iLO's page logs in and out.
const iloLogin = "/json/login_session"

// tokenLogins are the logins whose answer carries a token in a header that
// the card's own page reads and sends back: without it nobody can log in by
// hand. The token goes only to the page of whoever just typed the password,
// in that one answer (G5, T217). Session cookies always stay here.
var tokenLogins = map[string]string{
	idracLogin:                            "Xsrf-Token",   // iDRAC 9
	"/redfish/v1/sessionservice/sessions": "X-Auth-Token", // Supermicro
}

// maxAuthorization bounds the header typedLogin passes.
const maxAuthorization = 4 << 10

// typedHeader is the name under which the script in a panel's page (shimScript)
// sends an Authorization header that the page itself sets. What a browser, or
// a proxy in front of Lumarack, adds by itself keeps its own name.
const typedHeader = "X-Lumarack-Authorization"

// typedLogin returns the Authorization header with which an iDRAC 9's page
// sends what somebody typed into its login form. It passes with that one
// request of a login by hand. Everywhere else both headers are dropped (T28).
func typedLogin(r *http.Request, up Upstream) (string, bool) {
	vs := r.Header.Values(typedHeader)
	if _, byHand := up.(*directUpstream); !byHand || r.Method != http.MethodPost || loginPath(r) != idracLogin ||
		len(vs) != 1 || vs[0] == "" || len(vs[0]) > maxAuthorization {
		return "", false
	}
	return vs[0], true
}

// idracLogin is where an iDRAC 9's page logs in.
const idracLogin = "/sysmgmt/2015/bmc/session"

// loginPath is r's path in the one form the logins are compared in, or "" for
// one with escapes, which a card may read as another.
func loginPath(r *http.Request) string {
	if r.URL.RawPath != "" {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(oneSlash(r.URL.Path), "/"))
}

// maxLoginAnswer bounds the answer learnKey reads.
const maxLoginAnswer = 64 << 10

var iloKey = regexp.MustCompile(`^[0-9A-Fa-f]{32}$`)

// learnKey keeps the session key of an iLO's login answer as the cookie the
// card expects. The page sets that cookie itself, in the browser, whose
// cookies never reach a card (T28), so a login by hand would be lost. Only
// the card's own answer is believed, never a cookie the browser names: a
// page of another card could have planted that one (T27).
func (u *directUpstream) learnKey(at *url.URL, resp *http.Response) {
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxLoginAnswer))
	resp.Body = &prefixed{Reader: io.MultiReader(bytes.NewReader(b), &failed{resp.Body, err}), Closer: resp.Body}
	var a struct {
		Key string `json:"session_key"`
	}
	if err != nil || json.Unmarshal(b, &a) != nil || !iloKey.MatchString(a.Key) || u.c.Jar == nil {
		return
	}
	u.c.Jar.SetCookies(at, []*http.Cookie{{Name: "sessionKey", Value: a.Key, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode}})
	body := `{"method":"logout","session_key":"` + a.Key + `"}`
	end := *at
	end.RawQuery = ""
	u.endWith(&http.Request{Method: http.MethodPost, URL: &end, Host: end.Host, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))})
}

// prefixed is a body whose start was read already.
type prefixed struct {
	io.Reader
	io.Closer
}

// failed is the rest of a body, or the error its start ended with.
type failed struct {
	r   io.Reader
	err error
}

func (f *failed) Read(p []byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	return f.r.Read(p)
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

// ResponseHeaders implements Upstream: the token of a login that worked.
func (*directUpstream) ResponseHeaders(r *http.Request, status int) []string {
	if h := tokenLogins[loginPath(r)]; h != "" && r.Method == http.MethodPost && status >= 200 && status < 300 {
		return []string{h}
	}
	return nil
}

// Close drops the cookies and logs out the logins by hand.
func (u *directUpstream) Close(string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.closed = true
	for _, cs := range u.logouts {
		u.end(cs)
	}
	u.logouts = nil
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
	// made numbers the cookies in the order they first came, for Cookies.
	made map[string]uint64
	next uint64
	// named are the names the card set or deleted until Protect, and first
	// those of then: their cookies go before all others.
	named, first map[string]bool
}

// NewJar returns an empty jar for a BMC's address.
func NewJar(address string) *Jar {
	return &Jar{host: canonHost(address), cookies: map[string]*http.Cookie{}, made: map[string]uint64{}, named: map[string]bool{}}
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
		if j.first == nil && len(j.named) < 4*maxJarCookies {
			j.named[c.Name] = true
		}
		p := c.Path
		if !strings.HasPrefix(p, "/") {
			p = defaultPath(u.Path)
		}
		key := c.Name + "\x00" + p
		exp := c.Expires
		if exp.IsZero() && c.RawExpires != "" {
			// Go reads two forms of a date, a browser reads nearly any.
			exp = cookieDate(c.RawExpires)
		}
		if c.MaxAge < 0 || c.MaxAge == 0 && !exp.IsZero() && !exp.After(now) {
			delete(j.cookies, key)
			delete(j.made, key)
			continue
		}
		if _, ok := j.cookies[key]; !ok {
			if len(j.cookies) >= maxJarCookies {
				continue
			}
			j.next++
			j.made[key] = j.next
		}
		if c.MaxAge > 0 {
			exp = now.Add(time.Duration(c.MaxAge) * time.Second)
		}
		j.cookies[key] = &http.Cookie{Name: c.Name, Value: c.Value, Quoted: c.Quoted, Path: p, Expires: exp} // #nosec G124 -- server-side jar, never sent to a browser
	}
}

// Cookies implements http.CookieJar. As a browser does, it puts the longer
// path first, then the older cookie: a card may read only the first. Those of
// a shared login go before all others.
func (j *Jar) Cookies(u *url.URL) []*http.Cookie {
	if canonHost(u.Hostname()) != j.host {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	var keys []string
	for k, c := range j.cookies {
		if !c.Expires.IsZero() && !c.Expires.After(now) {
			delete(j.cookies, k)
			delete(j.made, k)
			continue
		}
		if pathMatch(u.Path, c.Path) {
			keys = append(keys, k)
		}
	}
	later := func(key string) int {
		if j.first[j.cookies[key].Name] {
			return 0
		}
		return 1
	}
	slices.SortFunc(keys, func(a, b string) int {
		return cmp.Or(cmp.Compare(later(a), later(b)), cmp.Compare(len(j.cookies[b].Path), len(j.cookies[a].Path)), cmp.Compare(j.made[a], j.made[b]))
	})
	out := make([]*http.Cookie, 0, len(keys))
	for _, k := range keys {
		c := j.cookies[k]
		// With the quotes it came in, as a browser does.
		out = append(out, &http.Cookie{Name: c.Name, Value: c.Value, Quoted: c.Quoted}) // #nosec G124 -- request side, to the BMC
	}
	return out
}

// Protect ends the login that filled the jar: its cookies go before any that
// come later. It returns the names the card set or deleted until now. A name
// it deleted is the login's as well: set again, it could stand for another
// login (T47).
func (j *Jar) Protect() map[string]bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.first = maps.Clone(j.named)
	return maps.Clone(j.first)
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

// copy returns a jar with j's cookies.
func (j *Jar) copy() *Jar {
	j.mu.Lock()
	defer j.mu.Unlock()
	return &Jar{host: j.host, cookies: maps.Clone(j.cookies), made: maps.Clone(j.made), next: j.next,
		named: maps.Clone(j.named), first: maps.Clone(j.first)}
}

// Clear drops every cookie.
func (j *Jar) Clear() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.cookies, j.made = map[string]*http.Cookie{}, map[string]uint64{}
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
