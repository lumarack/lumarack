package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/proxy"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/org"
)

// Timings and bounds of the pool (T4.3 items 6, 7 and 10).
const (
	// checkEvery is how often the pool checks its sessions.
	checkEvery = 30 * time.Second
	// keepAliveEvery is how long a session may go without traffic before
	// KeepAlive runs; a driver may choose within the clamp.
	keepAliveEvery = 60 * time.Second
	keepAliveMin   = 30 * time.Second
	keepAliveMax   = 5 * time.Minute
	// idleGrace is how long a session stays after its last user left.
	idleGrace = 2 * time.Minute
	// maxAge drains a session: new users log in afresh.
	maxAge = 8 * time.Hour
	// loginTimeout, callTimeout (KeepAlive, Logout) and shutdownTimeout.
	loginTimeout    = 30 * time.Second
	callTimeout     = 10 * time.Second
	shutdownTimeout = 10 * time.Second
	// backoffMin doubles after each failed login of a key, up to
	// backoffMax.
	backoffMin = 30 * time.Second
	backoffMax = 10 * time.Minute
	// maxEntries, maxLogins and parallel bound the pool: sessions held,
	// logins in flight, and checks or logouts at once.
	maxEntries = 256
	maxLogins  = 8
	parallel   = 8
	// maxAuthHeaders and maxAuthHeaderBytes bound a driver's Auth.
	maxAuthHeaders     = 8
	maxAuthHeaderBytes = 4 << 10
	// maxBackoffKeys bounds the backoff table.
	maxBackoffKeys = 1024
	// maxKeepAliveFails ends a session after failed KeepAlives in a row.
	maxKeepAliveFails = 2
)

// ActionSession is the audit action of pooled BMC logins and logouts.
const ActionSession = "bmc.session"

// errWrongSecretType refuses a BMC profile whose secret is not a
// password.
var errWrongSecretType = errors.New("the BMC credential profile does not hold a password")

// Pins is what the pool needs from the TLS pin service.
type Pins interface {
	proxy.Clients
	Ready(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (tlslegacy.Ready, error)
	SessionClient(ctx context.Context, workspaceID, hostID, endpointID, fingerprint string, cfg tlslegacy.ClientConfig) (*http.Client, error)
}

// Settings resolves a host's settings.
type Settings interface {
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
}

// Credentials reads and uses credential profiles.
type Credentials interface {
	Profile(ctx context.Context, workspaceID, profileID string) (credential.Profile, error)
	Use(ctx context.Context, actorID, workspaceID, profileID string, k credential.Kind) (credential.Credential, error)
	MarkUsed(ctx context.Context, workspaceID, profileID string, at time.Time) error
}

// AuditLog receives the pool's events.
type AuditLog interface {
	Append(ctx context.Context, e audit.Event) error
}

// Config holds the pool's dependencies.
type Config struct {
	Pins        Pins
	Settings    Settings
	Credentials Credentials
	Audit       AuditLog
	// Drivers names the drivers that log in; an endpoint whose driver is
	// not registered is served by Direct.
	Drivers drivers.Registry
	// Direct serves endpoints without a pooled login (T4.2's upstreams).
	Direct proxy.Upstreams
	Logger *slog.Logger
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// timings are the pool's limits: the constants, or smaller ones in tests.
type timings struct {
	check, keepAlive, idle, maxAge, login, call, shutdown, backoffMin, backoffMax time.Duration
	entries, logins                                                               int
}

var defaultTimings = timings{check: checkEvery, keepAlive: keepAliveEvery, idle: idleGrace, maxAge: maxAge,
	login: loginTimeout, call: callTimeout, shutdown: shutdownTimeout, backoffMin: backoffMin, backoffMax: backoffMax,
	entries: maxEntries, logins: maxLogins}

// Pool shares one BMC web session per endpoint, pin and credential among
// the users who open its panel (T4.3). It implements proxy.Upstreams.
type Pool struct {
	cfg Config
	t   timings

	mu sync.Mutex
	// live holds the session new users attach to, per key; draining the
	// sessions past their maximum age, which take no new users.
	live     map[key]*entry
	draining map[*entry]struct{}
	logins   int
	backoff  map[key]*backoff
	closed   bool
	// loggingIn counts logins in flight, which Close waits for.
	loggingIn sync.WaitGroup

	gate *gate
}

// New returns a pool for cfg.
func New(cfg Config) *Pool {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Pool{cfg: cfg, t: defaultTimings, live: map[key]*entry{}, draining: map[*entry]struct{}{},
		backoff: map[key]*backoff{}, gate: newGate(time.Minute, maxBackoffKeys, cfg.Now)}
}

// key names what a shared session was created under. Two users share a
// session only when every part matches: the same workspace, host and
// endpoint, behind the same address, port and pin, logged in with the same
// profile in the same state (G3, G7, T46).
type key struct {
	workspaceID, hostID, endpointID string
	address                         string
	port                            int
	fingerprint                     string
	profileID, username             string
	secretCreated, secretRotated    string
}

// backoff is a key's wait after failed logins.
type backoff struct {
	until time.Time
	wait  time.Duration
	full  bool // the BMC had no free session
}

// Entry states.
const (
	stateLoggingIn = iota
	stateLive
	stateDraining
	stateEnded
)

// entry is one shared BMC session.
type entry struct {
	// id names the session in audit events; it is not a BMC cookie.
	id     string
	key    key
	drv    drivers.Driver
	target drivers.Target
	jar    *proxy.Jar
	// sc is the pool's own client, for KeepAlive and Logout.
	sc *http.Client
	// ctx ends with the session, closing its WebSocket relays.
	ctx    context.Context
	cancel context.CancelFunc
	// done is closed when the login finished.
	done chan struct{}
	// protected names the cookies the login set; set before the session
	// is live and read-only afterwards.
	protected map[string]bool

	// Guarded by the pool's mu.
	state       int
	auth        *drivers.Auth
	err         error
	attached    map[*upstream]struct{}
	attaches    int
	started     time.Time
	lastUse     time.Time
	detachedAt  time.Time
	kaFails     int
	kaRunning   bool
	endedReason string
}

// Open opens the BMC side of a proxy session. An endpoint with a
// registered driver and a resolved BMC profile gets a pooled upstream;
// any other gets Direct's.
func (p *Pool) Open(ctx context.Context, s proxy.Session) (proxy.Upstream, error) {
	drv := p.cfg.Drivers.Lookup(s.Ready.Driver)
	if drv == nil || s.Ready.Kind != "bmc" {
		return p.cfg.Direct.Open(ctx, s)
	}
	// The endpoint and pin as they are now, and the user's right to them.
	rd, err := p.cfg.Pins.Ready(ctx, s.UserID, s.WorkspaceID, s.HostID, s.EndpointID)
	if err != nil {
		return nil, err
	}
	k, ok, err := p.resolve(ctx, s.WorkspaceID, s.HostID, rd)
	if err != nil {
		return nil, err
	}
	if !ok {
		// No profile: the user signs in by hand, never shared (Decision 2).
		return p.cfg.Direct.Open(ctx, s)
	}
	c, err := p.cfg.Pins.Client(ctx, s.UserID, s.WorkspaceID, s.HostID, s.EndpointID,
		tlslegacy.ClientConfig{MaxBodyBytes: tlslegacy.MaxBodyLimit})
	if err != nil {
		return nil, err
	}
	u := &upstream{p: p, c: c}
	e, err := p.attach(ctx, s, k, drv, u)
	if err != nil {
		return nil, err
	}
	u.e = e
	c.Jar = userJar{e}
	return u, nil
}

// resolve returns the key an endpoint's session is shared under, or false
// when the host resolves no BMC profile.
func (p *Pool) resolve(ctx context.Context, workspaceID, hostID string, rd tlslegacy.Ready) (key, bool, error) {
	_, r, err := p.cfg.Settings.HostSettings(ctx, workspaceID, hostID)
	if err != nil {
		return key{}, false, fmt.Errorf("resolving settings: %w", err)
	}
	if r.BMCCredentialProfile.Value == nil {
		return key{}, false, nil
	}
	k := key{workspaceID: workspaceID, hostID: hostID, endpointID: rd.EndpointID, address: rd.Address,
		port: rd.Port, fingerprint: rd.Fingerprint, profileID: *r.BMCCredentialProfile.Value}
	pr, err := p.cfg.Credentials.Profile(ctx, workspaceID, k.profileID)
	switch {
	case errors.Is(err, credential.ErrNotFound):
		// A dangling reference: the login fails and is audited.
		return k, true, nil
	case err != nil:
		return key{}, false, fmt.Errorf("reading profile: %w", err)
	}
	k.username = pr.Username
	k.secretCreated = pr.CreatedAt.UTC().Format(time.RFC3339Nano)
	if pr.RotatedAt != nil {
		k.secretRotated = pr.RotatedAt.UTC().Format(time.RFC3339Nano)
	}
	return k, true, nil
}

// attach joins u to the live session of k, logging in first when there is
// none. Concurrent attaches of one key share one login.
func (p *Pool) attach(ctx context.Context, s proxy.Session, k key, drv drivers.Driver, u *upstream) (*entry, error) {
	// mine is the login this attach started, whose error it returns.
	var mine *entry
	for {
		now := p.cfg.Now()
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, proxy.ErrBMCSessions
		}
		e := p.live[k]
		if e != nil && e.state == stateLive && now.Sub(e.started) >= p.t.maxAge {
			p.drainLocked(e)
			e = nil
		}
		if e != nil && e.state == stateLive {
			e.attached[u] = struct{}{}
			e.attaches++
			p.mu.Unlock()
			return e, nil
		}
		if e == nil && mine != nil {
			// The login this attach started failed.
			err := mine.err
			p.mu.Unlock()
			if err == nil {
				err = proxy.ErrBMCSessions
			}
			return nil, err
		}
		if e != nil {
			// A login runs: wait for it, then look again. Leaving does
			// not stop it; others may be waiting too.
			done := e.done
			p.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if b := p.backoff[k]; b != nil && now.Before(b.until) {
			full := b.full
			p.mu.Unlock()
			p.auditLogin(ctx, s, k, "", "backoff")
			if full {
				return nil, proxy.ErrBMCFull
			}
			return nil, proxy.ErrBMCLogin
		}
		if len(p.live)+len(p.draining) >= p.t.entries || p.logins >= p.t.logins {
			p.mu.Unlock()
			p.auditLogin(ctx, s, k, "", "limit")
			return nil, proxy.ErrBMCSessions
		}
		e, err := p.newEntry(k, drv)
		if err != nil {
			p.mu.Unlock()
			return nil, err
		}
		p.live[k] = e
		p.logins++
		p.loggingIn.Add(1)
		p.mu.Unlock()
		mine = e
		go func() {
			defer p.loggingIn.Done()
			p.runLogin(ctx, s, k, e)
		}()
	}
}

// runLogin logs e in, or forgets e after a failure. It does not attach
// anyone: the attaches waiting for it do.
func (p *Pool) runLogin(ctx context.Context, s proxy.Session, k key, e *entry) {
	auth, sc, reason, err := p.login(ctx, s, e)

	p.mu.Lock()
	p.logins--
	if err != nil {
		if p.live[k] == e {
			delete(p.live, k)
		}
		e.state, e.err = stateEnded, err
		if reason != "" {
			p.backOffLocked(k, reason == "session_limit")
		}
		close(e.done)
		p.mu.Unlock()
		e.cancel()
		return
	}
	delete(p.backoff, k)
	// The login's cookies are the session: no user's request may
	// replace or delete them (T47).
	e.protected = map[string]bool{}
	for _, n := range e.jar.Names() {
		e.protected[n] = true
	}
	e.auth, e.sc, e.state = auth, sc, stateLive
	now := p.cfg.Now()
	// Unused until the waiting attaches join; the idle grace covers them.
	e.started, e.lastUse, e.detachedAt = now, now, now
	closed := p.closed
	p.mu.Unlock()
	if closed {
		// Shutdown began during the login: log out at once.
		p.end(context.WithoutCancel(ctx), e, "shutdown", true)
	}
	p.mu.Lock()
	close(e.done)
	p.mu.Unlock()
}

// newEntry makes a session of k, not logged in yet.
func (p *Pool) newEntry(k key, drv drivers.Driver) (*entry, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("generating session id: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	base := &url.URL{Scheme: "https", Host: hostPort(k.address, k.port)}
	return &entry{id: hex.EncodeToString(b), key: k, drv: drv, jar: proxy.NewJar(k.address), ctx: ctx,
		cancel: cancel, done: make(chan struct{}), state: stateLoggingIn, attached: map[*upstream]struct{}{},
		target: drivers.Target{BaseURL: base, Host: hostHeader(k.address, k.port)}}, nil
}

// hostPort is an address and port for a URL.
func hostPort(address string, port int) string {
	return net.JoinHostPort(address, strconv.Itoa(port))
}

// hostHeader is the Host header a BMC expects: the port only when it is
// not 443.
func hostHeader(address string, port int) string {
	if port == 443 {
		if strings.Contains(address, ":") {
			return "[" + address + "]"
		}
		return address
	}
	return hostPort(address, port)
}

// backOffLocked starts or doubles k's wait after a failed login.
func (p *Pool) backOffLocked(k key, full bool) {
	b := p.backoff[k]
	if b == nil {
		if len(p.backoff) >= maxBackoffKeys {
			now := p.cfg.Now()
			for bk, old := range p.backoff {
				if !now.Before(old.until) {
					delete(p.backoff, bk)
				}
			}
			if len(p.backoff) >= maxBackoffKeys {
				return
			}
		}
		b = &backoff{}
		p.backoff[k] = b
	}
	switch {
	case b.wait == 0:
		b.wait = p.t.backoffMin
	case b.wait < p.t.backoffMax:
		b.wait = min(2*b.wait, p.t.backoffMax)
	}
	b.until, b.full = p.cfg.Now().Add(b.wait), full
}

// login logs e in as the attaching user. It returns the driver's session
// and the pool's client, or the error the proxy answers and the backoff
// reason ("" for refusals that are the user's, not the BMC's).
func (p *Pool) login(ctx context.Context, s proxy.Session, e *entry) (*drivers.Auth, *http.Client, string, error) {
	// The login outlives the request that started it, since other users
	// wait for it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.t.login)
	defer cancel()
	k := e.key
	auth, sc, reason, err := p.loginSteps(ctx, s, e)
	switch {
	case err == nil:
		p.auditLogin(ctx, s, k, e.id, "")
		return auth, sc, "", nil
	case reason == "":
		// The user's permission, the seal or the pin: the proxy answers it.
		p.auditLogin(ctx, s, k, e.id, "refused")
		return nil, nil, "", err
	}
	p.auditLogin(ctx, s, k, e.id, reason)
	if reason == "session_limit" {
		return nil, nil, reason, proxy.ErrBMCFull
	}
	return nil, nil, reason, proxy.ErrBMCLogin
}

func (p *Pool) loginSteps(ctx context.Context, s proxy.Session, e *entry) (*drivers.Auth, *http.Client, string, error) {
	k := e.key
	// The pool's client first: a login that could not be logged out again
	// is never made.
	sc, err := p.cfg.Pins.SessionClient(ctx, k.workspaceID, k.hostID, k.endpointID, k.fingerprint, tlslegacy.ClientConfig{})
	if err != nil {
		return nil, nil, "", err
	}
	sc.Jar = e.jar
	// The user's own pinned client: the pin is checked in the handshake
	// before the credential is sent (G7, T29, T44).
	uc, err := p.cfg.Pins.Client(ctx, s.UserID, k.workspaceID, k.hostID, k.endpointID, tlslegacy.ClientConfig{})
	if err != nil {
		return nil, nil, "", err
	}
	uc.Jar = e.jar
	cred, err := p.cfg.Credentials.Use(ctx, s.UserID, k.workspaceID, k.profileID, credential.KindBMC)
	switch {
	case errors.Is(err, credential.ErrNotFound), errors.Is(err, credential.ErrUnreadable),
		errors.Is(err, credential.ErrWrongKind):
		return nil, nil, "credential", err
	case err != nil:
		return nil, nil, "", err
	}
	// The credential lives only for the login (G1).
	defer cred.Clear()
	if cred.SecretType != credential.SecretPassword {
		return nil, nil, "wrong_secret_type", errWrongSecretType
	}
	auth, err := e.drv.Login(ctx, uc, e.target, cred)
	if err != nil {
		return nil, nil, loginReason(ctx, err), err
	}
	if !validAuth(auth) {
		if auth != nil {
			// A session the pool cannot use: end it on the BMC.
			lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.t.call)
			_ = e.drv.Logout(lctx, sc, e.target, auth)
			cancel()
		}
		e.jar.Clear()
		return nil, nil, "bmc_error", drivers.ErrBMC
	}
	if err := p.cfg.Credentials.MarkUsed(ctx, k.workspaceID, k.profileID, p.cfg.Now()); err != nil {
		p.cfg.Logger.Error("marking a BMC credential profile used", "profile", k.profileID, "err", err)
	}
	return auth, sc, "", nil
}

// loginReason is the constant reason of a failed Login, or "" when the
// refusal is tlslegacy's, the vault's or the user's.
func loginReason(ctx context.Context, err error) string {
	switch {
	case errors.Is(err, drivers.ErrBadCredentials):
		return "bad_credentials"
	case errors.Is(err, drivers.ErrSessionLimit):
		return "session_limit"
	case proxyAnswers(err):
		return ""
	case ctx.Err() != nil, errors.Is(err, tlslegacy.ErrHTTPTimeout):
		return "timeout"
	}
	return "bmc_error"
}

// proxyAnswers reports whether the proxy answers err itself: a lost
// permission, the seal, or a tlslegacy refusal.
func proxyAnswers(err error) bool {
	return endReason(err) != "" || errors.Is(err, tlslegacy.ErrUnreachable) ||
		errors.Is(err, tlslegacy.ErrHandshake) || errors.Is(err, tlslegacy.ErrTimeout) ||
		errors.Is(err, tlslegacy.ErrDeniedAddress) || errors.Is(err, tlslegacy.ErrKeyType) ||
		errors.Is(err, tlslegacy.ErrCertificate) || errors.Is(err, tlslegacy.ErrProfile)
}

// validAuth checks a driver's session against the pool's bounds.
func validAuth(a *drivers.Auth) bool {
	if a == nil || len(a.Headers) > maxAuthHeaders {
		return false
	}
	for k, vs := range a.Headers {
		n := len(k)
		for _, v := range vs {
			n += len(v)
		}
		if n > maxAuthHeaderBytes || len(vs) != 1 {
			return false
		}
	}
	return true
}

// drainLocked takes a live session past its maximum age out of the live
// table; it ends once its last user leaves.
func (p *Pool) drainLocked(e *entry) {
	if p.live[e.key] == e {
		delete(p.live, e.key)
	}
	e.state = stateDraining
	p.draining[e] = struct{}{}
	if len(e.attached) == 0 && e.detachedAt.IsZero() {
		e.detachedAt = p.cfg.Now()
	}
}

// detach removes u from its session.
func (p *Pool) detach(e *entry, u *upstream) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := e.attached[u]; !ok {
		return
	}
	delete(e.attached, u)
	if len(e.attached) == 0 {
		e.detachedAt = p.cfg.Now()
	}
}

// upstream is one proxy session's side of a shared BMC session. Its
// requests go through the user's own pinned client, so every one still
// checks that user's permission, the seal and the pin (T14, T29); only the
// BMC's cookies and the driver's headers are shared.
type upstream struct {
	p *Pool
	e *entry
	c *http.Client

	once sync.Once
	mu   sync.Mutex
	// stops end the watches that close the upstream's open WebSockets
	// when the shared session ends; ReleaseWebSocket removes them.
	stops map[*websocket.Conn]func() bool
}

// userJar is a user's view of the shared jar: the BMC's answers to that
// user's requests may add cookies, but never replace or delete those the
// login set, so no user can swap in another BMC login for everyone
// (Decision 2, T47).
type userJar struct{ e *entry }

func (j userJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	kept := cookies[:0:0]
	for _, c := range cookies {
		if !j.e.protected[c.Name] {
			kept = append(kept, c)
		}
	}
	if len(kept) > 0 {
		j.e.jar.SetCookies(u, kept)
	}
}

func (j userJar) Cookies(u *url.URL) []*http.Cookie { return j.e.jar.Cookies(u) }

// usable reports whether the session still serves requests, recording
// the use for KeepAlive.
func (u *upstream) usable() (*drivers.Auth, bool) {
	u.p.mu.Lock()
	defer u.p.mu.Unlock()
	if u.e.state != stateLive && u.e.state != stateDraining {
		return nil, false
	}
	if _, ok := u.e.attached[u]; !ok {
		return nil, false
	}
	u.e.lastUse = u.p.cfg.Now()
	return u.e.auth, true
}

// RoundTrip implements proxy.Upstream.
func (u *upstream) RoundTrip(ctx context.Context, r *http.Request) (*http.Response, error) {
	auth, ok := u.usable()
	if !ok {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, proxy.ErrUpstreamEnded
	}
	for k, v := range auth.Headers {
		r.Header[k] = append([]string(nil), v...)
	}
	return u.c.Do(r.WithContext(ctx))
}

// DialWebSocket implements proxy.Upstream. The relay ends when the shared
// session does.
func (u *upstream) DialWebSocket(ctx context.Context, r *http.Request) (*websocket.Conn, *http.Response, error) {
	auth, ok := u.usable()
	if !ok {
		return nil, nil, proxy.ErrUpstreamEnded
	}
	h := r.Header.Clone()
	for k, v := range auth.Headers {
		h[k] = append([]string(nil), v...)
	}
	protocols := proxy.OfferedProtocols(h)
	h.Del("Sec-WebSocket-Protocol")
	c, resp, err := websocket.Dial(ctx, r.URL.String(), &websocket.DialOptions{HTTPClient: u.c, HTTPHeader: h,
		Host: r.Host, Subprotocols: protocols, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return nil, resp, err
	}
	stop := context.AfterFunc(u.e.ctx, func() { _ = c.CloseNow() })
	u.mu.Lock()
	if u.stops == nil {
		u.stops = map[*websocket.Conn]func() bool{}
	}
	u.stops[c] = stop
	u.mu.Unlock()
	return c, resp, nil
}

// ReleaseWebSocket implements proxy.WebSocketReleaser: the relay over c
// ended.
func (u *upstream) ReleaseWebSocket(c *websocket.Conn) {
	u.mu.Lock()
	stop := u.stops[c]
	delete(u.stops, c)
	u.mu.Unlock()
	if stop != nil {
		stop()
	}
}

// ResponseHeaders implements proxy.Upstream.
func (*upstream) ResponseHeaders() []string { return nil }

// Close implements proxy.Upstream: the proxy session leaves the shared
// session, which stays for the others.
func (u *upstream) Close(string) {
	u.once.Do(func() {
		u.mu.Lock()
		stops := u.stops
		u.stops = nil
		u.mu.Unlock()
		for _, stop := range stops {
			stop()
		}
		u.p.detach(u.e, u)
	})
}

// LogoutRequest implements proxy.LogoutMatcher.
func (u *upstream) LogoutRequest(r *http.Request) bool { return u.e.drv.LogoutRequest(r) }

// BMCSession implements proxy.SessionRef.
func (u *upstream) BMCSession() string { return u.e.id }

// Console implements proxy.ConsoleMatcher: the driver says which requests
// open its single-user console (T4.3b).
func (u *upstream) Console(r *http.Request) drivers.ConsoleKind { return u.e.drv.Console(r) }

// BMCSessionEnded implements proxy.BMCSessionEnder: whether the shared session
// ended, which cut the relays on it.
func (u *upstream) BMCSessionEnded() bool { return u.e.ctx.Err() != nil }
