package session

import (
	"bytes"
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
	"sync/atomic"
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
	// badLoginWait follows a refused user name or password: the next try
	// could lock the account (T157). A changed credential is tried at once.
	badLoginWait = 15 * time.Minute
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
	// dropGuard: a session the BMC drops this soon after its login counts
	// as a failed login and backs off, so a driver that misreads an
	// ordinary refusal as a drop cannot loop logins (T4.4 item 4).
	dropGuard = 5 * time.Minute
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
	// ExperimentalLogin is the endpoint's switch and driver as they are
	// now (T173).
	ExperimentalLogin(ctx context.Context, workspaceID, hostID, endpointID string) (driver string, on bool, err error)
	SessionClient(ctx context.Context, workspaceID, hostID, endpointID, fingerprint string, cfg tlslegacy.ClientConfig) (*http.Client, error)
}

// Settings resolves a host's settings.
type Settings interface {
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
}

// Credentials reads and uses credential profiles.
type Credentials interface {
	Profile(ctx context.Context, workspaceID, profileID string) (credential.Profile, error)
	UseForHost(ctx context.Context, actorID, workspaceID, hostID, profileID string, k credential.Kind, to credential.Address) (credential.Credential, error)
	MarkUsed(ctx context.Context, workspaceID, profileID string, revision int, at time.Time) error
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
	detect, detectTTL, dropGuard, badLogin                                        time.Duration
	entries, logins                                                               int
}

var defaultTimings = timings{check: checkEvery, keepAlive: keepAliveEvery, idle: idleGrace, maxAge: maxAge,
	login: loginTimeout, call: callTimeout, shutdown: shutdownTimeout, backoffMin: backoffMin, backoffMax: backoffMax,
	detect: detectTimeout, detectTTL: detectTTL, dropGuard: dropGuard, badLogin: badLoginWait, entries: maxEntries, logins: maxLogins}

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
	// detected holds detection results per device (T4.4).
	detected map[detectKey]*detected
	// states holds how the last login of each endpoint went.
	states map[stateKey]proxy.LoginState
	closed bool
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
		backoff: map[key]*backoff{}, detected: map[detectKey]*detected{}, states: map[stateKey]proxy.LoginState{}, gate: newGate(time.Minute, maxBackoffKeys, cfg.Now)}
}

// key names what a shared session was created under. Two users share a
// session only when every part matches: the same workspace, host and
// endpoint, behind the same address, port and pin, logged in with the same
// profile in the same state (G3, G7, T46).
type key struct {
	workspaceID, hostID, endpointID string
	driver                          string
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
	// reason is why the last login failed, or its session was dropped.
	reason string
	// drops: the BMC dropped a session soon after its login. A new login
	// keeps the wait, so the next early drop doubles it (T4.4 item 4).
	drops bool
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
	det    drivers.Detection
	target drivers.Target
	jar    *proxy.Jar
	// last holds the cookies of an ended session, for answers that were
	// still on their way.
	last atomic.Pointer[[]string]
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
	dropping    bool
	endedReason string
	// sign is what the BMC answered when it dropped the session.
	sign sign
	// checked is when a browser at the panel's login last had the session
	// asked for.
	checked time.Time
}

// Open opens the BMC side of a proxy session. An endpoint whose switch for
// untried drivers is on, with a registered driver family, a resolved BMC
// profile and a BMC that one of the family's drivers detects, gets a pooled
// upstream. One without the switch or a stored login gets Direct's. A failed
// automatic login is a *proxy.LoginFailure, which the user is shown; they get
// Direct's, with the card's own form, once they ask for it (R0.19, T173).
func (p *Pool) Open(ctx context.Context, s proxy.Session) (proxy.Upstream, error) {
	if s.Manual {
		return p.cfg.Direct.Open(ctx, s)
	}
	return p.open(ctx, s)
}

func (p *Pool) open(ctx context.Context, s proxy.Session) (proxy.Upstream, error) {
	if s.Ready.Kind != "bmc" || len(p.cfg.Drivers.Lookup(s.Ready.Driver)) == 0 {
		return p.cfg.Direct.Open(ctx, s)
	}
	// The endpoint and pin as they are now, and the user's right to them.
	rd, err := p.cfg.Pins.Ready(ctx, s.UserID, s.WorkspaceID, s.HostID, s.EndpointID)
	if err != nil {
		return nil, err
	}
	family := p.cfg.Drivers.Lookup(rd.Driver)
	if !rd.ExperimentalLogin || len(family) == 0 {
		return p.cfg.Direct.Open(ctx, s)
	}
	k, ok, err := p.resolve(ctx, s.WorkspaceID, s.HostID, rd)
	if err != nil {
		return nil, err
	}
	if !ok {
		// No profile: the user signs in by hand, never shared (Decision 2).
		p.setState(stateKey{s.WorkspaceID, s.HostID, s.EndpointID}, proxy.LoginState{Reason: proxy.ReasonNoLogin, At: p.cfg.Now()})
		return p.cfg.Direct.Open(ctx, s)
	}
	drv, det, err := p.detect(ctx, s, k, family)
	if err != nil {
		return nil, err
	}
	c, err := p.cfg.Pins.Client(ctx, s.UserID, s.WorkspaceID, s.HostID, s.EndpointID,
		tlslegacy.ClientConfig{MaxBodyBytes: tlslegacy.MaxBodyLimit})
	if err != nil {
		return nil, err
	}
	u := &upstream{p: p, c: c}
	e, err := p.attach(ctx, s, k, drv, det, u)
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
	k := key{workspaceID: workspaceID, hostID: hostID, endpointID: rd.EndpointID, driver: rd.Driver, address: rd.Address,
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
func (p *Pool) attach(ctx context.Context, s proxy.Session, k key, drv drivers.Driver, det drivers.Detection, u *upstream) (*entry, error) {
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
			f := &proxy.LoginFailure{Reason: b.reason, Until: b.until}
			p.mu.Unlock()
			p.auditLogin(ctx, s, k, "", "backoff", nil)
			return nil, f
		}
		if len(p.live)+len(p.draining) >= p.t.entries || p.logins >= p.t.logins {
			p.mu.Unlock()
			p.auditLogin(ctx, s, k, "", "limit", nil)
			return nil, proxy.ErrBMCSessions
		}
		e, err := p.newEntry(k, drv, det)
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
			p.backOffLocked(k, reason)
			f := &proxy.LoginFailure{Reason: reason}
			if b := p.backoff[k]; b != nil {
				f.Until = b.until
			}
			e.err = f
			p.setStateLocked(k.state(), proxy.LoginState{Reason: reason, At: p.cfg.Now(), Until: f.Until})
		}
		close(e.done)
		p.mu.Unlock()
		e.cancel()
		if reason == "bmc_error" {
			// Perhaps another generation: detect again next time.
			p.forgetDetected(k)
		}
		return
	}
	if b := p.backoff[k]; b != nil && b.drops {
		// Keep the wait for the next early drop; the sweep forgets it
		// once the key stays quiet.
		b.until = p.cfg.Now()
	} else {
		delete(p.backoff, k)
	}
	// The login's cookies are the session: no user's request may
	// replace or delete them (T47).
	e.protected = e.jar.Protect()
	e.auth, e.sc, e.state = auth, sc, stateLive
	now := p.cfg.Now()
	p.setStateLocked(k.state(), proxy.LoginState{At: now})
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
func (p *Pool) newEntry(k key, drv drivers.Driver, det drivers.Detection) (*entry, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("generating session id: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &entry{id: hex.EncodeToString(b), key: k, drv: drv, det: det, jar: proxy.NewJar(k.address), ctx: ctx,
		cancel: cancel, done: make(chan struct{}), state: stateLoggingIn, attached: map[*upstream]struct{}{},
		target: targetOf(k)}, nil
}

// targetOf is the BMC of k, for a driver.
func targetOf(k key) drivers.Target {
	base := &url.URL{Scheme: "https", Host: hostPort(k.address, k.port)}
	return drivers.Target{BaseURL: base, Host: hostHeader(k.address, k.port)}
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
func (p *Pool) backOffLocked(k key, reason string) {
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
	wait := b.wait
	if reason == "bad_credentials" {
		wait = max(wait, p.t.badLogin)
	}
	b.until, b.reason = p.cfg.Now().Add(wait), reason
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
		p.auditLogin(ctx, s, k, e.id, "", &e.det)
		return auth, sc, "", nil
	case reason == "":
		// The user's permission, the seal or the pin: the proxy answers it.
		p.auditLogin(ctx, s, k, e.id, "refused", &e.det)
		return nil, nil, "", err
	}
	p.auditLogin(ctx, s, k, e.id, reason, &e.det)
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
	uc, err := p.cfg.Pins.Client(ctx, s.UserID, k.workspaceID, k.hostID, k.endpointID, tlslegacy.ClientConfig{Fingerprint: k.fingerprint})
	if err != nil {
		return nil, nil, "", err
	}
	uc.Jar = e.jar
	// Detection may have taken its time: the switch as it is now (T173).
	switch driver, on, err := p.cfg.Pins.ExperimentalLogin(ctx, k.workspaceID, k.hostID, k.endpointID); {
	case err != nil:
		return nil, nil, "", err
	case !on || driver != k.driver:
		return nil, nil, "", proxy.ErrBMCLogin
	}
	cred, err := p.cfg.Credentials.UseForHost(ctx, s.UserID, k.workspaceID, k.hostID, k.profileID, credential.KindBMC,
		credential.Address{Host: k.address, Port: k.port, Key: k.fingerprint, Endpoint: k.endpointID})
	switch {
	case errors.Is(err, credential.ErrNewAddress):
		return nil, nil, "new_address", err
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
	var auth *drivers.Auth
	err = safe(func() (err error) {
		auth, err = e.drv.Login(ctx, uc, e.target, cred)
		return err
	})
	if err != nil {
		reason := loginReason(ctx, err)
		if (reason == "bmc_error" || reason == "timeout") && len(e.jar.Values()) > 0 {
			// The card may have opened a session all the same.
			p.logoutUnused(ctx, e, sc, &drivers.Auth{Headers: http.Header{}})
		}
		return nil, nil, reason, err
	}
	if !validAuth(auth) {
		if auth != nil {
			p.logoutUnused(ctx, e, sc, auth)
		}
		e.jar.Clear()
		return nil, nil, "bmc_error", drivers.ErrBMC
	}
	if err := p.cfg.Credentials.MarkUsed(ctx, k.workspaceID, k.profileID, cred.Revision, p.cfg.Now()); err != nil {
		p.cfg.Logger.Error("marking a BMC credential profile used", "profile", k.profileID, "err", err)
	}
	return auth, sc, "", nil
}

// forget empties the jar of an ended session.
func (e *entry) forget() {
	vs := e.jar.Values()
	e.last.Store(&vs)
	e.jar.Clear()
}

// lastCookies are the cookies an ended session had.
func (e *entry) lastCookies() []string {
	if vs := e.last.Load(); vs != nil {
		return *vs
	}
	return nil
}

// logoutUnused ends a session on the BMC that the pool cannot use.
func (p *Pool) logoutUnused(ctx context.Context, e *entry, sc *http.Client, auth *drivers.Auth) {
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.t.call)
	defer cancel()
	_ = safe(func() error { return e.drv.Logout(lctx, sc, e.target, auth) })
}

// loginReason is the constant reason of a failed Login, or "" when the
// refusal is tlslegacy's, the vault's or the user's.
func loginReason(ctx context.Context, err error) string {
	switch {
	case errors.Is(err, drivers.ErrBadCredentials):
		return "bad_credentials"
	case errors.Is(err, drivers.ErrSessionLimit):
		return "session_limit"
	case errors.Is(err, drivers.ErrUnsupportedSecret):
		return "unsupported_secret"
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
	if a == nil || len(a.Headers) > maxAuthHeaders || len(a.Key) > maxAuthHeaderBytes {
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

// putHeaders puts the session's headers in place of what the browser sent under
// the same name. A name with the other of "-" and "_" is the same one: many
// cards do not tell them apart, and would read the placeholder.
func putHeaders(h http.Header, auth *drivers.Auth) {
	same := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, "_", "-")) }
	for k := range auth.Headers {
		for sent := range h {
			if same(sent) == same(k) {
				delete(h, sent)
			}
		}
	}
	for k, v := range auth.Headers {
		h[k] = append([]string(nil), v...)
	}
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
	putHeaders(r.Header, auth)
	u.trim(r)
	if err := u.putKey(r, auth); err != nil {
		return nil, err
	}
	u.address(r, auth)
	resp, err := u.c.Do(r.WithContext(ctx))
	if err != nil {
		return nil, tlslegacy.CleanErr(err)
	}
	if u.e.drv.Dropped(r, resp) && u.p.confirmDropped(ctx, u.e) {
		_ = resp.Body.Close()
		u.p.dropped(ctx, u.e, sign{path: r.URL.Path, status: resp.StatusCode})
		return nil, proxy.ErrUpstreamEnded
	}
	// A rewritten answer is checked as a whole (EchoesSecret).
	if r.Method != http.MethodGet || resp.StatusCode != http.StatusOK || !u.e.drv.Rewrites(r) || drivers.Picture(resp) {
		u.guard(r, resp)
	}
	return resp, nil
}

// address puts the session's tokens into r's address, where the driver's card
// wants them there and the browser sent placeholders.
func (u *upstream) address(r *http.Request, auth *drivers.Auth) {
	if d, ok := u.e.drv.(drivers.AddressTokens); ok {
		to := *r.URL
		to.RawQuery = d.AddTokens(r, auth)
		r.URL = &to
	}
}

// trim lets the driver take off headers that its card's pages do not send with
// such a request.
func (u *upstream) trim(r *http.Request) {
	if d, ok := u.e.drv.(drivers.HeaderTrimmer); ok {
		d.TrimHeaders(r)
	}
}

// confirmDropped asks the BMC, with KeepAlive on the pool's own client,
// whether a session an answer looked dropped from is really gone. A user
// can send requests the BMC refuses on a live session; only the BMC's
// own word ends the session for everyone (T4.4 item 4, T47).
func (p *Pool) confirmDropped(ctx context.Context, e *entry) bool {
	p.mu.Lock()
	auth, sc, live := e.auth, e.sc, e.state == stateLive || e.state == stateDraining
	p.mu.Unlock()
	if !live || auth == nil || sc == nil {
		return true
	}
	kctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.t.call)
	defer cancel()
	err := safe(func() error { return e.drv.KeepAlive(kctx, sc, e.target, auth) })
	return errors.Is(err, drivers.ErrSessionGone)
}

// dropped ends a session the BMC no longer knows. It still tries to log out,
// since a driver may have misread the card, which would run out of sessions. A
// drop soon after the login backs off like a failed login, and the wait
// keeps doubling over the next logins while drops come early, so a BMC
// that drops every session cannot loop logins (T4.4 item 4). Concurrent
// answers end the session once.
func (p *Pool) dropped(ctx context.Context, e *entry, why sign) {
	p.mu.Lock()
	if (e.state != stateLive && e.state != stateDraining) || e.dropping {
		p.mu.Unlock()
		return
	}
	e.dropping = true
	reason := proxy.ReasonDropped
	st := proxy.LoginState{At: p.cfg.Now()}
	if p.cfg.Now().Sub(e.started) < p.t.dropGuard {
		reason = proxy.ReasonDroppedSoon
		p.backOffLocked(e.key, reason)
		if b := p.backoff[e.key]; b != nil {
			b.drops, st.Until = true, b.until
		}
	} else {
		delete(p.backoff, e.key)
	}
	st.Reason = reason
	p.setStateLocked(e.key.state(), st)
	e.sign = why.clean(e)
	why = e.sign
	p.mu.Unlock()
	// For whoever tries a driver with a new card: what looked like the end.
	p.cfg.Logger.Warn("the BMC dropped its session", "bmc_session", e.id, "reason", reason, "path", why.path, "status", why.status)
	p.end(context.WithoutCancel(ctx), e, reason, true)
}

// DialWebSocket implements proxy.Upstream. The relay ends when the shared
// session does.
func (u *upstream) DialWebSocket(ctx context.Context, r *http.Request) (*websocket.Conn, *http.Response, error) {
	auth, ok := u.usable()
	if !ok {
		return nil, nil, proxy.ErrUpstreamEnded
	}
	h := r.Header.Clone()
	putHeaders(h, auth)
	u.trim(&http.Request{Method: r.Method, URL: r.URL, Header: h})
	protocols := proxy.OfferedProtocols(h)
	h.Del("Sec-WebSocket-Protocol")
	c, resp, err := websocket.Dial(ctx, r.URL.String(), &websocket.DialOptions{HTTPClient: u.c, HTTPHeader: h,
		Host: r.Host, Subprotocols: protocols, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		if resp != nil && u.e.drv.Dropped(r, resp) && u.p.confirmDropped(ctx, u.e) {
			u.p.dropped(ctx, u.e, sign{path: r.URL.Path, status: resp.StatusCode})
			return nil, nil, proxy.ErrUpstreamEnded
		}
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
func (*upstream) ResponseHeaders(*http.Request, int) []string { return nil }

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

// PanelLogin implements proxy.LoginAnswerer: the driver's answer to the
// panel's own login, which never reaches the BMC (T4.4 item 5).
func (u *upstream) PanelLogin(r *http.Request) (drivers.Answer, bool) {
	a, ok := u.e.drv.PanelLogin(r)
	if ok {
		u.atLogin(r)
	}
	return a, ok
}

// Rewrites implements proxy.ResponseRewriter.
func (u *upstream) Rewrites(r *http.Request) bool { return u.e.drv.Rewrites(r) }

// RewriteResponse implements proxy.ResponseRewriter.
func (u *upstream) RewriteResponse(r *http.Request, in drivers.Rewrite) ([]byte, error) {
	return u.e.drv.RewriteResponse(r, in)
}

// errDriverPanic: a driver panicked, perhaps on a hostile BMC's answer
// (T48). The panic's value is never logged: it may hold BMC data.
var errDriverPanic = fmt.Errorf("%w: the driver failed", drivers.ErrBMC)

// safe runs a driver call, turning a panic into errDriverPanic, so that
// a driver bug never takes down the server or leaks the pool's counters.
func safe(f func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = errDriverPanic
		}
	}()
	return f()
}

// minEcho is the shortest secret EchoesSecret looks for; shorter values
// would match by chance.
const minEcho = 8

// EchoesSecret implements proxy.SecretChecker: whether b holds one of the
// session's header values or BMC cookie values, which must never reach
// the browser (G5).
func (u *upstream) EchoesSecret(b []byte) bool {
	u.p.mu.Lock()
	auth := u.e.auth
	u.p.mu.Unlock()
	var secrets []string
	if auth != nil {
		for k, vs := range auth.Headers {
			if k != "Referer" { // an address, not a secret
				secrets = append(secrets, vs...)
			}
		}
		secrets = append(secrets, auth.Key)
	}
	secrets = append(secrets, u.e.jar.Values()...)
	secrets = append(secrets, u.e.lastCookies()...)
	for _, v := range secrets {
		if len(v) >= minEcho && bytes.Contains(b, []byte(v)) {
			// For whoever tries a driver with a new card.
			u.p.cfg.Logger.Warn("refused a BMC answer that holds its session", "bmc_session", u.e.id)
			return true
		}
	}
	return false
}

// BMCSession implements proxy.SessionRef.
func (u *upstream) BMCSession() string { return u.e.id }

// Console implements proxy.ConsoleMatcher: the driver says which requests
// open its single-user console (T4.3b).
func (u *upstream) Console(r *http.Request) drivers.ConsoleKind { return u.e.drv.Console(r) }

// BMCSessionEnded implements proxy.BMCSessionEnder: whether the shared session
// ended, which cut the relays on it.
func (u *upstream) BMCSessionEnded() bool { return u.e.ctx.Err() != nil }
