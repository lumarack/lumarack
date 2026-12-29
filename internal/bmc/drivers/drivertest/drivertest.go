// Package drivertest is a test kit for the session pool and the drivers:
// a fake driver, an in-process HTTPS BMC that speaks its protocol, and an
// environment with a real pin service, vault and credential profile. It is
// imported only by tests; nothing in it listens on a network.
package drivertest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/id"
	"github.com/lumarack/lumarack/internal/store"
)

// Addr is the fake BMC's address; nothing listens on it.
const Addr = "198.51.100.20"

// Paths of the fake BMC's protocol.
const (
	PathLogin     = "/login"
	PathKeepAlive = "/keepalive"
	PathLogout    = "/logout"
	// PathConsole is the console viewer's page and PathConsoleStream its
	// WebSocket.
	PathConsole       = "/console"
	PathConsoleStream = "/console/ws"
	CookieName        = "BMCSESSION"
	TokenHeader       = "X-Auth-Token" // #nosec G101 -- a header name
	// PathDetect answers, without a session, the BMC's model and
	// firmware; PathLaunch is console launch data naming the BMC's
	// address, which the driver rewrites (T4.4).
	PathDetect = "/detect"
	PathLaunch = "/launch"
	// GoneHeader marks a 401 for a session the BMC no longer knows.
	GoneHeader = "X-Session-Gone"
	// Model is the fake BMC's model, and the one the fake driver detects
	// unless told another.
	Model = "fake-bmc"
	// AnswerToken is the placeholder token of the panel-login answer.
	AnswerToken = "placeholder"
)

// Driver is a fake driver for the fake BMC. Login posts the username and
// password and keeps the session cookie in the client's jar; the token
// comes back as a header every request carries.
type Driver struct {
	// Seen keeps the credentials Login was given, to prove the pool
	// cleared them afterwards. Only tests read it.
	mu   sync.Mutex
	seen []credential.Credential
	// Every sets Auth.KeepAliveEvery.
	Every time.Duration
	// Want is the model Detect matches; "" means Model.
	Want string
	// Answer, if set, replaces the panel-login answer; Rewrite, if set,
	// replaces the launch data rewrite. Tests use them to misbehave.
	Answer  func(r *http.Request) drivers.Answer
	Rewrite func(r *http.Request, in drivers.Rewrite) ([]byte, error)
	// PanicIn makes Detect ("detect") or Login ("login") panic, as a
	// driver bug on a hostile BMC's answer would.
	PanicIn string
	detects int
}

func (d *Driver) panicIn(step string) {
	d.mu.Lock()
	p := d.PanicIn
	d.mu.Unlock()
	if p == step {
		panic("driver bug in " + step)
	}
}

// SetPanic sets PanicIn.
func (d *Driver) SetPanic(step string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.PanicIn = step
}

// Name implements drivers.Driver; the fake serves endpoints named "idrac"
// in tests.
func (*Driver) Name() string { return "idrac" }

// Login implements drivers.Driver.
func (d *Driver) Login(ctx context.Context, c *http.Client, t drivers.Target, cred credential.Credential) (*drivers.Auth, error) {
	d.mu.Lock()
	d.seen = append(d.seen, cred)
	d.mu.Unlock()
	d.panicIn("login")
	body := cred.Username + "\n" + string(cred.Secret)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL(PathLogin), strings.NewReader(body))
	if err != nil {
		return nil, drivers.ErrBMC
	}
	req.Host = t.Host
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return nil, drivers.ErrBadCredentials
	case http.StatusServiceUnavailable:
		return nil, drivers.ErrSessionLimit
	default:
		return nil, drivers.ErrBMC
	}
	tok := resp.Header.Get(TokenHeader)
	if tok == "" {
		return nil, drivers.ErrBMC
	}
	return &drivers.Auth{Headers: http.Header{TokenHeader: {tok}}, KeepAliveEvery: d.Every}, nil
}

// Seen returns the credentials Login was given.
func (d *Driver) Seen() []credential.Credential {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]credential.Credential(nil), d.seen...)
}

func (d *Driver) call(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL(path), nil)
	if err != nil {
		return drivers.ErrBMC
	}
	req.Host = t.Host
	for k, v := range a.Headers {
		req.Header[k] = v
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusUnauthorized:
		return drivers.ErrSessionGone
	}
	return drivers.ErrBMC
}

// KeepAlive implements drivers.Driver.
func (d *Driver) KeepAlive(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	return d.call(ctx, c, t, a, PathKeepAlive)
}

// Logout implements drivers.Driver.
func (d *Driver) Logout(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	return d.call(ctx, c, t, a, PathLogout)
}

// LogoutRequest implements drivers.Driver.
func (*Driver) LogoutRequest(r *http.Request) bool { return r.URL.Path == PathLogout }

// Console implements drivers.Driver.
func (*Driver) Console(r *http.Request) drivers.ConsoleKind {
	switch r.URL.Path {
	case PathConsoleStream:
		return drivers.ConsoleStream
	case PathConsole:
		return drivers.ConsolePage
	}
	return drivers.ConsoleNone
}

// Detect implements drivers.Driver: an unauthenticated GET of
// PathDetect, matching the model.
func (d *Driver) Detect(ctx context.Context, c *http.Client, t drivers.Target) (drivers.Detection, error) {
	d.mu.Lock()
	d.detects++
	d.mu.Unlock()
	d.panicIn("detect")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL(PathDetect), nil)
	if err != nil {
		return drivers.Detection{}, drivers.ErrBMC
	}
	req.Host = t.Host
	resp, err := c.Do(req)
	if err != nil {
		return drivers.Detection{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return drivers.Detection{}, drivers.ErrBMC
	}
	var v struct{ Model, Firmware string }
	if err := json.NewDecoder(io.LimitReader(resp.Body, drivers.MaxDetectBody)).Decode(&v); err != nil {
		return drivers.Detection{}, drivers.ErrBMC
	}
	want := d.Want
	if want == "" {
		want = Model
	}
	return drivers.Detection{Match: v.Model == want, Model: v.Model, Firmware: v.Firmware}.Clean(), nil
}

// Detects returns how often Detect ran.
func (d *Driver) Detects() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.detects
}

// Dropped implements drivers.Driver: a 401 marked by GoneHeader.
func (*Driver) Dropped(_ *http.Request, resp *http.Response) bool {
	return resp.StatusCode == http.StatusUnauthorized && resp.Header.Get(GoneHeader) != ""
}

// PanelLogin implements drivers.Driver: the panel's POST to PathLogin.
func (d *Driver) PanelLogin(r *http.Request) (drivers.Answer, bool) {
	if r.Method != http.MethodPost || r.URL.Path != PathLogin {
		return drivers.Answer{}, false
	}
	if d.Answer != nil {
		return d.Answer(r), true
	}
	return drivers.Answer{Status: http.StatusOK, ContentType: "application/json", Body: []byte(`{"ok":true}`),
		Header: http.Header{TokenHeader: {AnswerToken}}}, true
}

// Rewrites implements drivers.Driver: GET PathLaunch.
func (*Driver) Rewrites(r *http.Request) bool {
	return r.Method == http.MethodGet && r.URL.Path == PathLaunch
}

// RewriteResponse implements drivers.Driver: the BMC's address becomes
// the proxy's host.
func (d *Driver) RewriteResponse(r *http.Request, in drivers.Rewrite) ([]byte, error) {
	if d.Rewrite != nil {
		return d.Rewrite(r, in)
	}
	return bytes.ReplaceAll(in.Body, []byte(Addr), []byte(in.Origin.Hostname())), nil
}

// Seen is one request the fake BMC got: its path and whether it carried
// a live session's cookie and token.
type Seen struct {
	Path          string
	Method        string
	Cookie, Token string
	// Authorization is the request's Authorization header.
	Authorization  string
	Authenticated  bool
	CookieAndToken bool
}

// BMC is the fake BMC's handler. A login with the right username and
// password opens a session: a cookie and a token, both required on every
// other request.
type BMC struct {
	User, Password string

	mu sync.Mutex
	// sessions maps the cookie to the token.
	sessions map[string]string
	// Fail answers every login 401; Full answers 503 (no free session);
	// Down answers keepalives 500.
	fail, full, down bool
	maxSessions      int
	logins           int
	keepalives       int
	logouts          int
	seen             []Seen
	// Handler, if set, answers requests other than the protocol's.
	handler http.HandlerFunc
	// hold, if set, makes logins wait until it is closed.
	hold chan struct{}
	// model is what PathDetect answers; detectDown answers it 500.
	model      string
	detectDown bool
	detects    int
	// launch, if set, replaces the launch data: content type, encoding
	// and body.
	launch *[3]string
}

// HoldLogins makes logins wait until release is called.
func (b *BMC) HoldLogins() (release func()) {
	ch := make(chan struct{})
	b.mu.Lock()
	b.hold = ch
	b.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			b.hold = nil
			b.mu.Unlock()
			close(ch)
		})
	}
}

// NewBMC returns a fake BMC for user and password.
func NewBMC(user, password string) *BMC {
	return &BMC{User: user, Password: password, sessions: map[string]string{}, maxSessions: 4, model: Model}
}

func randHex() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ServeHTTP implements http.Handler.
func (b *BMC) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	cookie := ""
	if c, err := r.Cookie(CookieName); err == nil {
		cookie = c.Value
	}
	tok := r.Header.Get(TokenHeader)
	want, live := b.sessions[cookie]
	authed := live && subtle.ConstantTimeCompare([]byte(want), []byte(tok)) == 1
	b.seen = append(b.seen, Seen{Path: r.URL.Path, Method: r.Method, Cookie: cookie, Token: tok,
		Authorization: r.Header.Get("Authorization"), Authenticated: authed, CookieAndToken: cookie != "" && tok != ""})
	h := b.handler
	switch r.URL.Path {
	case PathDetect:
		b.detects++
		model, down := b.model, b.detectDown
		b.mu.Unlock()
		if down {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"Model": model, "Firmware": "1.2.3"})
		return
	case PathLaunch:
		launch := b.launch
		b.mu.Unlock()
		if !authed {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if launch != nil {
			w.Header().Set("Content-Type", launch[0])
			if launch[1] != "" {
				w.Header().Set("Content-Encoding", launch[1])
			}
			_, _ = io.WriteString(w, launch[2])
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ip":"`+Addr+`","port":443}`)
		return
	case PathLogin:
		b.logins++
		if hold := b.hold; hold != nil {
			b.mu.Unlock()
			<-hold
			b.mu.Lock()
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		user, pass, _ := strings.Cut(string(raw), "\n")
		switch {
		case b.full || len(b.sessions) >= b.maxSessions:
			b.mu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case b.fail || user != b.User || pass != b.Password:
			b.mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		c, t := randHex(), randHex()
		b.sessions[c] = t
		b.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: CookieName, Value: c, Path: "/", Secure: true, HttpOnly: true}) // #nosec G124 -- fake BMC
		w.Header().Set(TokenHeader, t)
		return
	case PathKeepAlive:
		b.keepalives++
		down := b.down
		b.mu.Unlock()
		switch {
		case down:
			w.WriteHeader(http.StatusInternalServerError)
		case !authed:
			w.WriteHeader(http.StatusUnauthorized)
		}
		return
	case PathLogout:
		b.logouts++
		if authed {
			delete(b.sessions, cookie)
		}
		b.mu.Unlock()
		if !authed {
			w.WriteHeader(http.StatusUnauthorized)
		}
		return
	}
	b.mu.Unlock()
	if h != nil {
		h(w, r)
		return
	}
	if !authed {
		if cookie != "" && !live {
			// A session the BMC no longer knows.
			w.Header().Set(GoneHeader, "1")
		}
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_, _ = io.WriteString(w, "panel")
}

// Set switches failure modes: fail refuses logins, full answers that no
// session is free, down fails keepalives.
func (b *BMC) Set(fail, full, down bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.fail, b.full, b.down = fail, full, down
}

// SetModel sets the model PathDetect answers; down answers it 500.
func (b *BMC) SetModel(model string, down bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.model, b.detectDown = model, down
}

// Detects returns how many detect requests the BMC got.
func (b *BMC) Detects() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.detects
}

// Serve sets a handler for requests outside the protocol.
func (b *BMC) Serve(h http.HandlerFunc) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.handler = h
}

// Drop forgets every session, as a BMC reboot would.
func (b *BMC) Drop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sessions = map[string]string{}
}

// Counts returns logins, keepalives, logouts and open sessions.
func (b *BMC) Counts() (logins, keepalives, logouts, open int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.logins, b.keepalives, b.logouts, len(b.sessions)
}

// Requests returns every request seen.
func (b *BMC) Requests() []Seen {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Seen(nil), b.seen...)
}

// pipeNet stands in for TCP: a dial to Addr:443 hands one end of a
// net.Pipe to the in-process server.
type pipeNet struct {
	ch   chan net.Conn
	done chan struct{}
}

func (n *pipeNet) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("no DNS in tests")
}

func (n *pipeNet) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	if address != net.JoinHostPort(Addr, "443") {
		return nil, errors.New("connection refused")
	}
	c, s := net.Pipe()
	select {
	case n.ch <- s:
	case <-n.done:
		return nil, errors.New("closed")
	}
	return c, nil
}

func (n *pipeNet) Accept() (net.Conn, error) {
	select {
	case c := <-n.ch:
		return c, nil
	case <-n.done:
		return nil, net.ErrClosed
	}
}
func (n *pipeNet) Close() error   { return nil }
func (n *pipeNet) Addr() net.Addr { return &net.TCPAddr{} }

// Env is a workspace with one BMC endpoint whose pin is confirmed and
// whose host resolves a BMC credential profile, in front of a fake BMC.
type Env struct {
	DB        *store.DB
	Audit     *audit.Log
	RBAC      *rbac.Service
	Vault     *vault.Service
	Inventory *inventory.Service
	Creds     *credential.Service
	Pins      *tlslegacy.PinService
	// BMC is the fake of this package; nil when EnvOptions named another.
	BMC *BMC

	WS          string
	Host        inventory.Host
	Endpoint    inventory.Endpoint
	Admin, Oper string
	Profile     credential.Profile
	Fingerprint string
	certs       [2]tls.Certificate
	mu          sync.Mutex
	cert        int
	wire        []byte
}

// Password is the fake BMC's password, stored in the profile.
const Password = "bmc-secret-password"

type allowAll struct{}

func (allowAll) Authorize(context.Context, string, rbac.Permission, string) error { return nil }

func selfSigned(t testing.TB) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bmc.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// EnvOptions choose another card for NewEnvWith.
type EnvOptions struct {
	// Driver is the endpoint's driver name.
	Driver string
	// Card answers for the BMC.
	Card http.Handler
}

// NewEnv builds the environment. The endpoint names driver "idrac", and its
// switch for untried drivers is on.
func NewEnv(t testing.TB) *Env { return NewEnvWith(t, EnvOptions{}) }

// NewEnvWith is NewEnv with a vendor's fake card.
func NewEnvWith(t testing.TB, o EnvOptions) *Env {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	v := vault.New(db.DB)
	if err := v.Initialize(ctx, vault.InitOptions{Key: bytes.Repeat([]byte{7}, 32)}); err != nil {
		t.Fatal(err)
	}
	lg := audit.New(db.DB)
	authz := rbac.New(db.DB, lg)
	og, inv := org.New(db.DB, lg, allowAll{}), inventory.New(db.DB, lg, allowAll{})
	creds := credential.NewForTests(db.DB, lg, v, authz)
	n := &pipeNet{ch: make(chan net.Conn), done: make(chan struct{})}
	e := &Env{DB: db, Audit: lg, RBAC: authz, Vault: v, Inventory: inv, Creds: creds,
		certs: [2]tls.Certificate{selfSigned(t), selfSigned(t)}}
	e.Pins = tlslegacy.NewPinService(tlslegacy.PinConfig{DB: db.DB, Audit: lg, Authz: authz, Inventory: inv,
		Credentials: creds, Vault: v, Resolver: n, Dialer: n, HandshakeTimeout: 2 * time.Second})
	if o.Card == nil {
		e.BMC = NewBMC("root", Password)
		o.Driver, o.Card = "idrac", e.BMC
	}
	srv := &http.Server{Handler: o.Card, ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() {
		_ = srv.Serve(wireListener{e, tls.NewListener(n, &tls.Config{MinVersion: tls.VersionTLS12,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				e.mu.Lock()
				defer e.mu.Unlock()
				return &e.certs[e.cert], nil
			}})})
	}()
	t.Cleanup(func() { close(n.done); _ = srv.Close() })

	w, err := og.CreateWorkspace(ctx, "actor", "w1", "")
	if err != nil {
		t.Fatal(err)
	}
	e.WS = w.ID
	e.Admin, e.Oper = e.Member(t, rbac.RoleAdmin), e.Member(t, rbac.RoleOperator)
	if e.Host, err = inv.CreateHost(ctx, "actor", e.WS, inventory.NewHost{Name: "bmc-01"}); err != nil {
		t.Fatal(err)
	}
	if e.Endpoint, err = inv.CreateEndpoint(ctx, "actor", e.WS, e.Host.ID,
		inventory.NewEndpoint{Kind: "bmc", Address: Addr, Driver: o.Driver}); err != nil {
		t.Fatal(err)
	}
	e.SwitchLogin(t, true)
	e.Profile, err = creds.CreateProfile(ctx, e.Admin, e.WS, credential.NewProfile{Name: "bmc", Kind: credential.KindBMC,
		SecretType: credential.SecretPassword, Username: "root", Secret: []byte(Password)})
	if err != nil {
		t.Fatal(err)
	}
	e.AssignProfile(t, e.Profile.ID)
	e.ConfirmPin(t)
	return e
}

// Wire returns what the card read so far, byte by byte: net/http changes the
// spelling of header names, and some cards mind it.
func (e *Env) Wire() string { e.mu.Lock(); defer e.mu.Unlock(); return string(e.wire) }

type wireListener struct {
	e *Env
	net.Listener
}

func (l wireListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return wireConn{l.e, c}, nil
}

type wireConn struct {
	e *Env
	net.Conn
}

func (c wireConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.e.mu.Lock()
	defer c.e.mu.Unlock()
	if len(c.e.wire) < 1<<20 {
		c.e.wire = append(c.e.wire, p[:n]...)
	}
	return n, err
}

// SwitchLogin turns the endpoint's switch for untried drivers on or off.
func (e *Env) SwitchLogin(t testing.TB, on bool) {
	t.Helper()
	if _, err := e.Inventory.UpdateEndpoint(context.Background(), "actor", e.WS, e.Host.ID, e.Endpoint.ID,
		inventory.EndpointUpdate{ExperimentalLogin: &on}); err != nil {
		t.Fatal(err)
	}
}

// Member adds a user with role to the workspace.
func (e *Env) Member(t testing.TB, role rbac.Role) string {
	t.Helper()
	u := "u-" + id.New()
	if _, err := e.DB.ExecContext(context.Background(), `INSERT INTO users (id, username) VALUES (?, ?)`, u, u); err != nil {
		t.Fatal(err)
	}
	if err := e.RBAC.SetMembership(context.Background(), "actor", u, e.WS, role); err != nil {
		t.Fatal(err)
	}
	return u
}

// AssignProfile sets the host's BMC credential profile ("" clears it).
func (e *Env) AssignProfile(t testing.TB, profileID string) {
	t.Helper()
	var st org.Settings
	if profileID != "" {
		st.BMCCredentialProfile = &profileID
	}
	if err := e.Inventory.SetHostSettings(context.Background(), e.Admin, e.WS, e.Host.ID, st); err != nil {
		t.Fatal(err)
	}
}

// ConfirmPin scans the BMC and confirms its certificate as an admin.
func (e *Env) ConfirmPin(t testing.TB) {
	t.Helper()
	ctx := context.Background()
	if _, err := e.Pins.ScanCertificate(ctx, e.Oper, e.WS, e.Host.ID, e.Endpoint.ID); err != nil &&
		!errors.Is(err, tlslegacy.ErrPinUnconfirmed) && !errors.Is(err, tlslegacy.ErrPinMismatch) {
		t.Fatalf("scan: %v", err)
	}
	view, err := e.Pins.Pin(ctx, e.Admin, e.WS, e.Host.ID, e.Endpoint.ID)
	if err != nil || view.Pending == nil {
		t.Fatalf("pin view: %v", err)
	}
	if err := e.Pins.ConfirmPin(ctx, e.Admin, e.WS, e.Host.ID, e.Endpoint.ID, view.Pending.Fingerprint,
		view.Pending.Revision); err != nil {
		t.Fatal(err)
	}
	e.Fingerprint = view.Pending.Fingerprint
}

// SwapCertificate makes the BMC present its other certificate, as a
// replaced or impersonated device would.
func (e *Env) SwapCertificate() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cert = 1 - e.cert
}

// Events returns the details of every event with action, oldest first.
func (e *Env) Events(t testing.TB, action string) []map[string]any {
	t.Helper()
	rows, err := e.DB.QueryContext(context.Background(),
		`SELECT details, coalesce(user_id, ''), result FROM audit_events WHERE action = ? ORDER BY seq`, action)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var raw, user, result string
		var d map[string]any
		if err := rows.Scan(&raw, &user, &result); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			t.Fatal(err)
		}
		d["_user"], d["_result"] = user, result
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// AllEvents returns every stored event's raw details, for secret scans.
func (e *Env) AllEvents(t testing.TB) string {
	t.Helper()
	rows, err := e.DB.QueryContext(context.Background(), `SELECT action, details FROM audit_events ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var b strings.Builder
	for rows.Next() {
		var a, d string
		if err := rows.Scan(&a, &d); err != nil {
			t.Fatal(err)
		}
		b.WriteString(a + " " + d + "\n")
	}
	return b.String()
}

// SetLaunch replaces the launch data's content type, encoding and body.
func (b *BMC) SetLaunch(contentType, encoding, body string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.launch = &[3]string{contentType, encoding, body}
}
