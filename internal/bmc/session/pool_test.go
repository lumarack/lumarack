package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/drivers/drivertest"
	"github.com/lumarack/lumarack/internal/bmc/proxy"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/id"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// lockedBuffer collects log output from several goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type poolEnv struct {
	*drivertest.Env
	pool  *Pool
	drv   *drivertest.Driver
	clock *clock
	logs  *lockedBuffer
}

func newPool(t *testing.T) *poolEnv {
	t.Helper()
	return newPoolFamily(t, &drivertest.Driver{})
}

// newPoolFamily registers family for "idrac"; drv is its last member.
func newPoolFamily(t *testing.T, family ...*drivertest.Driver) *poolEnv {
	t.Helper()
	fam := make([]drivers.Driver, 0, len(family))
	for _, d := range family {
		fam = append(fam, d)
	}
	e := newPoolEnv(t, drivertest.NewEnv(t), drivers.Registry{"idrac": fam})
	e.drv = family[len(family)-1]
	return e
}

func newPoolEnv(t *testing.T, env *drivertest.Env, reg drivers.Registry) *poolEnv {
	t.Helper()
	c := &clock{t: time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)}
	logs := &lockedBuffer{}
	p := New(Config{Pins: env.Pins, Settings: env.Inventory, Credentials: env.Creds, Audit: env.Audit,
		Drivers: reg, Direct: proxy.Direct(env.Pins),
		Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})), Now: c.now})
	t.Cleanup(func() { p.Close(context.Background()) })
	return &poolEnv{Env: env, pool: p, clock: c, logs: logs}
}

// session describes a proxy session of user on the env's endpoint.
func (e *poolEnv) session(t *testing.T, user string) proxy.Session {
	t.Helper()
	rd, err := e.Pins.Ready(context.Background(), user, e.WS, e.Host.ID, e.Endpoint.ID)
	if err != nil {
		t.Fatal(err)
	}
	return proxy.Session{ID: id.New(), UserID: user, WorkspaceID: e.WS, HostID: e.Host.ID, EndpointID: e.Endpoint.ID,
		Ready: rd}
}

// open opens the BMC side for user, who chooses the card's own login form
// when Lumarack cannot log in.
func (e *poolEnv) open(t *testing.T, user string) proxy.Upstream {
	t.Helper()
	s := e.session(t, user)
	up, err := e.pool.Open(context.Background(), s)
	var f *proxy.LoginFailure
	if errors.As(err, &f) {
		s.Manual = true
		up, err = e.pool.Open(context.Background(), s)
	}
	if err != nil {
		t.Fatal(err)
	}
	return up
}

// get sends a panel request through up and returns its status.
func get(t *testing.T, up proxy.Upstream, path string) (int, error) {
	t.Helper()
	r, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+drivertest.Addr+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = drivertest.Addr
	resp, err := up.RoundTrip(context.Background(), r)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func wantOK(t *testing.T, up proxy.Upstream) {
	t.Helper()
	if code, err := get(t, up, "/panel"); err != nil || code != http.StatusOK {
		t.Fatalf("panel request: %d %v", code, err)
	}
}

func (e *poolEnv) counts() (logins, keepalives, logouts, open int) { return e.BMC.Counts() }

// ends returns the bmc.session end events.
func (e *poolEnv) ends(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ev := range e.Events(t, ActionSession) {
		if ev["phase"] == "end" {
			out = append(out, ev)
		}
	}
	return out
}

func (e *poolEnv) logins(t *testing.T, result string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ev := range e.Events(t, ActionSession) {
		if ev["phase"] == "start" && ev["_result"] == result {
			out = append(out, ev)
		}
	}
	return out
}

// TestSharedLogin: users of one workspace share one login, even when they
// open the panel at once; their requests carry the shared session.
func TestSharedLogin(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	users := []string{e.Oper, e.Admin, e.Member(t, rbac.RoleOperator)}
	ups := make([]proxy.Upstream, len(users))
	var wg sync.WaitGroup
	errs := make(chan error, len(users))
	for i, u := range users {
		s := e.session(t, u)
		wg.Add(1)
		go func() {
			defer wg.Done()
			up, err := e.pool.Open(context.Background(), s)
			ups[i] = up
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, up := range ups {
		wantOK(t, up)
		if up.(proxy.SessionRef).BMCSession() != ups[0].(proxy.SessionRef).BMCSession() {
			t.Fatal("users got different BMC sessions")
		}
	}
	if logins, _, _, open := e.counts(); logins != 1 || open != 1 {
		t.Fatalf("logins %d, open sessions %d", logins, open)
	}
	ok := e.logins(t, "success")
	if len(ok) != 1 {
		t.Fatalf("login events %v", ok)
	}
	ev := ok[0]
	if ev["profile"] != e.Profile.ID || ev["fingerprint"] != e.Fingerprint || ev["driver"] != "idrac" ||
		ev["bmc_session"] == "" || ev["proxy_session"] == "" || ev["_user"] == "" {
		t.Errorf("login event %v", ev)
	}
	for _, s := range e.BMC.Requests() {
		if s.Path == "/panel" && !s.Authenticated {
			t.Errorf("panel request without the session: %+v", s)
		}
	}
	// The credential lived only for the login.
	for _, c := range e.drv.Seen() {
		if strings.Trim(string(c.Secret), "\x00") != "" {
			t.Error("credential not cleared after Login")
		}
	}
	// No secret, BMC cookie or token reaches an event or a log line.
	var secrets []string
	for _, s := range e.BMC.Requests() {
		if s.Cookie != "" {
			secrets = append(secrets, s.Cookie)
		}
		if s.Token != "" {
			secrets = append(secrets, s.Token)
		}
	}
	secrets = append(secrets, drivertest.Password)
	all := e.AllEvents(t) + e.logs.String()
	for _, s := range secrets {
		if strings.Contains(all, s) {
			t.Fatalf("secret in events or logs")
		}
	}
}

// TestAuthRedacts: a driver session formats, logs and encodes redacted.
func TestAuthRedacts(t *testing.T) {
	t.Parallel()
	a := &drivers.Auth{Headers: http.Header{"X-Auth-Token": {"tok-secret"}}}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "auth", a)
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "auth", a)
	j, _ := json.Marshal(a)
	out := fmt.Sprintf("%v %+v %#v %s %q", a, a, a, a, a) + buf.String() + string(j)
	if strings.Contains(out, "tok-secret") {
		t.Fatalf("auth not redacted: %s", out)
	}
}

// TestSessionKeys: a different profile is a different session; a
// rotated secret logs the old session out within one check.
func TestSessionKeys(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	up := e.open(t, e.Oper)
	wantOK(t, up)

	// Rotation (Question 3): the shared session is logged out, and the
	// next request logs in again under the new secret.
	secret := []byte(drivertest.Password)
	if _, err := e.Creds.UpdateProfile(context.Background(), e.Admin, e.WS, e.Profile.ID,
		credential.ProfileUpdate{Secret: secret}); err != nil {
		t.Fatal(err)
	}
	e.pool.sweep(context.Background())
	if _, _, logouts, open := e.counts(); logouts != 1 || open != 0 {
		t.Fatalf("logouts %d open %d", logouts, open)
	}
	if ends := e.ends(t); len(ends) != 1 || ends[0]["reason"] != "profile" || ends[0]["logout"] != "success" {
		t.Fatalf("end events %v", ends)
	}
	if _, err := get(t, up, "/panel"); !errors.Is(err, proxy.ErrUpstreamEnded) {
		t.Fatalf("request on the ended session: %v", err)
	}
	up.Close("bmc_session")
	up2 := e.open(t, e.Oper)
	wantOK(t, up2)

	// Another profile: another session.
	other, err := e.Creds.CreateProfile(context.Background(), e.Admin, e.WS, credential.NewProfile{Name: "bmc2",
		Kind: credential.KindBMC, SecretType: credential.SecretPassword, Username: "root",
		Secret: []byte(drivertest.Password)})
	if err != nil {
		t.Fatal(err)
	}
	e.AssignProfile(t, other.ID)
	up3 := e.open(t, e.Admin)
	wantOK(t, up3)
	if up3.(proxy.SessionRef).BMCSession() == up2.(proxy.SessionRef).BMCSession() {
		t.Fatal("two profiles shared a session")
	}
	if logins, _, _, _ := e.counts(); logins != 3 {
		t.Fatalf("logins %d", logins)
	}
	// The first host's old session ends on the next check (profile).
	e.pool.sweep(context.Background())
	if ends := e.ends(t); len(ends) != 2 || ends[1]["reason"] != "profile" {
		t.Fatalf("end events %v", ends)
	}
}

// TestPinChange: a reset pin ends the session without sending its cookie
// anywhere; a new pin is a new session.
func TestPinChange(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	up := e.open(t, e.Oper)
	wantOK(t, up)
	if err := e.Pins.ResetPin(context.Background(), e.Admin, e.WS, e.Host.ID, e.Endpoint.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := get(t, up, "/panel"); !errors.Is(err, tlslegacy.ErrPinUnconfirmed) {
		t.Fatalf("request after reset: %v", err)
	}
	before := len(e.BMC.Requests())
	e.clock.add(keepAliveEvery)
	e.pool.sweep(context.Background())
	if ends := e.ends(t); len(ends) != 1 || ends[0]["reason"] != "pin" || ends[0]["logout"] != "skipped" {
		t.Fatalf("end events %v", ends)
	}
	if len(e.BMC.Requests()) != before {
		t.Fatal("the BMC got a request after the pin was reset")
	}
	up.Close("pin")
	// A device with another certificate, confirmed by an admin, gets its
	// own session; the old one is never logged out there.
	e.SwapCertificate()
	e.ConfirmPin(t)
	up2 := e.open(t, e.Oper)
	wantOK(t, up2)
	if logins, _, logouts, _ := e.counts(); logins != 2 || logouts != 0 {
		t.Fatalf("logins %d logouts %d", logins, logouts)
	}
}

// TestSessionClient: the pool's client sends no request to a device whose
// pin is not the session's, nor while the vault is sealed.
func TestSessionClient(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	ctx := context.Background()
	call := func(c *http.Client) error {
		r, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+drivertest.Addr+drivertest.PathKeepAlive, nil)
		resp, err := c.Do(r)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	c, err := e.Pins.SessionClient(ctx, e.WS, e.Host.ID, e.Endpoint.ID, e.Fingerprint, tlslegacy.ClientConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := call(c); err != nil {
		t.Fatalf("pool request: %v", err)
	}
	wrong, err := e.Pins.SessionClient(ctx, e.WS, e.Host.ID, e.Endpoint.ID, "sha256:"+strings.Repeat("0", 64), tlslegacy.ClientConfig{})
	if err != nil {
		t.Fatal(err)
	}
	n := len(e.BMC.Requests())
	if err := call(wrong); !errors.Is(err, tlslegacy.ErrPinRevoked) {
		t.Fatalf("other pin: %v", err)
	}
	e.Vault.Seal()
	if err := call(c); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("sealed: %v", err)
	}
	if _, err := e.Pins.SessionClient(ctx, e.WS, e.Host.ID, e.Endpoint.ID, e.Fingerprint, tlslegacy.ClientConfig{}); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("sealed client: %v", err)
	}
	if len(e.BMC.Requests()) != n {
		t.Fatal("a refused request reached the BMC")
	}
}

// TestLoginBackoff: a refused credential is tried once for many users,
// then not again until the wait ends (no account lockout).
func TestLoginBackoff(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	e.BMC.Set(true, false, false)
	var wg sync.WaitGroup
	for range 5 {
		s := e.session(t, e.Oper)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.pool.open(context.Background(), s); !errors.Is(err, proxy.ErrBMCLogin) {
				t.Errorf("open: %v", err)
			}
		}()
	}
	wg.Wait()
	if logins, _, _, _ := e.counts(); logins != 1 {
		t.Fatalf("logins %d", logins)
	}
	fails := e.logins(t, "failure")
	if len(fails) != 2 || fails[0]["reason"] != "bad_credentials" || fails[1]["reason"] != "backoff" {
		t.Fatalf("failure events %v", fails)
	}
	// A refused password waits longer than another failure (T157).
	e.clock.add(badLoginWait - time.Second)
	if _, err := e.pool.open(context.Background(), e.session(t, e.Oper)); !errors.Is(err, proxy.ErrBMCLogin) {
		t.Fatal(err)
	}
	if logins, _, _, _ := e.counts(); logins != 1 {
		t.Fatalf("logins during the wait %d", logins)
	}
	e.clock.add(time.Second)
	if _, err := e.pool.open(context.Background(), e.session(t, e.Oper)); !errors.Is(err, proxy.ErrBMCLogin) {
		t.Fatal(err)
	}
	if logins, _, _, _ := e.counts(); logins != 2 {
		t.Fatalf("logins after the wait %d", logins)
	}
	// Every attempt that used the credential has its own event (G4).
	if fails := e.logins(t, "failure"); len(fails) != 4 || fails[3]["reason"] != "bad_credentials" ||
		fails[3]["_user"] != e.Oper {
		t.Fatalf("failure events after the wait %v", fails)
	}
	// The BMC takes the password again, and the wait still holds.
	e.clock.add(backoffMin)
	e.BMC.Set(false, false, false)
	if _, err := e.pool.open(context.Background(), e.session(t, e.Oper)); !errors.Is(err, proxy.ErrBMCLogin) {
		t.Fatal(err)
	}
	e.clock.add(badLoginWait)
	wantOK(t, e.open(t, e.Oper))

	// A BMC without a free session is its own page.
	e2 := newPool(t)
	e2.BMC.Set(false, true, false)
	if _, err := e2.pool.open(context.Background(), e2.session(t, e2.Oper)); !errors.Is(err, proxy.ErrBMCFull) {
		t.Fatalf("full: %v", err)
	}
	if _, err := e2.pool.open(context.Background(), e2.session(t, e2.Oper)); !errors.Is(err, proxy.ErrBMCFull) {
		t.Fatalf("full, waiting: %v", err)
	}
}

// TestKeepAlive: an attached session without traffic is kept alive; one
// with traffic is not; a dropped or failing session ends.
func TestKeepAlive(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	up := e.open(t, e.Oper)
	e.clock.add(keepAliveEvery)
	e.pool.sweep(context.Background())
	if _, ka, _, _ := e.counts(); ka != 1 {
		t.Fatalf("keepalives %d", ka)
	}
	e.clock.add(keepAliveEvery / 2)
	wantOK(t, up)
	e.clock.add(keepAliveEvery / 2)
	e.pool.sweep(context.Background())
	if _, ka, _, _ := e.counts(); ka != 1 {
		t.Fatalf("keepalive despite traffic: %d", ka)
	}
	// The BMC forgot the session: it ends, with one try to log out.
	e.clock.add(dropGuard)
	e.BMC.Drop()
	e.clock.add(keepAliveEvery)
	e.pool.sweep(context.Background())
	if ends := e.ends(t); len(ends) != 1 || ends[0]["reason"] != "bmc_dropped" || ends[0]["logout"] == "skipped" {
		t.Fatalf("end events %v", ends)
	}
	if _, err := get(t, up, "/panel"); !errors.Is(err, proxy.ErrUpstreamEnded) {
		t.Fatalf("request on the dropped session: %v", err)
	}
	up.Close("bmc_session")

	// Two failures in a row end the session.
	up = e.open(t, e.Oper)
	e.BMC.Set(false, false, true)
	for range 2 {
		e.clock.add(keepAliveEvery)
		e.pool.sweep(context.Background())
	}
	if ends := e.ends(t); len(ends) != 2 || ends[1]["reason"] != "keepalive_failed" {
		t.Fatalf("end events %v", ends)
	}
	up.Close("")

	// A driver's interval is clamped.
	e.drv.Every = time.Second
	e.BMC.Set(false, false, false)
	up = e.open(t, e.Oper)
	defer up.Close("")
	_, ka, _, _ := e.counts()
	e.clock.add(keepAliveMin - time.Second)
	e.pool.sweep(context.Background())
	if _, ka2, _, _ := e.counts(); ka2 != ka {
		t.Fatal("keepalive before the clamp")
	}
}

// TestIdleLogout: the session stays for a user who comes back within the
// grace period and is logged out after it.
func TestIdleLogout(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	up := e.open(t, e.Oper)
	up.Close("idle")
	up.Close("idle") // twice is harmless
	e.clock.add(idleGrace / 2)
	e.pool.sweep(context.Background())
	up = e.open(t, e.Admin)
	wantOK(t, up)
	if logins, _, logouts, _ := e.counts(); logins != 1 || logouts != 0 {
		t.Fatalf("logins %d logouts %d", logins, logouts)
	}
	up.Close("")
	e.clock.add(idleGrace)
	e.pool.sweep(context.Background())
	if _, _, logouts, open := e.counts(); logouts != 1 || open != 0 {
		t.Fatalf("logouts %d open %d", logouts, open)
	}
	ends := e.ends(t)
	if len(ends) != 1 || ends[0]["reason"] != "idle" || ends[0]["logout"] != "success" || ends[0]["attaches"] != float64(2) ||
		ends[0]["_user"] != "" {
		t.Fatalf("end events %v", ends)
	}
}

// TestMaxAge: an old session takes no new users and ends with its last.
func TestMaxAge(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	old := e.open(t, e.Oper)
	e.clock.add(maxAge)
	fresh := e.open(t, e.Admin)
	if logins, _, _, _ := e.counts(); logins != 2 {
		t.Fatalf("logins %d", logins)
	}
	wantOK(t, old)
	wantOK(t, fresh)
	e.pool.sweep(context.Background())
	if len(e.ends(t)) != 0 {
		t.Fatal("draining session ended with a user")
	}
	old.Close("")
	e.pool.sweep(context.Background())
	if ends := e.ends(t); len(ends) != 1 || ends[0]["reason"] != "max_age" || ends[0]["logout"] != "success" {
		t.Fatalf("end events %v", ends)
	}
	wantOK(t, fresh)
}

// TestUserLosesAccess: a demoted user's requests are refused as theirs;
// the other user's continue on the shared session (T14).
func TestUserLosesAccess(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	other := e.Member(t, rbac.RoleOperator)
	a, b := e.open(t, e.Oper), e.open(t, other)
	if err := e.RBAC.RemoveMembership(context.Background(), "actor", other, e.WS); err != nil {
		t.Fatal(err)
	}
	if _, err := get(t, b, "/panel"); !errors.Is(err, rbac.ErrNotMember) && !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("removed member: %v", err)
	}
	b.Close("forbidden")
	wantOK(t, a)
	if _, err := e.pool.Open(context.Background(), proxy.Session{ID: "x", UserID: other, WorkspaceID: e.WS,
		HostID: e.Host.ID, EndpointID: e.Endpoint.ID, Ready: tlslegacy.Ready{Kind: "bmc", Driver: "idrac"}}); err == nil {
		t.Fatal("removed member attached")
	}
	if logins, _, logouts, _ := e.counts(); logins != 1 || logouts != 0 {
		t.Fatalf("logins %d logouts %d", logins, logouts)
	}
}

// TestShutdown: Close logs every session out and takes no new users.
func TestShutdown(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	up := e.open(t, e.Oper)
	e.pool.Close(context.Background())
	if _, _, logouts, open := e.counts(); logouts != 1 || open != 0 {
		t.Fatalf("logouts %d open %d", logouts, open)
	}
	if ends := e.ends(t); len(ends) != 1 || ends[0]["reason"] != "shutdown" {
		t.Fatalf("end events %v", ends)
	}
	if _, err := get(t, up, "/panel"); !errors.Is(err, proxy.ErrUpstreamEnded) {
		t.Fatalf("after shutdown: %v", err)
	}
	if _, err := e.pool.open(context.Background(), e.session(t, e.Oper)); !errors.Is(err, proxy.ErrBMCSessions) {
		t.Fatalf("open after shutdown: %v", err)
	}
}

// TestBounds: the pool holds at most its limit of sessions.
func TestBounds(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	e.pool.t.entries = 1
	up := e.open(t, e.Oper)
	defer up.Close("")
	e.clock.add(maxAge) // the session drains; a new one would be a second
	if _, err := e.pool.open(context.Background(), e.session(t, e.Admin)); !errors.Is(err, proxy.ErrBMCSessions) {
		t.Fatalf("over the limit: %v", err)
	}
	if fails := e.logins(t, "failure"); len(fails) != 1 || fails[0]["reason"] != "limit" {
		t.Fatalf("limit events %v", fails)
	}
	if !validAuth(&drivers.Auth{}) || validAuth(nil) {
		t.Fatal("validAuth")
	}
	big := http.Header{}
	for i := range maxAuthHeaders + 1 {
		big.Set(fmt.Sprintf("X-H%d", i), "v")
	}
	if validAuth(&drivers.Auth{Headers: big}) ||
		validAuth(&drivers.Auth{Headers: http.Header{"X-T": {strings.Repeat("a", maxAuthHeaderBytes)}}}) {
		t.Fatal("oversized auth accepted")
	}
}

// TestDirect: endpoints without a registered driver or a BMC profile are
// served as in T4.2, unshared.
func TestDirect(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	e.AssignProfile(t, "")
	up := e.open(t, e.Oper)
	defer up.Close("")
	if _, ok := up.(*upstream); ok {
		t.Fatal("no profile, but pooled")
	}
	e.AssignProfile(t, e.Profile.ID)
	none := ""
	if _, err := e.Inventory.UpdateEndpoint(context.Background(), e.Admin, e.WS, e.Host.ID, e.Endpoint.ID,
		inventory.EndpointUpdate{Driver: &none}); err != nil {
		t.Fatal(err)
	}
	up2 := e.open(t, e.Oper)
	defer up2.Close("")
	if _, ok := up2.(*upstream); ok {
		t.Fatal("no driver, but pooled")
	}
	if logins, _, _, _ := e.counts(); logins != 0 {
		t.Fatalf("logins %d", logins)
	}
}

// TestLoginCookiesProtected: a user's request cannot replace or delete
// the cookies the login set, so nobody can swap another BMC login in for
// everyone (T47); other cookies are kept.
func TestLoginCookiesProtected(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	e.BMC.Serve(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/evil" {
			http.SetCookie(w, &http.Cookie{Name: drivertest.CookieName, Value: "mallory", Path: "/"}) // #nosec G124 -- fake BMC
			http.SetCookie(w, &http.Cookie{Name: "lang", Value: "de", Path: "/"})                     // #nosec G124 -- fake BMC
			http.SetCookie(w, &http.Cookie{Name: "near", Value: "1", Path: "/app"})                   // #nosec G124 -- fake BMC
		}
		if r.URL.Path == "/expire" {
			http.SetCookie(w, &http.Cookie{Name: drivertest.CookieName, Value: "", Path: "/", MaxAge: -1}) // #nosec G124 -- fake BMC
			w.Header().Add("Set-Cookie", drivertest.CookieName+"=; path=/; expires=Thursday,01-Jan-1970 00:00:00 GMT")
		}
		_, _ = io.WriteString(w, "ok")
	})
	a, b := e.open(t, e.Oper), e.open(t, e.Admin)
	for _, path := range []string{"/evil", "/expire"} {
		if _, err := get(t, a, path); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := get(t, b, "/app/lang-check"); err != nil {
		t.Fatal(err)
	}
	reqs := e.BMC.Requests()
	last := reqs[len(reqs)-1]
	if !last.Authenticated {
		t.Fatalf("the login cookie was replaced: %+v", last)
	}
	// Nor does a cookie with a longer path stand in front of it, also for
	// the driver's own requests.
	for _, l := range e.pool.live {
		got := l.jar.Cookies(&url.URL{Scheme: "https", Host: drivertest.Addr, Path: "/app/x"})
		if len(got) != 3 || got[0].Name != drivertest.CookieName {
			t.Fatalf("sent: %v", got)
		}
	}
	if names := e.pool.live[func() key {
		for k := range e.pool.live {
			return k
		}
		return key{}
	}()].jar.Names(); len(names) != 3 {
		t.Fatalf("jar %v", names)
	}
}

// TestWebSocketRelease: a relay's WebSocket is released when it ends, so
// a reconnecting console does not pile up watches.
func TestWebSocketRelease(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	e.BMC.Serve(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		_, _, _ = c.Read(r.Context())
	})
	up := e.open(t, e.Oper).(*upstream)
	defer up.Close("")
	for range 5 {
		r, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+drivertest.Addr+"/ws", nil)
		r.Host = drivertest.Addr
		c, resp, err := up.DialWebSocket(context.Background(), r)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		_ = c.CloseNow()
		up.ReleaseWebSocket(c)
	}
	up.mu.Lock()
	n := len(up.stops)
	up.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d watches left", n)
	}
}

// TestShutdownDuringLogin: Close waits for a login in flight and logs it
// out; the user gets no session.
func TestShutdownDuringLogin(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	release := e.BMC.HoldLogins()
	defer release()
	s := e.session(t, e.Oper)
	opened := make(chan error, 1)
	go func() {
		_, err := e.pool.Open(context.Background(), s)
		opened <- err
	}()
	for {
		if logins, _, _, _ := e.counts(); logins == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	closed := make(chan struct{})
	go func() {
		e.pool.Close(context.Background())
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned before the login finished")
	case <-time.After(50 * time.Millisecond):
	}
	release()
	<-closed
	if err := <-opened; !errors.Is(err, proxy.ErrBMCSessions) {
		t.Fatalf("open during shutdown: %v", err)
	}
	if _, _, logouts, open := e.counts(); logouts != 1 || open != 0 {
		t.Fatalf("logouts %d open %d", logouts, open)
	}
}

// TestEndpointGone: a deleted endpoint ends its session without a logout;
// a sealed vault refuses before any BMC contact.
func TestEndpointGone(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	up := e.open(t, e.Oper)
	defer up.Close("")
	if err := e.Inventory.DeleteEndpoint(context.Background(), e.Admin, e.WS, e.Host.ID, e.Endpoint.ID); err != nil {
		t.Fatal(err)
	}
	e.clock.add(keepAliveEvery)
	e.pool.sweep(context.Background())
	if ends := e.ends(t); len(ends) != 1 || ends[0]["reason"] != "endpoint" || ends[0]["logout"] != "skipped" {
		t.Fatalf("end events %v", ends)
	}
	if _, _, logouts, _ := e.counts(); logouts != 0 {
		t.Fatal("logged out a deleted endpoint")
	}

	e2 := newPool(t)
	s := e2.session(t, e2.Oper)
	e2.Vault.Seal()
	if _, err := e2.pool.open(context.Background(), s); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("sealed: %v", err)
	}
	if len(e2.BMC.Requests()) != 0 {
		t.Fatal("the BMC was contacted while sealed")
	}
}
