package session

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/drivers/drivertest"
	"github.com/lumarack/lumarack/internal/bmc/proxy"
	"github.com/lumarack/lumarack/internal/core/credential"
)

// Logins beyond the in-flight bound are refused before any BMC contact,
// audited as limit, and a finished login frees its place (T4.3a follow-up).
func TestLoginsInFlightBound(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	e.pool.mu.Lock()
	e.pool.logins = e.pool.t.logins // every place taken by logins elsewhere
	e.pool.mu.Unlock()
	if _, err := e.pool.open(context.Background(), e.session(t, e.Oper)); !errors.Is(err, proxy.ErrBMCSessions) {
		t.Fatalf("over the login bound: %v", err)
	}
	if logins, _, _, _ := e.counts(); logins != 0 {
		t.Fatalf("refused login reached the BMC: %d", logins)
	}
	if fails := e.logins(t, "failure"); len(fails) != 1 || fails[0]["reason"] != "limit" {
		t.Fatalf("limit events %v", fails)
	}

	e.pool.mu.Lock()
	e.pool.logins = 0
	e.pool.mu.Unlock()
	up := e.open(t, e.Oper)
	defer up.Close("")
	wantOK(t, up)
	e.pool.mu.Lock()
	left := e.pool.logins
	e.pool.mu.Unlock()
	if left != 0 {
		t.Fatalf("a finished login kept its place: %d", left)
	}

	// With the detection cached (the usual case within detectTTL), the
	// bound is checked when the new login is attached, not in detect.
	up.Close("")
	e.clock.add(idleGrace)
	e.pool.sweep(context.Background()) // the idle session logs out
	detects := e.BMC.Detects()
	e.pool.mu.Lock()
	e.pool.logins = e.pool.t.logins
	e.pool.mu.Unlock()
	if _, err := e.pool.open(context.Background(), e.session(t, e.Oper)); !errors.Is(err, proxy.ErrBMCSessions) {
		t.Fatalf("over the login bound with a cached detection: %v", err)
	}
	e.pool.mu.Lock()
	e.pool.logins = 0
	e.pool.mu.Unlock()
	if e.BMC.Detects() != detects {
		t.Fatal("the detection was not reused: the attach branch did not run")
	}
	if logins, _, _, _ := e.counts(); logins != 1 {
		t.Fatalf("refused login reached the BMC: %d logins", logins)
	}
	if fails := e.logins(t, "failure"); len(fails) != 2 || fails[1]["reason"] != "limit" {
		t.Fatalf("limit events %v", fails)
	}
}

// A Dropped answer to a WebSocket dial ends the shared session as an HTTP
// answer does: no logout, and the relay gets ErrUpstreamEnded (T4.4a
// follow-up).
func TestDroppedOnWebSocketDial(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	up := e.open(t, e.Oper)
	defer up.Close("")
	wantOK(t, up)
	e.clock.add(dropGuard) // past the guard: a plain bmc_dropped
	e.BMC.Drop()
	r, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+drivertest.Addr+drivertest.PathConsoleStream, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = drivertest.Addr
	c, resp, err := up.DialWebSocket(context.Background(), r)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if c != nil || resp != nil || !errors.Is(err, proxy.ErrUpstreamEnded) {
		t.Fatalf("dial on a dropped session: %v %v %v", c, resp, err)
	}
	if ends := e.ends(t); len(ends) != 1 || ends[0]["reason"] != "bmc_dropped" || ends[0]["logout"] == "skipped" {
		t.Fatalf("end events %v", ends)
	}
	if _, _, logouts, _ := e.counts(); logouts != 1 {
		t.Fatalf("logouts of a dropped session: %d", logouts)
	}
}

// secretTypeCreds hands out the real credential with another secret type.
type secretTypeCreds struct {
	Credentials
	typ credential.SecretType
}

func (c secretTypeCreds) UseForHost(ctx context.Context, actorID, ws, hostID, profileID string, k credential.Kind, to credential.Address) (credential.Credential, error) {
	cred, err := c.Credentials.UseForHost(ctx, actorID, ws, hostID, profileID, k, to)
	cred.SecretType = c.typ
	return cred, err
}

// A BMC profile whose secret is not a password is refused before the
// driver's Login sees it, and audited as wrong_secret_type (T4.3a
// follow-up). The service cannot store one today; the pool checks anyway.
func TestWrongSecretType(t *testing.T) {
	t.Parallel()
	env := drivertest.NewEnv(t)
	drv := &drivertest.Driver{}
	c := &clock{t: time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)}
	p := New(Config{Pins: env.Pins, Settings: env.Inventory,
		Credentials: secretTypeCreds{Credentials: env.Creds, typ: credential.SecretPrivateKey}, Audit: env.Audit,
		Drivers: drivers.Registry{"idrac": {drv}}, Direct: proxy.Direct(env.Pins),
		Logger: slog.New(slog.DiscardHandler), Now: c.now})
	t.Cleanup(func() { p.Close(context.Background()) })
	e := &poolEnv{Env: env, pool: p, drv: drv, clock: c, logs: &lockedBuffer{}}

	if _, err := p.open(context.Background(), e.session(t, e.Oper)); !errors.Is(err, proxy.ErrBMCLogin) {
		t.Fatalf("private key on a BMC: %v", err)
	}
	if seen := drv.Seen(); len(seen) != 0 {
		t.Fatalf("the driver saw %d credentials", len(seen))
	}
	if logins, _, _, _ := e.counts(); logins != 0 {
		t.Fatalf("the BMC saw %d logins", logins)
	}
	if fails := e.logins(t, "failure"); len(fails) != 1 || fails[0]["reason"] != "wrong_secret_type" {
		t.Fatalf("events %v", fails)
	}
}
