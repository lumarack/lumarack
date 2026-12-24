package oidc_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/oidc"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// accounts is the real auth service with a fake password check: Argon2id at
// production cost is not what these tests are about.
type accounts struct{ *auth.Service }

func (accounts) VerifyPassword(_ context.Context, _ string, pw []byte) error {
	if string(pw) == "right" {
		return nil
	}
	return auth.ErrInvalidCredentials
}

type fixture struct {
	t     *testing.T
	idp   *idp
	svc   *oidc.Service
	db    *store.DB
	users *auth.Service
	audit *audit.Log
	clock *clock
	logs  *bytes.Buffer
}

func newFixture(t *testing.T, mods ...func(*oidc.ProviderConfig)) *fixture {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	clk := &clock{t: time.Now().UTC().Truncate(time.Second)}
	p := newIDP(t, clk.now)
	log := audit.New(db.DB)
	users := auth.New(db.DB, nil, log)
	pc := oidc.ProviderConfig{ID: "corp", Name: "Corp SSO", Issuer: p.srv.URL, ClientID: testClientID,
		ClientSecret: testClientSecret, Scopes: []string{"email", "profile"}, RootCAs: p.roots()}
	for _, m := range mods {
		m(&pc)
	}
	logs := &bytes.Buffer{}
	svc, err := oidc.New(oidc.Config{RedirectBase: "https://lumarack.example.com", Providers: []oidc.ProviderConfig{pc}},
		accounts{users}, log, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		oidc.WithClock(clk.now), oidc.WithGroups(rbac.New(db.DB, log)))
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, idp: p, svc: svc, db: db, users: users, audit: log, clock: clk, logs: logs}
}

// addUser inserts a user, linked to sub at the IdP when sub is not empty.
func (f *fixture) addUser(name, sub string) string {
	f.t.Helper()
	id := "u-" + name
	if sub == "" {
		_, err := f.db.ExecContext(f.t.Context(), `INSERT INTO users (id, username, password_hash, instance_admin) VALUES (?, ?, '', 0)`, id, name)
		if err != nil {
			f.t.Fatal(err)
		}
		return id
	}
	_, err := f.db.ExecContext(f.t.Context(), `INSERT INTO users (id, username, password_hash, instance_admin,
		external_provider, external_issuer, external_subject) VALUES (?, ?, '', 0, 'corp', ?, ?)`, id, name, f.idp.srv.URL, sub)
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

// begin starts a login and returns the authorization URL, its state and the
// browser handle.
func (f *fixture) begin() (authURL, state, handle string) {
	f.t.Helper()
	u, h, err := f.svc.Start(f.t.Context(), "corp", "")
	if err != nil {
		f.t.Fatalf("start: %v", err)
	}
	pu, _ := url.Parse(u)
	return u, pu.Query().Get("state"), h
}

// login runs a whole sign-in as sub with the token shaped by spec.
func (f *fixture) login(spec tokenSpec) (oidc.Outcome, error) {
	f.t.Helper()
	u, state, handle := f.begin()
	code := f.idp.issue(u, spec)
	return f.svc.Callback(f.t.Context(), "corp", handle, state, code, "", "192.0.2.1")
}

func (f *fixture) wantRefusal(err error, reason string) {
	f.t.Helper()
	var r *oidc.Refusal
	if !errors.As(err, &r) || r.Reason != reason {
		f.t.Fatalf("error = %v, want refusal %q", err, reason)
	}
	ok, aerr := f.audit.HasEvent(f.t.Context(), oidc.ActionLogin, map[string]string{"reason": reason})
	if aerr != nil || !ok {
		f.t.Fatalf("no %s event with reason %q (%v)", oidc.ActionLogin, reason, aerr)
	}
}

func (f *fixture) sessions() int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRowContext(f.t.Context(), `SELECT count(*) FROM sessions`).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// provisionOn turns on provisioning, restricted to the example.com domain as
// the test IdP's tokens carry it in hd.
func provisionOn(p *oidc.ProviderConfig) {
	p.Provision, p.RequiredClaim, p.RequiredClaimValues = true, "hd", []string{"example.com"}
}

func TestLoginLinkedUser(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	id := f.addUser("alice", "sub-alice")
	out, err := f.login(tokenSpec{sub: "sub-alice"})
	if err != nil || out.Token == "" || out.Session.User.ID != id || out.Session.User.InstanceAdmin {
		t.Fatalf("login = %+v, %v\nLOGS %s", out, err, f.logs.String())
	}
	if _, err := f.users.Authenticate(t.Context(), out.Token); err != nil {
		t.Fatalf("session does not authenticate: %v", err)
	}
	if ok, _ := f.audit.HasEvent(t.Context(), oidc.ActionLogin, map[string]string{"provider": "corp", "subject": "sub-alice"}); !ok {
		t.Fatal("no success event")
	}
}

func TestES256Token(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.addUser("alice", "sub-alice")
	if _, err := f.login(tokenSpec{sub: "sub-alice", signer: "ec"}); err != nil {
		t.Fatalf("ES256 login: %v", err)
	}
}

// TestHostileTokens: every token the IdP could be tricked or forged into
// issuing is refused as token_invalid and leaves no session.
func TestHostileTokens(t *testing.T) {
	t.Parallel()
	now := time.Now()
	cases := map[string]tokenSpec{
		"wrong iss":           {mut: func(c map[string]any) { c["iss"] = "https://evil.example.com" }},
		"wrong aud":           {mut: func(c map[string]any) { c["aud"] = "someone-else" }},
		"two aud wrong azp":   {mut: func(c map[string]any) { c["aud"] = []string{testClientID, "other"}; c["azp"] = "other" }},
		"two aud no azp":      {mut: func(c map[string]any) { c["aud"] = []string{testClientID, "other"} }},
		"azp other, one aud":  {mut: func(c map[string]any) { c["azp"] = "other" }},
		"wrong nonce":         {mut: func(c map[string]any) { c["nonce"] = "not-the-nonce" }},
		"no nonce":            {mut: func(c map[string]any) { delete(c, "nonce") }},
		"expired":             {mut: func(c map[string]any) { c["exp"] = now.Add(-time.Minute).Unix() }},
		"no exp":              {mut: func(c map[string]any) { delete(c, "exp") }},
		"future iat":          {mut: func(c map[string]any) { c["iat"] = now.Add(5 * time.Minute).Unix() }},
		"old iat":             {mut: func(c map[string]any) { c["iat"] = now.Add(-11 * time.Minute).Unix() }},
		"no iat":              {mut: func(c map[string]any) { delete(c, "iat") }},
		"future nbf":          {mut: func(c map[string]any) { c["nbf"] = now.Add(5 * time.Minute).Unix() }},
		"alg none":            {signer: "none"},
		"HS256 public key":    {signer: "hmac"},
		"RS256 header EC key": {signer: "rsa-header-ec-key"},
		"unknown kid":         {kid: "nope"},
		"no kid":              {kid: "-"},
		"foreign signing key": {signer: "wrong-rsa"},
		"tampered payload":    {tamper: true},
		"no sub":              {mut: func(c map[string]any) { delete(c, "sub") }},
		"overlong sub":        {mut: func(c map[string]any) { c["sub"] = strings.Repeat("a", 256) }},
		"oversized token":     {mut: func(c map[string]any) { c["pad"] = strings.Repeat("a", 20<<10) }},
		"empty id_token":      {raw: " "},
		"garbage id_token":    {raw: "a.b.c"},
		"unprintable subject": {mut: func(c map[string]any) { c["sub"] = "a\x00b" }},
	}
	for name, spec := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.addUser("alice", "sub-alice")
			if spec.sub == "" {
				spec.sub = "sub-alice" // a mut may replace or delete it
			}
			_, err := f.login(spec)
			f.wantRefusal(err, oidc.ReasonTokenInvalid)
			if f.sessions() != 0 {
				t.Fatal("a refused token left a session")
			}
		})
	}
}

func TestRequiredACRAndAMR(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(p *oidc.ProviderConfig) { p.RequiredACR, p.RequiredAMR = "mfa", "otp" })
	if u, _, err := f.svc.Start(t.Context(), "corp", ""); err != nil || !strings.Contains(u, "acr_values=mfa") {
		t.Fatalf("the level is not asked for: %v", err)
	}
	f.addUser("alice", "sub-alice")
	_, err := f.login(tokenSpec{sub: "sub-alice"})
	f.wantRefusal(err, oidc.ReasonTokenInvalid)
	_, err = f.login(tokenSpec{sub: "sub-alice", mut: func(c map[string]any) { c["acr"] = "mfa" }})
	f.wantRefusal(err, oidc.ReasonTokenInvalid) // amr missing
	if _, err := f.login(tokenSpec{sub: "sub-alice", mut: func(c map[string]any) { c["acr"] = "mfa"; c["amr"] = []string{"pwd", "otp"} }}); err != nil {
		t.Fatalf("login with MFA: %v", err)
	}
}

func TestKeyRotation(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.addUser("alice", "sub-alice")
	if _, err := f.login(tokenSpec{sub: "sub-alice"}); err != nil {
		t.Fatal(err)
	}
	f.idp.rotate("rsa2")
	// A new kid refreshes the key set, but at most once a minute.
	_, err := f.login(tokenSpec{sub: "sub-alice"})
	f.wantRefusal(err, oidc.ReasonTokenInvalid)
	f.clock.advance(61 * time.Second)
	if _, err := f.login(tokenSpec{sub: "sub-alice"}); err != nil {
		t.Fatalf("login after rotation: %v", err)
	}
}

func TestDiscoveryIsPinned(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*idp){
		"other issuer":   func(p *idp) { p.issuer = "https://evil.example.com" },
		"http endpoints": func(p *idp) { p.httpOnly = true },
		"oversized":      func(p *idp) { p.bigDisc = true },
		"redirect off host": func(p *idp) {
			p.redirect = "https://other.example.invalid/.well-known/openid-configuration"
		},
		"redirect to http": func(p *idp) { p.redirect = "http://127.0.0.1:1/x" },
	}
	for name, set := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.idp.set(set)
			_, _, err := f.svc.Start(t.Context(), "corp", "")
			if !oidc.IsUnavailable(err) {
				t.Fatalf("start = %v, want unavailable", err)
			}
		})
	}
}

func TestSlowDiscoveryEnds(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.idp.set(func(p *idp) { p.hang = true })
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if _, _, err := f.svc.Start(ctx, "corp", ""); !oidc.IsUnavailable(err) {
		t.Fatalf("start = %v, want unavailable", err)
	}
}

// TestDiscoveryFailureRemembered: a failed discovery is answered from memory
// for a short time, so that sign-ins do not each ask an unreachable provider,
// and is fetched again after it.
func TestDiscoveryFailureRemembered(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var good string
	f.idp.set(func(p *idp) { good, p.issuer = p.issuer, "https://evil.example.com" })
	start := func() error {
		_, _, err := f.svc.Start(t.Context(), "corp", "")
		return err
	}
	for range 3 {
		if err := start(); !oidc.IsUnavailable(err) {
			t.Fatalf("start = %v, want unavailable", err)
		}
	}
	f.idp.set(func(p *idp) { p.issuer = good })
	f.clock.advance(9 * time.Second)
	if err := start(); !oidc.IsUnavailable(err) || f.idp.discHits.Load() != 1 {
		t.Fatalf("within the window: %v, %d fetches", err, f.idp.discHits.Load())
	}
	f.clock.advance(2 * time.Second)
	if err := start(); err != nil || f.idp.discHits.Load() != 2 {
		t.Fatalf("after the window: %v, %d fetches", err, f.idp.discHits.Load())
	}
}

// TestDiscoveryWaiterLeaves: a sign-in waiting for another's discovery fetch
// gives up with its own context, and a fetch whose caller gave up is not
// remembered as the provider's failure.
func TestDiscoveryWaiterLeaves(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.idp.set(func(p *idp) { p.hang = true })
	first, cancelFirst := context.WithCancel(t.Context())
	defer cancelFirst()
	done := make(chan error, 1)
	go func() {
		_, _, err := f.svc.Start(first, "corp", "")
		done <- err
	}()
	for f.idp.discHits.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	// The first fetch ends only with its caller or the 10 s client bound, so
	// returning while it still runs shows the wait ended with ctx.
	if _, _, err := f.svc.Start(ctx, "corp", ""); !oidc.IsUnavailable(err) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter = %v", err)
	}
	select {
	case err := <-done:
		t.Fatalf("the first fetch ended early: %v", err)
	default:
	}
	if n := f.idp.discHits.Load(); n != 1 {
		t.Fatalf("%d fetches while one was running, want 1", n)
	}
	cancelFirst()
	if err := <-done; !oidc.IsUnavailable(err) {
		t.Fatalf("first = %v, want unavailable", err)
	}
	f.idp.set(func(p *idp) { p.hang = false })
	if _, _, err := f.svc.Start(t.Context(), "corp", ""); err != nil {
		t.Fatalf("after a caller gave up: %v", err)
	}
}

// TestCallbackThrottledEvent: the event names a configured provider only, and
// carries the constant reason and the suppressed count.
func TestCallbackThrottledEvent(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.svc.CallbackThrottled(t.Context(), "corp", "192.0.2.1", 0)
	f.svc.CallbackThrottled(t.Context(), "<script>", "192.0.2.1", 3)
	rows, err := f.db.QueryContext(t.Context(), `SELECT target || ' ' || result || ' ' || details FROM audit_events WHERE action = ? ORDER BY seq`, oidc.ActionLogin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var evs []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			t.Fatal(err)
		}
		evs = append(evs, e)
	}
	if len(evs) != 2 {
		t.Fatalf("events %q", evs)
	}
	for i, want := range [][]string{
		{"oidc:corp failure ", `"reason":"throttled"`},
		{"oidc:unknown failure ", `"reason":"throttled"`, `"suppressed":3`},
	} {
		for _, part := range want {
			if !strings.Contains(evs[i], part) {
				t.Errorf("event %d = %s, want %s", i, evs[i], part)
			}
		}
		if strings.Contains(evs[i], "script") {
			t.Errorf("event %d names the client's text: %s", i, evs[i])
		}
	}
}

func TestTokenEndpointRedirectRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.addUser("alice", "sub-alice")
	u, state, handle := f.begin()
	code := f.idp.issue(u, tokenSpec{sub: "sub-alice"})
	f.idp.set(func(p *idp) { p.redirect = "https://other.example.invalid/token" })
	_, err := f.svc.Callback(t.Context(), "corp", handle, state, code, "", "192.0.2.1")
	f.wantRefusal(err, oidc.ReasonIDPError)
}

func TestWrongClientSecret(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(p *oidc.ProviderConfig) { p.ClientSecret = "wrong-secret" })
	f.addUser("alice", "sub-alice")
	_, err := f.login(tokenSpec{sub: "sub-alice"})
	f.wantRefusal(err, oidc.ReasonIDPError)
	if strings.Contains(f.logs.String(), "SECRET-ECHO") || strings.Contains(err.Error(), "SECRET-ECHO") {
		t.Fatal("the provider's error text was echoed")
	}
}

func TestStateBinding(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.addUser("alice", "sub-alice")

	// Replay: the attempt is consumed by its first use.
	u, state, handle := f.begin()
	code := f.idp.issue(u, tokenSpec{sub: "sub-alice"})
	if _, err := f.svc.Callback(t.Context(), "corp", handle, state, code, "", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	_, err := f.svc.Callback(t.Context(), "corp", handle, state, code, "", "192.0.2.1")
	f.wantRefusal(err, oidc.ReasonStateMismatch)

	// Swap between two browsers: A's handle with B's state and code.
	_, _, handleA := f.begin()
	uB, stateB, handleB := f.begin()
	codeB := f.idp.issue(uB, tokenSpec{sub: "sub-alice"})
	_, err = f.svc.Callback(t.Context(), "corp", handleA, stateB, codeB, "", "192.0.2.1")
	f.wantRefusal(err, oidc.ReasonStateMismatch)
	// A's attempt was consumed by the failure; B's is untouched.
	if _, err := f.svc.Callback(t.Context(), "corp", handleB, stateB, codeB, "", "192.0.2.1"); err != nil {
		t.Fatalf("B's own sign-in: %v", err)
	}

	// No cookie, an unknown one, and an oversized one.
	for _, h := range []string{"", "unknown", strings.Repeat("a", 500)} {
		_, err = f.svc.Callback(t.Context(), "corp", h, "s", "c", "", "192.0.2.1")
		f.wantRefusal(err, oidc.ReasonStateMismatch)
	}
	// A wrong provider in the path.
	_, state2, handle2 := f.begin()
	_, err = f.svc.Callback(t.Context(), "other", handle2, state2, "c", "", "192.0.2.1")
	f.wantRefusal(err, oidc.ReasonStateMismatch)
	// An empty state never matches.
	_, _, handle3 := f.begin()
	_, err = f.svc.Callback(t.Context(), "corp", handle3, "", "c", "", "192.0.2.1")
	f.wantRefusal(err, oidc.ReasonStateMismatch)
}

func TestAttemptExpires(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.addUser("alice", "sub-alice")
	u, state, handle := f.begin()
	code := f.idp.issue(u, tokenSpec{sub: "sub-alice"})
	f.clock.advance(11 * time.Minute)
	_, err := f.svc.Callback(t.Context(), "corp", handle, state, code, "", "192.0.2.1")
	f.wantRefusal(err, oidc.ReasonExpired)
}

func TestIdPErrorNotEchoed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, state, handle := f.begin()
	_, err := f.svc.Callback(t.Context(), "corp", handle, state, "", `<script>alert(1)</script>`, "192.0.2.1")
	f.wantRefusal(err, oidc.ReasonIDPError)
	if strings.Contains(err.Error(), "script") || strings.Contains(f.logs.String(), "script") {
		t.Fatal("the error parameter was echoed")
	}
}

// TestAttemptBounds: at the bounds the oldest login attempts give way to new
// ones instead of the store refusing (review M1), and a login attempt lives
// five minutes.
func TestAttemptBounds(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.addUser("alice", "sub-alice")
	u0, state0, handle0 := f.begin()
	code0 := f.idp.issue(u0, tokenSpec{sub: "sub-alice"})
	for range 4999 {
		f.clock.advance(time.Second)
		if _, _, err := f.svc.Start(t.Context(), "corp", ""); err != nil {
			t.Fatal(err)
		}
	}
	// The 251st evicts the oldest, which is the first.
	f.clock.advance(time.Second)
	u, state, handle := f.begin()
	if _, err := f.svc.Callback(t.Context(), "corp", handle0, state0, code0, "", "192.0.2.1"); err == nil {
		t.Fatal("the evicted attempt still completes")
	}
	// The newest is intact.
	code := f.idp.issue(u, tokenSpec{sub: "sub-alice"})
	if _, err := f.svc.Callback(t.Context(), "corp", handle, state, code, "", "192.0.2.1"); err != nil {
		t.Fatalf("newest attempt after eviction: %v", err)
	}
	if _, _, err := f.svc.Start(t.Context(), "nope", ""); !errors.Is(err, oidc.ErrUnknownProvider) {
		t.Fatalf("unknown provider = %v", err)
	}
}

func TestLoginAttemptTTL(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.addUser("alice", "sub-alice")
	u, state, handle := f.begin()
	code := f.idp.issue(u, tokenSpec{sub: "sub-alice"})
	f.clock.advance(5*time.Minute + time.Second)
	_, err := f.svc.Callback(t.Context(), "corp", handle, state, code, "", "192.0.2.1")
	f.wantRefusal(err, oidc.ReasonExpired)
}

// TestLinkAttemptsNotEvicted: a flood of starts evicts only login attempts;
// link attempts, begun by signed-in users, stay, and a user holds one.
func TestLinkAttemptsNotEvicted(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	firstURL, firstHandle, err := f.svc.StartLink(t.Context(), "corp", "u0", "s", []byte("right"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < 5000; i++ {
		if _, _, err := f.svc.StartLink(t.Context(), "corp", "u"+strconv.Itoa(i), "s", []byte("right")); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := f.svc.Start(t.Context(), "corp", ""); !errors.Is(err, oidc.ErrBusy) {
		t.Fatalf("login start with every slot a link = %v, want ErrBusy", err)
	}
	// The same user starting again replaces their attempt and is not refused.
	if _, _, err := f.svc.StartLink(t.Context(), "corp", "u0", "s", []byte("right")); err != nil {
		t.Fatalf("second link start by the same user: %v", err)
	}
	pu, _ := url.Parse(firstURL)
	_, err = f.svc.Callback(t.Context(), "corp", firstHandle, pu.Query().Get("state"), "c", "", "192.0.2.1")
	f.wantRefusal(err, oidc.ReasonStateMismatch)
}

// TestRefusalConsumed: only a refusal that used up the attempt says so, so
// that the cookie of a sign-in in progress survives a forged callback (L1).
func TestRefusalConsumed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, state, handle := f.begin()
	_, err := f.svc.Callback(t.Context(), "corp", handle, "forged", "c", "", "192.0.2.9")
	var r *oidc.Refusal
	if !errors.As(err, &r) || r.Reason != oidc.ReasonStateMismatch || r.Consumed {
		t.Fatalf("forged state = %v, consumed %v", err, r != nil && r.Consumed)
	}
	_, err = f.svc.Callback(t.Context(), "corp", "unknown-handle", state, "c", "", "192.0.2.9")
	if !errors.As(err, &r) || !r.Consumed { // stale: nothing in progress to protect
		t.Fatalf("unknown handle = %v", err)
	}
	// The right state with an IdP error uses the attempt up.
	_, err = f.svc.Callback(t.Context(), "corp", handle, state, "", "access_denied", "192.0.2.1")
	if !errors.As(err, &r) || r.Reason != oidc.ReasonIDPError || !r.Consumed {
		t.Fatalf("idp error = %v", err)
	}
	// An expired attempt is dropped, so it is consumed too.
	_, state2, handle2 := f.begin()
	f.clock.advance(11 * time.Minute)
	_, err = f.svc.Callback(t.Context(), "corp", handle2, state2, "c", "", "192.0.2.1")
	if !errors.As(err, &r) || r.Reason != oidc.ReasonExpired || !r.Consumed {
		t.Fatalf("expired = %v", err)
	}
}

func TestRequiredClaim(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(p *oidc.ProviderConfig) {
		p.RequiredClaim, p.RequiredClaimValues = "groups", []string{"lumarack", "ops"}
	})
	f.addUser("alice", "sub-alice")
	bad := map[string]func(map[string]any){
		"missing":       func(map[string]any) {},
		"wrong string":  func(c map[string]any) { c["groups"] = "other" },
		"wrong array":   func(c map[string]any) { c["groups"] = []string{"a", "b"} },
		"wrong type":    func(c map[string]any) { c["groups"] = 7 },
		"empty array":   func(c map[string]any) { c["groups"] = []string{} },
		"nested object": func(c map[string]any) { c["groups"] = map[string]any{"ops": true} },
	}
	for name, mut := range bad {
		_, err := f.login(tokenSpec{sub: "sub-alice", mut: mut})
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, v := range map[string]any{"string": "ops", "array": []string{"x", "lumarack"}} {
		if _, err := f.login(tokenSpec{sub: "sub-alice", mut: func(c map[string]any) { c["groups"] = v }}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Every sign-in applies the groups its token names, and only those (R0.13).
func TestGroupsClaim(t *testing.T) {
	t.Parallel()
	for _, claim := range []string{"groups", ""} {
		f := newFixture(t, func(p *oidc.ProviderConfig) { p.GroupsClaim = claim })
		id := f.addUser("alice", "sub-alice")
		if _, err := f.db.ExecContext(t.Context(), `INSERT INTO workspaces (id, name) VALUES ('w', 'w')`); err != nil {
			t.Fatal(err)
		}
		authz := rbac.New(f.db.DB, f.audit)
		if _, err := authz.CreateMapping(t.Context(), "admin", rbac.Mapping{Provider: "corp", Issuer: f.idp.srv.URL, GroupKey: "/ops", GroupName: "/ops",
			WorkspaceID: "w", Role: rbac.RoleOperator}); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			value any
			want  bool
		}{
			{[]any{"/staff", "/ops"}, true}, {"/ops", true}, {[]any{"/ops/linux", 7}, false}, {[]any{"/ops"}, true}, {nil, false},
			{map[string]any{"/ops": true}, false},
		} {
			_, err := f.login(tokenSpec{sub: "sub-alice", mut: func(c map[string]any) {
				if tc.value != nil {
					c["groups"] = tc.value
				}
			}})
			if err != nil {
				t.Fatal(err)
			}
			if got := authz.Authorize(t.Context(), id, rbac.PermConnect, "w") == nil; got != (tc.want && claim != "") {
				t.Errorf("claim %q = %v gives %t", claim, tc.value, got)
			}
		}
	}
}

// TestProvisionNeedsRestriction: provisioning without a claim restriction
// would let anyone with an account at the provider create a user (review M2).
func TestProvisionNeedsRestriction(t *testing.T) {
	t.Parallel()
	ok := oidc.ProviderConfig{ID: "corp", Name: "Corp", Issuer: "https://idp.example.com", ClientID: "c", ClientSecret: "s"}
	with := func(mod func(*oidc.ProviderConfig)) oidc.Config {
		p := ok
		mod(&p)
		return oidc.Config{RedirectBase: "https://lumarack.example.com", Providers: []oidc.ProviderConfig{p}}
	}
	bad := map[string]oidc.Config{
		"provision alone":      with(func(p *oidc.ProviderConfig) { p.Provision = true }),
		"provision with ACR":   with(func(p *oidc.ProviderConfig) { p.Provision, p.RequiredACR, p.RequiredAMR = true, "mfa", "otp" }),
		"claim without values": with(func(p *oidc.ProviderConfig) { p.Provision, p.RequiredClaim = true, "hd" }),
		"values without claim": with(func(p *oidc.ProviderConfig) { p.RequiredClaimValues = []string{"x"} }),
		"empty value":          with(func(p *oidc.ProviderConfig) { p.RequiredClaim, p.RequiredClaimValues = "hd", []string{""} }),
		"protocol claim": with(func(p *oidc.ProviderConfig) {
			p.Provision, p.RequiredClaim, p.RequiredClaimValues = true, "aud", []string{"c"}
		}),
		"negative cap": with(func(p *oidc.ProviderConfig) { p.MaxProvisionsPerHour = -1 }),
	}
	for name, cfg := range bad {
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := with(func(p *oidc.ProviderConfig) {
		p.Provision, p.RequiredClaim, p.RequiredClaimValues = true, "hd", []string{"example.com"}
	})
	if err := good.Validate(); err != nil {
		t.Errorf("restricted provisioning refused: %v", err)
	}
}

// TestProvisionCap: a provider creates at most its limit of users an hour,
// and the window moves on (review M2).
func TestProvisionCap(t *testing.T) {
	t.Parallel()
	f := newFixture(t, provisionOn, func(p *oidc.ProviderConfig) { p.MaxProvisionsPerHour = 2 })
	for _, n := range []string{"u1", "u2"} {
		if _, err := f.login(tokenSpec{sub: "sub-" + n}); err != nil {
			t.Fatalf("provision %s: %v", n, err)
		}
	}
	_, err := f.login(tokenSpec{sub: "sub-u3"})
	f.wantRefusal(err, oidc.ReasonThrottled)
	var n int
	if err := f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM users`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("users = %d, %v", n, err)
	}
	// Signing in again as a provisioned user is not a provision.
	if _, err := f.login(tokenSpec{sub: "sub-u1"}); err != nil {
		t.Fatalf("existing user at the cap: %v", err)
	}
	f.clock.advance(61 * time.Minute)
	if _, err := f.login(tokenSpec{sub: "sub-u3"}); err != nil {
		t.Fatalf("provision after the window: %v", err)
	}
}

// TestProvisionRefusedOutsideClaim: a token outside the required claim never
// provisions.
func TestProvisionRefusedOutsideClaim(t *testing.T) {
	t.Parallel()
	f := newFixture(t, provisionOn)
	_, err := f.login(tokenSpec{sub: "sub-outsider", mut: func(c map[string]any) { c["hd"] = "evil.example.net" }})
	f.wantRefusal(err, oidc.ReasonTokenInvalid)
	_, err = f.login(tokenSpec{sub: "sub-outsider", mut: func(c map[string]any) { delete(c, "hd") }})
	f.wantRefusal(err, oidc.ReasonTokenInvalid)
	var n int
	if err := f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM users`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("users = %d, %v", n, err)
	}
}

// TestKeySetSurvivesRediscovery: the hourly rediscovery keeps the cached keys,
// so it does not need a JWKS fetch that the one-minute gap may refuse (L2).
func TestKeySetSurvivesRediscovery(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.addUser("alice", "sub-alice")
	if _, err := f.login(tokenSpec{sub: "sub-alice"}); err != nil {
		t.Fatal(err)
	}
	f.clock.advance(59*time.Minute + 30*time.Second)
	f.idp.rotate("rsa2")
	if _, err := f.login(tokenSpec{sub: "sub-alice"}); err != nil { // refetches: a new kid
		t.Fatalf("login after rotation: %v", err)
	}
	f.clock.advance(40 * time.Second) // discovery is now stale, the JWKS fetch 40 s old
	if _, err := f.login(tokenSpec{sub: "sub-alice"}); err != nil {
		t.Fatalf("login after rediscovery: %v", err)
	}
}

// TestFailedKeyFetchDoesNotBlockRetry: a JWKS fetch that failed does not use
// up the minute of a good one (L2).
func TestFailedKeyFetchDoesNotBlockRetry(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.addUser("alice", "sub-alice")
	f.idp.mu.Lock()
	f.idp.jwksFail = true
	f.idp.mu.Unlock()
	_, err := f.login(tokenSpec{sub: "sub-alice"})
	f.wantRefusal(err, oidc.ReasonTokenInvalid)
	f.idp.mu.Lock()
	f.idp.jwksFail = false
	f.idp.mu.Unlock()
	f.clock.advance(6 * time.Second)
	if _, err := f.login(tokenSpec{sub: "sub-alice"}); err != nil {
		t.Fatalf("login after a failed fetch: %v", err)
	}
}

func TestUnknownIdentityAndEmailNeverMatch(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// A user whose username equals the token's email claim, and one that
	// has the token's preferred_username: neither is linked by a login.
	f.addUser("someone@example.com", "")
	f.addUser("carol", "")
	_, err := f.login(tokenSpec{sub: "sub-attacker", mut: func(c map[string]any) {
		c["email"], c["email_verified"], c["preferred_username"] = "someone@example.com", true, "carol"
	}})
	f.wantRefusal(err, oidc.ReasonUnknownIdentity)
	var linked int
	if err := f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM users WHERE external_subject IS NOT NULL`).Scan(&linked); err != nil || linked != 0 {
		t.Fatalf("linked users = %d, %v", linked, err)
	}
	if f.sessions() != 0 {
		t.Fatal("a session was started")
	}
}

func TestUnknownIdentityThrottled(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for range 5 {
		_, err := f.login(tokenSpec{sub: "sub-nobody"})
		f.wantRefusal(err, oidc.ReasonUnknownIdentity)
	}
	_, err := f.login(tokenSpec{sub: "sub-nobody"})
	f.wantRefusal(err, oidc.ReasonThrottled)
}

func TestIssuerChangedAndDisabled(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	id := f.addUser("alice", "sub-alice")
	if _, err := f.db.ExecContext(t.Context(), `UPDATE users SET external_issuer = 'https://old.example.com' WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	_, err := f.login(tokenSpec{sub: "sub-alice"})
	f.wantRefusal(err, oidc.ReasonIssuerChanged)

	f2 := newFixture(t)
	id2 := f2.addUser("bob", "sub-bob")
	if _, err := f2.db.ExecContext(t.Context(), `UPDATE users SET disabled = 1 WHERE id = ?`, id2); err != nil {
		t.Fatal(err)
	}
	_, err = f2.login(tokenSpec{sub: "sub-bob"})
	f2.wantRefusal(err, oidc.ReasonDisabled)
	if f.sessions() != 0 || f2.sessions() != 0 {
		t.Fatal("a refused login left a session")
	}
}

func TestProvisioning(t *testing.T) {
	t.Parallel()
	f := newFixture(t, provisionOn)
	out, err := f.login(tokenSpec{sub: "sub-new", mut: func(c map[string]any) { c["preferred_username"] = "newuser" }})
	if err != nil || out.Session.User.Username != "newuser" || out.Session.User.InstanceAdmin || out.Session.User.HasPassword {
		t.Fatalf("provisioned login = %+v, %v", out, err)
	}
	var memberships int
	if err := f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM memberships WHERE user_id = ?`, out.Session.User.ID).Scan(&memberships); err != nil || memberships != 0 {
		t.Fatalf("memberships = %d, %v", memberships, err)
	}
	if ok, _ := f.audit.HasEvent(t.Context(), auth.ActionUserProvision, map[string]string{"provider": "corp", "subject": "sub-new"}); !ok {
		t.Fatal("no user.provision event")
	}
	// The same identity signs in again as the same user.
	again, err := f.login(tokenSpec{sub: "sub-new"})
	if err != nil || again.Session.User.ID != out.Session.User.ID {
		t.Fatalf("second login = %+v, %v", again, err)
	}
}

func TestProvisioningCollision(t *testing.T) {
	t.Parallel()
	f := newFixture(t, provisionOn)
	f.addUser("alice", "")
	_, err := f.login(tokenSpec{sub: "sub-squatter", mut: func(c map[string]any) { c["preferred_username"] = "ALICE" }})
	f.wantRefusal(err, oidc.ReasonUsernameTaken)
	var linked int
	if err := f.db.QueryRowContext(t.Context(), `SELECT count(*) FROM users WHERE external_subject IS NOT NULL`).Scan(&linked); err != nil || linked != 0 {
		t.Fatalf("linked users = %d, %v", linked, err)
	}
	// A username claim that is missing or not a valid username provisions nobody.
	for _, name := range []any{nil, "bad name!", strings.Repeat("a", 65), 42} {
		_, err = f.login(tokenSpec{sub: "sub-x", mut: func(c map[string]any) { c["preferred_username"] = name }})
		f.wantRefusal(err, oidc.ReasonUnknownIdentity)
	}
}

func TestLinkMode(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	uid := f.addUser("alice", "")
	ctx := t.Context()

	if _, _, err := f.svc.StartLink(ctx, "corp", uid, sref("a"), []byte("wrong")); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	authURL, handle, err := f.svc.StartLink(ctx, "corp", uid, sref("a"), []byte("right"))
	if err != nil {
		t.Fatal(err)
	}
	pu, _ := url.Parse(authURL)
	if pu.Query().Get("prompt") != "login" || pu.Query().Get("max_age") != "0" {
		t.Fatalf("link URL lacks prompt=login and max_age=0: %s", authURL)
	}
	code := f.idp.issue(authURL, tokenSpec{sub: "sub-alice", mut: func(c map[string]any) { c["name"] = "Alice A."; c["auth_time"] = f.clock.now().Unix() }})
	out, err := f.svc.Callback(ctx, "corp", handle, pu.Query().Get("state"), code, "", "192.0.2.1")
	if err != nil || !out.Link || out.Token != "" {
		t.Fatalf("link callback = %+v, %v", out, err)
	}
	// The callback wrote nothing: no session, no link.
	var linked int
	_ = f.db.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE external_subject IS NOT NULL`).Scan(&linked)
	if linked != 0 || f.sessions() != 0 {
		t.Fatalf("callback wrote: linked=%d sessions=%d", linked, f.sessions())
	}
	// Only the session that began it sees and confirms it.
	if _, err := f.svc.PendingLink(handle, "session-b"); !errors.Is(err, oidc.ErrNoPendingLink) {
		t.Fatalf("pending for another session: %v", err)
	}
	p, err := f.svc.PendingLink(handle, sref("a"))
	if err != nil || p.Subject != "sub-alice" || p.Name != "Alice A." || p.ProviderName != "Corp SSO" {
		t.Fatalf("pending = %+v, %v", p, err)
	}
	if err := f.svc.ConfirmLink(ctx, handle, sref("a"), "u-someone-else"); !errors.Is(err, oidc.ErrNoPendingLink) {
		t.Fatalf("confirm for another user: %v", err)
	}
	// The session that began link mode, which the link requires.
	f.session(t, sref("a"), uid)
	// ... which consumed it; start again and confirm properly.
	authURL, handle, _ = f.svc.StartLink(ctx, "corp", uid, sref("a"), []byte("right"))
	pu, _ = url.Parse(authURL)
	code = f.idp.issue(authURL, tokenSpec{sub: "sub-alice", mut: authNow(f)})
	if _, err := f.svc.Callback(ctx, "corp", handle, pu.Query().Get("state"), code, "", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.ConfirmLink(ctx, handle, sref("a"), uid); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	if err := f.svc.ConfirmLink(ctx, handle, sref("a"), uid); !errors.Is(err, oidc.ErrNoPendingLink) {
		t.Fatalf("second confirm: %v", err)
	}
	if ok, _ := f.audit.HasEvent(ctx, auth.ActionUserLink, map[string]string{"subject": "sub-alice"}); !ok {
		t.Fatal("no user.link event")
	}
	if _, err := f.login(tokenSpec{sub: "sub-alice"}); err != nil {
		t.Fatalf("login after link: %v", err)
	}
}

func TestLinkRefusals(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.addUser("alice", "sub-alice")
	bob := f.addUser("bob", "")
	carol := f.addUser("carol", "sub-carol")
	ctx := t.Context()
	link := func(uid, sub string) error {
		f.session(t, sref(uid), uid)
		authURL, handle, err := f.svc.StartLink(ctx, "corp", uid, sref(uid), []byte("right"))
		if err != nil {
			t.Fatal(err)
		}
		pu, _ := url.Parse(authURL)
		code := f.idp.issue(authURL, tokenSpec{sub: sub, mut: authNow(f)})
		if _, err := f.svc.Callback(ctx, "corp", handle, pu.Query().Get("state"), code, "", "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
		return f.svc.ConfirmLink(ctx, handle, sref(uid), uid)
	}
	if err := link(bob, "sub-alice"); !errors.Is(err, auth.ErrIdentityTaken) {
		t.Fatalf("identity linked elsewhere: %v", err)
	}
	if err := link(carol, "sub-other"); !errors.Is(err, auth.ErrAlreadyLinked) {
		t.Fatalf("already linked: %v", err)
	}
}

// TestOIDCNoSecretsLogged: no code, token, state, nonce or secret reaches
// the log or an audit event, on success or failure.
func TestOIDCNoSecretsLogged(t *testing.T) {
	t.Parallel()
	f := newFixture(t, provisionOn)
	f.addUser("alice", "sub-alice")
	u, state, handle := f.begin()
	pu, _ := url.Parse(u)
	nonce := pu.Query().Get("nonce")
	code := f.idp.issue(u, tokenSpec{sub: "sub-alice"})
	f.idp.mu.Lock()
	idToken := f.idp.codes[code].token
	f.idp.mu.Unlock()
	out, err := f.svc.Callback(t.Context(), "corp", handle, state, code, "", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.login(tokenSpec{sub: "sub-x", signer: "none"})
	_, _ = f.login(tokenSpec{sub: "sub-y"})
	f.svc2fail(t)

	var records []audit.Record
	records, err = f.audit.Records(t.Context(), 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	all.WriteString(f.logs.String())
	for _, r := range records {
		all.WriteString(r.Details + r.Target + r.Action + r.Result)
	}
	for _, secret := range []string{code, idToken, state, nonce, testClientSecret, out.Token, handle, "ACCESS-TOKEN-VALUE", "REFRESH-TOKEN-VALUE", "SECRET-ECHO"} {
		if secret != "" && strings.Contains(all.String(), secret) {
			t.Fatalf("a secret reached the logs or the audit log: %.12s...", secret)
		}
	}
}

// svc2fail provokes the failure paths whose logging matters.
func (f *fixture) svc2fail(t *testing.T) {
	t.Helper()
	f.idp.set(func(p *idp) { p.tokenErr = true })
	_, _ = f.login(tokenSpec{sub: "sub-alice"})
	f.idp.set(func(p *idp) { p.tokenErr = false; p.issuer = "https://evil.example.com" })
	f.clock.advance(2 * time.Hour) // discovery expires and is fetched again
	_, _, _ = f.svc.Start(t.Context(), "corp", "")
}

func TestConfigValidate(t *testing.T) {
	t.Parallel()
	ok := oidc.ProviderConfig{ID: "corp", Name: "Corp", Issuer: "https://idp.example.com/realms/x", ClientID: "c", ClientSecret: "s"}
	with := func(mod func(*oidc.ProviderConfig)) oidc.Config {
		p := ok
		mod(&p)
		return oidc.Config{RedirectBase: "https://lumarack.example.com", Providers: []oidc.ProviderConfig{p}}
	}
	five := oidc.Config{RedirectBase: "https://lumarack.example.com"}
	for i := range 5 {
		p := ok
		p.ID = string(rune('a' + i))
		five.Providers = append(five.Providers, p)
	}
	bad := map[string]oidc.Config{
		"http issuer":          with(func(p *oidc.ProviderConfig) { p.Issuer = "http://idp.example.com" }),
		"issuer with query":    with(func(p *oidc.ProviderConfig) { p.Issuer = "https://idp.example.com/?a=b" }),
		"issuer with userinfo": with(func(p *oidc.ProviderConfig) { p.Issuer = "https://u:p@idp.example.com" }),
		"bad id":               with(func(p *oidc.ProviderConfig) { p.ID = "Corp_1" }),
		"no secret":            with(func(p *oidc.ProviderConfig) { p.ClientSecret = "" }),
		"no client id":         with(func(p *oidc.ProviderConfig) { p.ClientID = "" }),
		"bad scope":            with(func(p *oidc.ProviderConfig) { p.Scopes = []string{"a b"} }),
		"five providers":       five,
		"no providers":         {RedirectBase: "https://lumarack.example.com"},
		"http redirect base":   {RedirectBase: "http://lumarack.example.com", Providers: []oidc.ProviderConfig{ok}},
		"redirect with path":   {RedirectBase: "https://lumarack.example.com/x", Providers: []oidc.ProviderConfig{ok}},
		"duplicate ids":        {RedirectBase: "https://lumarack.example.com", Providers: []oidc.ProviderConfig{ok, ok}},
	}
	for name, cfg := range bad {
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := with(func(*oidc.ProviderConfig) {}).Validate(); err != nil {
		t.Errorf("valid config refused: %v", err)
	}
}

func authNow(f *fixture) func(map[string]any) {
	return func(c map[string]any) { c["auth_time"] = f.clock.now().Unix() }
}

// TestLinkModeNeedsFreshAuthTime: link mode refuses a token that does not
// prove the user authenticated at the provider after the attempt began, as
// when the provider ignored prompt=login and max_age=0 (review M1).
func TestLinkModeNeedsFreshAuthTime(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	uid := f.addUser("alice", "")
	for _, mut := range []func(map[string]any){
		nil,
		func(c map[string]any) { c["auth_time"] = f.clock.now().Add(-time.Hour).Unix() },
	} {
		authURL, handle, err := f.svc.StartLink(t.Context(), "corp", uid, "s", []byte("right"))
		if err != nil {
			t.Fatal(err)
		}
		pu, _ := url.Parse(authURL)
		code := f.idp.issue(authURL, tokenSpec{sub: "sub-x", mut: mut})
		_, err = f.svc.Callback(t.Context(), "corp", handle, pu.Query().Get("state"), code, "", "192.0.2.1")
		f.wantRefusal(err, oidc.ReasonTokenInvalid)
	}
}

// TestConfirm: the session's user proves who they are at the provider, with
// a fresh sign-in of the linked account and no other.
func TestConfirm(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	uid := f.addUser("alice", "sub-alice")
	f.addUser("bob", "sub-bob")
	confirm := func(sub string, mut func(map[string]any)) (oidc.Outcome, error) {
		t.Helper()
		authURL, handle, err := f.svc.StartConfirm(t.Context(), "corp", uid, "ref-a", "backup")
		if err != nil {
			t.Fatal(err)
		}
		pu, _ := url.Parse(authURL)
		if q := pu.Query(); q.Get("prompt") != "login" || q.Get("max_age") != "0" {
			t.Fatalf("the provider is not asked for a fresh sign-in: %s", authURL)
		}
		code := f.idp.issue(authURL, tokenSpec{sub: sub, mut: mut})
		return f.svc.Callback(t.Context(), "corp", handle, pu.Query().Get("state"), code, "", "192.0.2.1")
	}
	_, err := confirm("sub-alice", nil)
	f.wantRefusal(err, oidc.ReasonTokenInvalid)
	_, err = confirm("sub-bob", authNow(f))
	f.wantRefusal(err, oidc.ReasonOtherAccount)
	out, err := confirm("sub-alice", authNow(f))
	if err != nil || out.ConfirmedSession != "ref-a" || out.ConfirmedFor != "backup" || out.Token != "" || out.Link {
		t.Fatalf("confirm: %+v, %v", out, err)
	}
	if ok, _ := f.audit.HasEvent(t.Context(), oidc.ActionConfirm, map[string]string{"subject": "sub-alice"}); !ok {
		t.Error("no event")
	}
}

// TestCrossSiteCallbackCannotCancel: a callback with the cookie but the
// wrong state leaves the attempt in place (review L2).
func TestCrossSiteCallbackCannotCancel(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.addUser("alice", "sub-alice")
	u, state, handle := f.begin()
	code := f.idp.issue(u, tokenSpec{sub: "sub-alice"})
	_, err := f.svc.Callback(t.Context(), "corp", handle, "forged", "x", "", "192.0.2.9")
	f.wantRefusal(err, oidc.ReasonStateMismatch)
	if _, err := f.svc.Callback(t.Context(), "corp", handle, state, code, "", "192.0.2.1"); err != nil {
		t.Fatalf("the victim's sign-in was cancelled: %v", err)
	}
}

// TestHeldSessionReference: a login attempt keeps the reference given at the
// start and returns it in the outcome; a failed sign-in returns none.
func TestHeldSessionReference(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.addUser("alice", "sub-alice")
	ref := strings.Repeat("ab", 32)
	u, h, err := f.svc.Start(t.Context(), "corp", ref)
	if err != nil {
		t.Fatal(err)
	}
	pu, _ := url.Parse(u)
	code := f.idp.issue(u, tokenSpec{sub: "sub-alice"})
	out, err := f.svc.Callback(t.Context(), "corp", h, pu.Query().Get("state"), code, "", "192.0.2.1")
	if err != nil || out.HeldSession != ref {
		t.Fatalf("held = %q, err = %v", out.HeldSession, err)
	}
	if strings.Contains(f.logs.String(), ref) {
		t.Fatal("the reference was logged")
	}
	// No held session: none returned.
	if out, err := f.login(tokenSpec{sub: "sub-alice"}); err != nil || out.HeldSession != "" {
		t.Fatalf("held = %q, err = %v", out.HeldSession, err)
	}
	// A refusal returns no outcome.
	u, h, _ = f.svc.Start(t.Context(), "corp", ref)
	pu, _ = url.Parse(u)
	code = f.idp.issue(u, tokenSpec{sub: "sub-unknown"})
	if out, err := f.svc.Callback(t.Context(), "corp", h, pu.Query().Get("state"), code, "", "192.0.2.1"); err == nil || out.HeldSession != "" {
		t.Fatalf("refused: held = %q, err = %v", out.HeldSession, err)
	}
}

// session stores a session of userID under the reference ref.
func (f *fixture) session(t *testing.T, ref, userID string) {
	t.Helper()
	if _, err := f.db.ExecContext(t.Context(), `INSERT INTO sessions (id, user_id, created_at, last_seen, expires_at)
		VALUES (?, ?, 't', 't', 't')`, ref, userID); err != nil {
		t.Fatal(err)
	}
}

// sref is a session reference: 64 characters, as a token hash is.
func sref(name string) string { return fmt.Sprintf("%064s", name) }
