package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault"
)

const vaultPass = "correct vault passphrase"

// fakeVault stands in for the vault service.
type fakeVault struct {
	mu       sync.Mutex
	state    vault.State
	noSlot   bool
	err      error // returned by UnsealWithPassphrase when set
	unseals  int   // KDF runs
	discards int
}

func (f *fakeVault) Status(context.Context) (vault.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return vault.Status{State: f.state}, nil
}

func (f *fakeVault) PrepareUnseal(_ context.Context, p []byte) (PendingUnseal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.err != nil:
		return nil, f.err
	case f.state == vault.StateUninitialized:
		return nil, vault.ErrNotInitialized
	case f.state == vault.StateUnsealed:
		return nil, vault.ErrAlreadyUnsealed
	case f.noSlot:
		return nil, vault.ErrModeNotEnabled
	case len(p) > vault.MaxPassphraseLen:
		return nil, vault.ErrUnsealFailed // refused before the KDF, like the vault
	}
	f.unseals++
	if string(p) != vaultPass {
		return nil, vault.ErrUnsealFailed
	}
	return &fakePending{f: f}, nil
}

type fakePending struct{ f *fakeVault }

func (p *fakePending) Commit() error {
	p.f.mu.Lock()
	defer p.f.mu.Unlock()
	if p.f.state == vault.StateUnsealed {
		return vault.ErrAlreadyUnsealed
	}
	p.f.state = vault.StateUnsealed
	return nil
}

func (p *fakePending) Discard() {
	p.f.mu.Lock()
	defer p.f.mu.Unlock()
	p.f.discards++
}

func (f *fakeVault) seal() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = vault.StateSealed
}

func (f *fakeVault) get() (vault.State, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state, f.unseals, f.discards
}

type vaultHarness struct {
	harness
	vault       *fakeVault
	rec         *auditRecorder
	log         *bytes.Buffer
	admin, user string // session tokens
}

func newVaultHarness(t *testing.T, fa *fakeAuth) vaultHarness {
	t.Helper()
	admin, _ := fa.newSession("root", true)
	user, _ := fa.newSession("op", false)
	c := &testClock{t: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	fv := &fakeVault{state: vault.StateSealed}
	rec := &auditRecorder{}
	var log bytes.Buffer
	cfg := testConfig(fstest.MapFS{})
	cfg.Auth, cfg.Vault, cfg.Audit, cfg.Now = fa, fv, rec, c.now
	cfg.Logger = slog.New(slog.NewJSONHandler(&log, nil))
	cfg.RBAC = &fakeRBAC{grants: map[string]map[string]bool{"u-root": {"manage_vault": true}}}
	return vaultHarness{harness: harness{h: NewServer(cfg).Handler(), auth: fa, clock: c},
		vault: fv, rec: rec, log: &log, admin: admin, user: user}
}

// unseal posts a passphrase as the admin from IPv4 address 192.0.2.ip.
func (vh vaultHarness) unseal(t *testing.T, pass string, ip int) int {
	t.Helper()
	body := fmt.Sprintf(`{"passphrase":%q}`, pass)
	return vh.do(t, req{method: http.MethodPost, path: "/api/vault/unseal", body: body, cookie: vh.admin,
		remote: fmt.Sprintf("192.0.2.%d:1234", ip)}).Code
}

func TestVaultStatus(t *testing.T) {
	t.Parallel()
	vh := newVaultHarness(t, &fakeAuth{})
	if rec := vh.do(t, req{method: http.MethodGet, path: "/api/vault/status"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no session: %d", rec.Code)
	}
	for _, st := range []vault.State{vault.StateUninitialized, vault.StateSealed, vault.StateUnsealed} {
		vh.vault.mu.Lock()
		vh.vault.state = st
		vh.vault.mu.Unlock()
		rec := vh.do(t, req{method: http.MethodGet, path: "/api/vault/status", cookie: vh.user})
		want := `{"state":"` + st.String() + `"}`
		if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != want {
			t.Errorf("%s: %d %s, want %s", st, rec.Code, rec.Body, want)
		}
	}
}

func TestUnsealOutcomes(t *testing.T) {
	t.Parallel()
	vh := newVaultHarness(t, &fakeAuth{})

	nonAdmin := vh.do(t, req{method: http.MethodPost, path: "/api/vault/unseal", cookie: vh.user,
		body: `{"passphrase":"` + vaultPass + `"}`})
	if nonAdmin.Code != http.StatusForbidden {
		t.Fatalf("non-admin: %d", nonAdmin.Code)
	}
	if st, runs, _ := vh.vault.get(); st != vault.StateSealed || runs != 0 {
		t.Fatalf("non-admin reached the vault: %s, %d runs", st, runs)
	}
	if code := vh.unseal(t, "wrong passphrase!", 1); code != http.StatusBadRequest {
		t.Fatalf("wrong passphrase: %d", code)
	}
	if code := vh.unseal(t, vaultPass, 1); code != http.StatusNoContent {
		t.Fatalf("correct passphrase: %d", code)
	}
	if st, _, _ := vh.vault.get(); st != vault.StateUnsealed {
		t.Fatalf("state after unseal: %s", st)
	}
	if code := vh.unseal(t, vaultPass, 1); code != http.StatusConflict {
		t.Fatalf("already unsealed: %d", code)
	}

	want := []string{
		"access.denied denied route:POST /api/vault/unseal",
		"vault.unseal failure vault",
		"vault.unseal success vault",
		"vault.unseal conflict vault",
	}
	if got := vh.rec.summary(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if e := vh.rec.events[2]; e.UserID != "u-root" || e.Details["ip"] != "192.0.2.1" {
		t.Errorf("success event = %+v", e)
	}
	raw, err := json.Marshal(vh.rec.events)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{string(raw), vh.log.String()} {
		if strings.Contains(out, vaultPass) || strings.Contains(out, "wrong passphrase!") {
			t.Errorf("passphrase leaked: %s", out)
		}
	}
}

func TestUnsealConflicts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		setup func(*fakeVault)
		code  int
	}{
		{"not initialized", func(f *fakeVault) { f.state = vault.StateUninitialized }, http.StatusConflict},
		{"no passphrase slot", func(f *fakeVault) { f.noSlot = true }, http.StatusConflict},
		{"server error", func(f *fakeVault) { f.err = errors.New("disk on fire") }, http.StatusInternalServerError},
	} {
		vh := newVaultHarness(t, &fakeAuth{})
		tc.setup(vh.vault)
		// Attempts that do not fail are refunded, so many of them never
		// throttle the correct passphrase later.
		for range 12 {
			if code := vh.unseal(t, vaultPass, 1); code != tc.code {
				t.Fatalf("%s: %d, want %d", tc.name, code, tc.code)
			}
		}
		vh.vault.mu.Lock()
		vh.vault.state, vh.vault.noSlot, vh.vault.err = vault.StateSealed, false, nil
		vh.vault.mu.Unlock()
		if code := vh.unseal(t, vaultPass, 1); code != http.StatusNoContent {
			t.Errorf("%s: correct passphrase afterwards: %d", tc.name, code)
		}
	}
}

// Past the free failures, the next attempt from the client waits; the
// correct passphrase is refused during the delay and accepted after it.
func TestUnsealDelayPerIP(t *testing.T) {
	t.Parallel()
	vh := newVaultHarness(t, &fakeAuth{})
	for range unsealIPPolicy.free + 1 {
		if code := vh.unseal(t, "wrong passphrase!", 1); code != http.StatusBadRequest {
			t.Fatalf("failure: %d", code)
		}
	}
	rec := vh.do(t, req{method: http.MethodPost, path: "/api/vault/unseal", cookie: vh.admin,
		body: `{"passphrase":"` + vaultPass + `"}`, remote: "192.0.2.1:1"})
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("during the delay: %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if code := vh.unseal(t, vaultPass, 2); code != http.StatusNoContent {
		t.Fatalf("another client is not delayed: %d", code)
	}
	if !strings.Contains(strings.Join(vh.rec.summary(), "\n"), "vault.unseal throttled vault") {
		t.Errorf("no throttled event: %v", vh.rec.summary())
	}
}

// Server errors are refunded and gated: many of them add one row.
func TestUnsealErrorsAreGated(t *testing.T) {
	t.Parallel()
	vh := newVaultHarness(t, &fakeAuth{})
	vh.vault.err = errors.New("disk on fire")
	for range 20 {
		if code := vh.unseal(t, vaultPass, 1); code != http.StatusInternalServerError {
			t.Fatalf("error: %d", code)
		}
	}
	if got := vh.rec.summary(); len(got) != 1 || got[0] != "vault.unseal error vault" {
		t.Fatalf("events = %v", got)
	}
}

// A passphrase longer than the vault accepts is counted as a wrong one.
func TestUnsealOversizedPassphraseCounts(t *testing.T) {
	t.Parallel()
	vh := newVaultHarness(t, &fakeAuth{})
	long := strings.Repeat("a", vault.MaxPassphraseLen+1)
	for range unsealIPPolicy.lockAfter {
		if code := vh.unseal(t, long, 1); code != http.StatusBadRequest {
			t.Fatalf("oversized: %d", code)
		}
		vh.clock.advance(unsealIPPolicy.maxDelay)
	}
	if code := vh.unseal(t, vaultPass, 1); code != http.StatusTooManyRequests {
		t.Fatalf("after oversized failures: %d", code)
	}
}

// A refunded attempt running alongside the threshold attempt means the key
// is not yet locked, so no lockout_started row is written for it; the
// real lock writes exactly one.
func TestLockoutStartedOnlyWhenLocked(t *testing.T) {
	t.Parallel()
	vh := newVaultHarness(t, &fakeAuth{})
	vaultH := newVaultHandlers(vh.vault, vh.rec, discardLogger(), make(chan struct{}, 1), vh.clock.now)
	for range unsealIPPolicy.lockAfter - 2 {
		vaultH.byIP.take("ip")
		vh.clock.advance(unsealIPPolicy.maxDelay)
	}
	refunded := vaultH.byIP.take("ip") // e.g. a 409 still running
	vh.clock.advance(unsealIPPolicy.maxDelay)
	threshold := vaultH.byIP.take("ip")
	if !threshold.lockedNow {
		t.Fatal("setup: threshold attempt not lockedNow")
	}
	vaultH.byIP.refund(refunded)
	if vaultH.byIP.isLocked("ip") {
		t.Fatal("key locked although one attempt was refunded")
	}
	vh.clock.advance(unsealIPPolicy.maxDelay)
	if next := vaultH.byIP.take("ip"); !next.lockedNow || !vaultH.byIP.isLocked("ip") {
		t.Fatal("the real threshold attempt does not lock")
	}
}

func TestUnsealLockoutPerIP(t *testing.T) {
	t.Parallel()
	vh := newVaultHarness(t, &fakeAuth{})
	for i := range unsealIPPolicy.lockAfter {
		if code := vh.unseal(t, "wrong passphrase!", 1); code != http.StatusBadRequest {
			t.Fatalf("failure %d: %d", i+1, code)
		}
		vh.clock.advance(unsealIPPolicy.maxDelay)
	}
	// Locked: the correct passphrase is refused without running the KDF.
	_, runs, _ := vh.vault.get()
	rec := vh.do(t, req{method: http.MethodPost, path: "/api/vault/unseal", cookie: vh.admin,
		body: `{"passphrase":"` + vaultPass + `"}`, remote: "192.0.2.1:1"})
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("locked: %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if _, after, _ := vh.vault.get(); after != runs {
		t.Fatal("a locked attempt ran the KDF")
	}
	if !strings.Contains(strings.Join(vh.rec.summary(), "\n"), "vault.unseal lockout_started vault") {
		t.Errorf("no lockout_started event: %v", vh.rec.summary())
	}
	vh.clock.advance(unsealIPPolicy.lockFor)
	if code := vh.unseal(t, vaultPass, 1); code != http.StatusNoContent {
		t.Fatalf("after the lockout: %d", code)
	}
}

// Wrong passphrases from many addresses lock the one vault; a success in
// between does not clear the shared count.
func TestUnsealGlobalLockout(t *testing.T) {
	t.Parallel()
	vh := newVaultHarness(t, &fakeAuth{})
	wrong := func(n, firstIP int) {
		for i := range n {
			if code := vh.unseal(t, "wrong passphrase!", firstIP+i); code != http.StatusBadRequest {
				t.Fatalf("failure from 192.0.2.%d: %d", firstIP+i, code)
			}
			vh.clock.advance(unsealAllPolicy.maxDelay)
		}
	}
	wrong(unsealAllPolicy.lockAfter-1, 1)
	if code := vh.unseal(t, vaultPass, 100); code != http.StatusNoContent {
		t.Fatalf("correct passphrase before the threshold: %d", code)
	}
	vh.vault.seal() // as after a restart that kept the throttle state
	wrong(1, 50)
	if code := vh.unseal(t, vaultPass, 101); code != http.StatusTooManyRequests {
		t.Fatalf("correct passphrase from a fresh address while locked: %d", code)
	}
	vh.clock.advance(unsealAllPolicy.lockFor)
	if code := vh.unseal(t, vaultPass, 101); code != http.StatusNoContent {
		t.Fatalf("after the lockout: %d", code)
	}
}

// Success fails closed: if its audit event cannot be written, the unseal
// never takes effect and the client gets 500.
func TestUnauditedUnsealIsSealedAgain(t *testing.T) {
	t.Parallel()
	vh := newVaultHarness(t, &fakeAuth{})
	vh.rec.fail = errors.New("audit store down")
	if code := vh.unseal(t, vaultPass, 1); code != http.StatusInternalServerError {
		t.Fatalf("unaudited unseal: %d", code)
	}
	if st, _, discards := vh.vault.get(); st != vault.StateSealed || discards != 1 {
		t.Fatalf("state %s after %d discards, want sealed and 1", st, discards)
	}
}

// Refused attempts are gated: a flood against a locked vault adds one row
// per client, user and result each window.
func TestUnsealRefusalsAreBounded(t *testing.T) {
	t.Parallel()
	vh := newVaultHarness(t, &fakeAuth{})
	for range unsealIPPolicy.lockAfter {
		vh.unseal(t, "wrong passphrase!", 1)
		vh.clock.advance(unsealIPPolicy.maxDelay)
	}
	before := len(vh.rec.summary())
	for range 50 {
		if code := vh.unseal(t, "wrong passphrase!", 1); code != http.StatusTooManyRequests {
			t.Fatalf("flood: %d", code)
		}
	}
	if added := len(vh.rec.summary()) - before; added != 1 {
		t.Fatalf("flood added %d rows, want 1", added)
	}
	vh.clock.advance(refusalEventWindow)
	vh.unseal(t, "wrong passphrase!", 1)
	last := vh.rec.events[len(vh.rec.events)-1]
	if last.Result != ResultLocked || last.Details["suppressed"] != 49 {
		t.Fatalf("next refusal = %+v, want locked with 49 suppressed", last)
	}
}

// Unseal shares the in-flight cap with login and setup: when logins hold
// every slot, unseal answers 503 and the attempt is given back.
func TestUnsealSharesInFlightCap(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{hasUsers: true, password: "a long password", block: make(chan struct{})}
	vh := newVaultHarness(t, fa)
	var wg sync.WaitGroup
	for i := range maxInFlight {
		wg.Go(func() {
			body := fmt.Sprintf(`{"username":"user%d","password":"x"}`, i)
			vh.do(t, req{method: http.MethodPost, path: "/api/login", body: body, remote: fmt.Sprintf("198.51.100.%d:1", i+1)})
		})
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		fa.mu.Lock()
		n := fa.waiting
		fa.mu.Unlock()
		if n == maxInFlight || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	code := vh.unseal(t, vaultPass, 1)
	close(fa.block)
	wg.Wait()
	if code != http.StatusServiceUnavailable {
		t.Fatalf("unseal with every slot taken: %d", code)
	}
	if !strings.Contains(strings.Join(vh.rec.summary(), "\n"), "vault.unseal busy vault") {
		t.Errorf("no busy event: %v", vh.rec.summary())
	}
	if code := vh.unseal(t, vaultPass, 1); code != http.StatusNoContent {
		t.Fatalf("after the logins finished: %d", code)
	}
}

func TestUnsealBodyRedacts(t *testing.T) {
	t.Parallel()
	v := unsealBody{Passphrase: "secret-passphrase"}
	var out []string
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q"} {
		out = append(out, fmt.Sprintf(f, v))
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("req", "body", v)
	out = append(out, string(b), buf.String())
	for _, o := range out {
		if strings.Contains(o, "secret-") || !strings.Contains(o, "REDACTED") {
			t.Errorf("not redacted: %s", o)
		}
	}
}

// A wrong passphrase longer than the vault accepts is still a failure, and
// an oversized body is refused before the vault sees it.
func TestUnsealInputBounds(t *testing.T) {
	t.Parallel()
	vh := newVaultHarness(t, &fakeAuth{})
	big := strings.Repeat("a", maxBodyBytes)
	rec := vh.do(t, req{method: http.MethodPost, path: "/api/vault/unseal", cookie: vh.admin,
		body: `{"passphrase":"` + big + `"}`})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: %d", rec.Code)
	}
	rec = vh.do(t, req{method: http.MethodPost, path: "/api/vault/unseal", cookie: vh.admin,
		body: `{"passphrase":"x","extra":1}`})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", rec.Code)
	}
	if _, runs, _ := vh.vault.get(); runs != 0 {
		t.Fatalf("invalid requests reached the vault %d times", runs)
	}
}
