package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Auth event actions and results.
const (
	ActionLogin = "login"
	ActionSetup = "setup"

	ResultSuccess   = "success"
	ResultFailure   = "failure"
	ResultThrottled = "throttled"
	ResultLocked    = "locked"
	// ResultLockout marks the failure that started a lockout.
	ResultLockout = "lockout_started"
	// ResultBusy: refused because every password hashing slot was taken.
	ResultBusy = "busy"
	// ResultError: the attempt failed on the server side.
	ResultError = "error"
)

// AuthEvent describes one login or setup attempt. It never carries a
// password, token or the submitted username, only a keyed hash of it.
type AuthEvent struct {
	Action string
	Result string
	// IP is the client's throttling key: an IPv4 address or an IPv6 /64.
	IP string
	// UserHash identifies the submitted username within this server run
	// without revealing it.
	UserHash string
	// UserID is set on success.
	UserID string
	// Suppressed counts identical refusals (throttled, locked, busy) for
	// the same client and username that were not reported since the last
	// one that was.
	Suppressed int
}

// AuthEvents receives login and setup attempts.
type AuthEvents interface {
	AuthEvent(ctx context.Context, e AuthEvent)
}

// slogAuthEvents writes auth events to the server log.
//
// TODO(T1.4): write audit events.
type slogAuthEvents struct{ logger *slog.Logger }

func (s slogAuthEvents) AuthEvent(ctx context.Context, e AuthEvent) {
	level := slog.LevelWarn
	if e.Result == ResultSuccess {
		level = slog.LevelInfo
	}
	attrs := []slog.Attr{
		slog.String("action", e.Action),
		slog.String("result", e.Result),
		slog.String("ip", e.IP),
		slog.String("user_hash", e.UserHash),
	}
	if e.UserID != "" {
		attrs = append(attrs, slog.String("user_id", e.UserID))
	}
	if e.Suppressed > 0 {
		attrs = append(attrs, slog.Int("suppressed", e.Suppressed))
	}
	s.logger.LogAttrs(ctx, level, "auth event", attrs...)
}

// userHasher turns a submitted username into a fixed-size key for
// throttling and events. It is an HMAC with a random per-process key, so a
// logged hash cannot be reversed with a dictionary, which matters when a
// user types a password into the username field.
type userHasher struct{ key []byte }

func newUserHasher() userHasher {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return userHasher{key: key}
}

// hash is case-insensitive, as usernames are.
func (u userHasher) hash(username string) string {
	m := hmac.New(sha256.New, u.key)
	_, _ = m.Write([]byte(strings.ToLower(username)))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// refusalGate lets through at most one refusal event per key and window,
// counting the rest, so cheap refused requests cannot flood the log (and,
// from T1.4, the audit log). Failures, successes and lockout starts are
// never gated.
type refusalGate struct {
	window time.Duration
	max    int
	now    func() time.Time

	mu      sync.Mutex
	entries map[string]*gateEntry
}

type gateEntry struct {
	start      time.Time
	suppressed int
}

// overflowKey is shared by all keys once the gate is full, so a flood of
// fresh keys still yields at most one event per window.
const overflowKey = "\x00overflow"

func newRefusalGate(window time.Duration, maxKeys int, now func() time.Time) *refusalGate {
	return &refusalGate{window: window, max: maxKeys, now: now, entries: map[string]*gateEntry{}}
}

// pass reports whether an event for key should be emitted, and how many
// were suppressed before it.
func (g *refusalGate) pass(key string) (bool, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	e, ok := g.entries[key]
	if !ok {
		if len(g.entries) >= g.max {
			for k, old := range g.entries {
				if !now.Before(old.start.Add(g.window)) {
					delete(g.entries, k)
				}
			}
		}
		if len(g.entries) >= g.max-1 { // keep a slot for the overflow key
			key = overflowKey
			e, ok = g.entries[key]
		}
		if !ok {
			g.entries[key] = &gateEntry{start: now}
			return true, 0
		}
	}
	if now.Before(e.start.Add(g.window)) {
		e.suppressed++
		return false, 0
	}
	n := e.suppressed
	e.start, e.suppressed = now, 0
	return true, n
}
