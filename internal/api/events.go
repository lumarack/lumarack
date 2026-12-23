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

	"github.com/lumarack/lumarack/internal/core/audit"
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
	// UserHash identifies the submitted username without revealing it.
	UserHash string
	// UserID is set on success.
	UserID string
	// Suppressed counts identical refusals (throttled, locked, busy) for
	// the same client and username that were not reported since the last
	// one that was.
	Suppressed int
	// Reason is a constant that says why, when the action has several.
	Reason string
}

// AuthEvents receives login and setup attempts. It returns an error when
// the event could not be recorded; callers fail closed on success paths.
type AuthEvents interface {
	AuthEvent(ctx context.Context, e AuthEvent) error
}

// AuditLog is what the HTTP layer needs from the audit log.
type AuditLog interface {
	Append(ctx context.Context, e audit.Event) error
}

// auditTimeout bounds one audit write made on behalf of a request.
const auditTimeout = 5 * time.Second

// detach keeps an audit write alive when the client disconnects, so that
// cancelling a request cannot suppress its audit event.
func detach(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
}

// auditAuthEvents writes each auth event to the audit log as "auth.<action>"
// and to the server log.
type auditAuthEvents struct {
	audit  AuditLog
	logger *slog.Logger
}

func (a auditAuthEvents) AuthEvent(ctx context.Context, e AuthEvent) error {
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
	details := map[string]any{"ip": e.IP, "user_hash": e.UserHash}
	target := "user_hash:" + e.UserHash
	if e.UserID != "" {
		attrs = append(attrs, slog.String("user_id", e.UserID))
		target = "user:" + e.UserID
	}
	if e.Suppressed > 0 {
		attrs = append(attrs, slog.Int("suppressed", e.Suppressed))
		details["suppressed"] = e.Suppressed
	}
	if e.Reason != "" {
		attrs = append(attrs, slog.String("reason", e.Reason))
		details["reason"] = e.Reason
	}
	a.logger.LogAttrs(ctx, level, "auth event", attrs...)

	ctx, cancel := detach(ctx)
	defer cancel()
	ev := audit.Event{UserID: e.UserID, Target: target, Action: "auth." + e.Action, Result: e.Result, Details: details}
	if err := a.audit.Append(ctx, ev); err != nil {
		a.logger.Error("writing audit event", "action", ev.Action, "result", ev.Result, "err", err)
		return err
	}
	return nil
}

// logOnlyAudit stands in for the audit log when the server is built without
// one (tests): events go to the server log only.
type logOnlyAudit struct{ logger *slog.Logger }

func (l logOnlyAudit) Append(ctx context.Context, e audit.Event) error {
	l.logger.InfoContext(ctx, "audit event (not persisted)", "action", e.Action, "result", e.Result,
		"user_id", e.UserID, "target", e.Target)
	return nil
}

// userHasher turns a submitted username into a fixed-size key for
// throttling and events. It is an HMAC with a secret key, so a
// logged hash cannot be reversed with a dictionary, which matters when a
// user types a password into the username field.
type userHasher struct{ key []byte }

// newUserHasher uses key, the per-install key from the audit log, so a
// username hashes the same across restarts. A nil key gets a random
// per-process one.
func newUserHasher(key []byte) userHasher {
	if key == nil {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	return userHasher{key: key}
}

// hash is case-insensitive, as usernames are.
func (u userHasher) hash(username string) string {
	m := hmac.New(sha256.New, u.key)
	_, _ = m.Write([]byte(strings.ToLower(username)))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// refusalGate lets through at most burst events per key and window,
// counting the rest, so cheap requests cannot flood the server log and the
// audit log. Refusals pass one per key; failures pass a few per key, and the
// failure gate holds few keys, so a flood of fresh usernames or addresses
// shares one overflow key. Successes and lockout starts are never gated.
type refusalGate struct {
	window time.Duration
	max    int
	burst  int
	now    func() time.Time

	mu      sync.Mutex
	entries map[string]*gateEntry
}

type gateEntry struct {
	start      time.Time
	passed     int
	suppressed int
}

// overflowKey is shared by all keys once the gate is full, so a flood of
// fresh keys still yields at most one event per window.
const overflowKey = "\x00overflow"

func newRefusalGate(window time.Duration, maxKeys int, now func() time.Time) *refusalGate {
	return newBurstGate(window, maxKeys, 1, now)
}

// newBurstGate lets through burst events per key and window.
func newBurstGate(window time.Duration, maxKeys, burst int, now func() time.Time) *refusalGate {
	return &refusalGate{window: window, max: maxKeys, burst: burst, now: now, entries: map[string]*gateEntry{}}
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
			g.entries[key] = &gateEntry{start: now, passed: 1}
			return true, 0
		}
	}
	if now.Before(e.start.Add(g.window)) {
		if e.passed < g.burst {
			e.passed++
			return true, 0
		}
		e.suppressed++
		return false, 0
	}
	n := e.suppressed
	e.start, e.passed, e.suppressed = now, 1, 0
	return true, n
}
