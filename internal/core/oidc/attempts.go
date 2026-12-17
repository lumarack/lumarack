package oidc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
)

// Attempt bounds (T10.3 decision 1).
const (
	attemptTTL         = 10 * time.Minute
	maxAttempts        = 1000
	maxAttemptsPerProv = 250
)

// ErrBusy means too many sign-ins are pending.
var ErrBusy = errors.New("too many pending sign-ins")

type mode int

const (
	modeLogin mode = iota
	modeLink
)

// attempt is one pending sign-in, held server-side under the hash of the
// browser's random handle. state, nonce and verifier never reach the browser
// except as parameters to the provider.
type attempt struct {
	provider string
	mode     mode
	state    string
	nonce    string
	verifier string
	expires  time.Time
	started  time.Time

	// Link mode: the user and the session (its token's hash) that began it.
	userID     string
	sessionRef string
	// pending is set once a link-mode callback verified an identity: it
	// waits for the signed-in user's confirmation (review M4).
	pending     *auth.Identity
	pendingName string
}

// attempts is the bounded in-memory store of pending attempts.
type attempts struct {
	now func() time.Time
	mu  sync.Mutex
	m   map[string]*attempt
}

func newAttempts(now func() time.Time) *attempts {
	return &attempts{now: now, m: map[string]*attempt{}}
}

// randomToken returns n random bytes, base64url without padding.
func randomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// handleKey is the store key of a browser handle: its SHA-256, so the store
// holds nothing that is a cookie.
func handleKey(handle string) string {
	sum := sha256.Sum256([]byte(handle))
	return hex.EncodeToString(sum[:])
}

// add stores a and returns the browser handle, or ErrBusy at the bounds.
func (s *attempts) add(a *attempt) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if len(s.m) >= maxAttempts || s.countLocked(a.provider) >= maxAttemptsPerProv {
		for k, v := range s.m {
			if !now.Before(v.expires) {
				delete(s.m, k)
			}
		}
		if len(s.m) >= maxAttempts || s.countLocked(a.provider) >= maxAttemptsPerProv {
			return "", ErrBusy
		}
	}
	a.expires, a.started = now.Add(attemptTTL), now
	handle := randomToken(32)
	s.m[handleKey(handle)] = a
	return handle, nil
}

func (s *attempts) countLocked(provider string) int {
	n := 0
	for _, v := range s.m {
		if v.provider == provider {
			n++
		}
	}
	return n
}

// take removes and returns the attempt of handle, and whether it was
// unexpired. Every use consumes it, whatever the outcome.
func (s *attempts) take(handle string) (a *attempt, ok bool) {
	if handle == "" || len(handle) > 128 {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := handleKey(handle)
	a = s.m[k]
	delete(s.m, k)
	if a == nil {
		return nil, false
	}
	return a, s.now().Before(a.expires)
}

// putPending keeps a verified link identity under handle for another
// attemptTTL, after take consumed the attempt.
func (s *attempts) putPending(handle string, a *attempt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a.expires = s.now().Add(attemptTTL)
	s.m[handleKey(handle)] = a
}

// peek returns the attempt of handle without consuming it.
func (s *attempts) peek(handle string) (*attempt, bool) {
	if handle == "" || len(handle) > 128 {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.m[handleKey(handle)]
	if a == nil || !s.now().Before(a.expires) {
		return nil, false
	}
	return a, true
}

// failures throttles sign-ins of unknown identities per key (a hash of
// provider and subject): at most failLimit per failWindow.
type failures struct {
	now func() time.Time
	mu  sync.Mutex
	m   map[string][]time.Time
}

const (
	failLimit  = 5
	failWindow = 15 * time.Minute
	failKeys   = 10000
)

func newFailures(now func() time.Time) *failures {
	return &failures{now: now, m: map[string][]time.Time{}}
}

// take records an attempt for key and reports whether it may proceed.
func (f *failures) take(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	keep := f.m[key][:0:0]
	for _, t := range f.m[key] {
		if now.Sub(t) < failWindow {
			keep = append(keep, t)
		}
	}
	if len(keep) >= failLimit {
		f.m[key] = keep
		return false
	}
	if _, known := f.m[key]; !known && len(f.m) >= failKeys {
		for k, ts := range f.m {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= failWindow {
				delete(f.m, k)
			}
		}
		if len(f.m) >= failKeys {
			return false // fail closed rather than grow without bound
		}
	}
	f.m[key] = append(keep, now)
	return true
}
