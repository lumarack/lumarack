package api

import (
	"sync"
	"time"
)

// backoffPolicy sets how a backoff slows down failed attempts on one key.
type backoffPolicy struct {
	// free failures pass without delay.
	free int
	// base is the delay after the first failure past free; it doubles with
	// every further failure, up to maxDelay.
	base, maxDelay time.Duration
	// lockAfter failures lock the key for lockFor; zero never locks.
	lockAfter int
	lockFor   time.Duration
	// window: a key's failures are forgotten this long after its last
	// attempt (and never while it is locked).
	window time.Duration
}

// verdict is the outcome of backoff.take.
type verdict int

const (
	allowed verdict = iota
	throttled
	locked
)

// attempt is the result of backoff.take.
type attempt struct {
	verdict verdict
	// wait is how long until the next attempt is allowed, when refused.
	wait time.Duration
	// lockedNow: this attempt reached lockAfter, so the key is locked from
	// now on unless the attempt is refunded.
	lockedNow bool

	key        string
	at, before time.Time // this attempt's time and the key's previous one
}

// backoff counts failed attempts per key and answers with a growing delay,
// then a temporary lockout. An attempt is counted when it starts, so
// parallel requests cannot slip past the delay; refund gives it back when it
// succeeds or never ran. It never sleeps: callers answer 429 with the wait.
//
// The table is bounded. When it is full, forgotten keys are dropped, then
// keys whose failures impose no delay yet (at most free); if it is still
// full, new keys are refused, but throttled and locked keys are never
// evicted, so a flood of fresh keys cannot reset anyone's delay or lock.
type backoff struct {
	p   backoffPolicy
	max int
	now func() time.Time

	mu      sync.Mutex
	entries map[string]*failures
	// noRoomUntil: a sweep found nothing to drop; until this time none can
	// be dropped either, so new keys are refused without another sweep.
	noRoomUntil time.Time
}

type failures struct {
	count int
	last  time.Time // when the last counted attempt started
}

func newBackoff(p backoffPolicy, maxKeys int, now func() time.Time) *backoff {
	return &backoff{p: p, max: maxKeys, now: now, entries: map[string]*failures{}}
}

// take counts one attempt for key if the key is not throttled or locked.
// Otherwise it returns how long until the next attempt is allowed; the
// refused attempt is not counted.
func (b *backoff) take(key string) attempt {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()

	f, ok := b.entries[key]
	if ok && b.forgotten(f, now) {
		delete(b.entries, key)
		ok = false
	}
	if !ok {
		if !b.makeRoom(now) {
			return attempt{verdict: throttled, wait: b.p.window}
		}
		f = &failures{}
		b.entries[key] = f
	}
	if v, until := b.blocked(f); v != allowed && now.Before(until) {
		return attempt{verdict: v, wait: until.Sub(now)}
	}
	a := attempt{verdict: allowed, key: key, at: now, before: f.last}
	f.count++
	f.last = now
	a.lockedNow = b.p.lockAfter > 0 && f.count == b.p.lockAfter
	return a
}

// refund gives back an allowed attempt that succeeded or never ran. Earlier
// failures and a lockout they caused stay. If no later attempt was counted,
// the key's last-attempt time goes back too, so refunded attempts neither
// re-arm the delay nor keep old failures from being forgotten.
func (b *backoff) refund(a attempt) {
	if a.verdict != allowed {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	f, ok := b.entries[a.key]
	if !ok || f.count == 0 {
		return
	}
	f.count--
	if f.count == 0 {
		delete(b.entries, a.key)
		return
	}
	if f.last.Equal(a.at) {
		f.last = a.before
	}
}

// isLocked reports whether key is locked now.
func (b *backoff) isLocked(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	f, ok := b.entries[key]
	if !ok {
		return false
	}
	v, until := b.blocked(f)
	return v == locked && b.now().Before(until)
}

// reset forgets key.
func (b *backoff) reset(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.entries, key)
}

// blocked returns what the key's failures imply for the next attempt, and
// until when.
func (b *backoff) blocked(f *failures) (verdict, time.Time) {
	if b.p.lockAfter > 0 && f.count >= b.p.lockAfter {
		return locked, f.last.Add(b.p.lockFor)
	}
	if f.count > b.p.free {
		return throttled, f.last.Add(b.delay(f.count - b.p.free))
	}
	return allowed, time.Time{}
}

// delay is base doubled n-1 times, capped at maxDelay.
func (b *backoff) delay(n int) time.Duration {
	d := b.p.base
	for i := 1; i < n && d < b.p.maxDelay; i++ {
		d *= 2
	}
	return min(d, b.p.maxDelay)
}

func (b *backoff) forgetAt(f *failures) time.Time {
	return f.last.Add(max(b.p.window, b.p.lockFor, b.p.maxDelay))
}

func (b *backoff) forgotten(f *failures, now time.Time) bool {
	return !now.Before(b.forgetAt(f))
}

// makeRoom reports whether a new key fits, dropping forgotten keys and keys
// still within their free failures when the table is full.
func (b *backoff) makeRoom(now time.Time) bool {
	if len(b.entries) < b.max {
		return true
	}
	if now.Before(b.noRoomUntil) {
		return false
	}
	next := time.Time{}
	for k, f := range b.entries {
		if b.forgotten(f, now) || f.count <= b.p.free {
			delete(b.entries, k)
			continue
		}
		if at := b.forgetAt(f); next.IsZero() || at.Before(next) {
			next = at
		}
	}
	if len(b.entries) < b.max {
		return true
	}
	b.noRoomUntil = next
	return false
}
