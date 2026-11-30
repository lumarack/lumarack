package api

import (
	"sync"
	"time"
)

// limiter counts attempts per key in a fixed window. Attempts are counted
// before the expensive work runs, so parallel requests cannot slip past the
// limit. It is bounded: when full, expired entries are dropped; if it is
// still full, new keys are refused rather than evicting live counters, so a
// flood of fresh keys cannot reset anyone's limit.
type limiter struct {
	limit  int
	window time.Duration
	max    int
	now    func() time.Time

	mu      sync.Mutex
	entries map[string]*window
}

type window struct {
	start time.Time
	count int
}

func newLimiter(limit int, per time.Duration, maxKeys int, now func() time.Time) *limiter {
	return &limiter{limit: limit, window: per, max: maxKeys, now: now, entries: map[string]*window{}}
}

// take records one attempt for key. If the key is over its limit, it returns
// false and how long until the window ends; the attempt is not counted.
func (l *limiter) take(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()

	w, ok := l.entries[key]
	if ok && now.Sub(w.start) >= l.window {
		delete(l.entries, key)
		ok = false
	}
	if !ok {
		if !l.makeRoom(now) {
			return false, l.window
		}
		w = &window{start: now}
		l.entries[key] = w
	}
	if w.count >= l.limit {
		return false, w.start.Add(l.window).Sub(now)
	}
	w.count++
	return true, 0
}

// refund gives back one attempt, so successful attempts do not count
// against the limit.
func (l *limiter) refund(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if w, ok := l.entries[key]; ok && w.count > 0 {
		w.count--
	}
}

// reset forgets key, after a successful attempt.
func (l *limiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

// makeRoom drops expired entries when the table is full and reports whether
// a new key fits.
func (l *limiter) makeRoom(now time.Time) bool {
	if len(l.entries) < l.max {
		return true
	}
	for k, w := range l.entries {
		if now.Sub(w.start) >= l.window {
			delete(l.entries, k)
		}
	}
	return len(l.entries) < l.max
}
