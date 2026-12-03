package proxy

import (
	"sync"
	"time"
)

const (
	// redeemsPerAddr bounds redemptions per client address and minute;
	// a user opens a handful of panels at a time.
	redeemsPerAddr = 60
	// maxLimitedAddrs bounds the limiter's table.
	maxLimitedAddrs = 4096
)

// addrLimiter counts attempts per key in a fixed window. It is bounded:
// when full, expired entries and entries under their limit are dropped,
// and if it is still full new keys are refused rather than evicting one
// that is being throttled.
type addrLimiter struct {
	limit  int
	window time.Duration
	max    int
	now    func() time.Time

	mu      sync.Mutex
	entries map[string]*addrWindow
}

type addrWindow struct {
	start time.Time
	count int
}

func newAddrLimiter(limit int, window time.Duration, maxKeys int, now func() time.Time) *addrLimiter {
	return &addrLimiter{limit: limit, window: window, max: maxKeys, now: now, entries: map[string]*addrWindow{}}
}

// take records one attempt for key and reports whether it is allowed.
func (l *addrLimiter) take(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	w, ok := l.entries[key]
	if ok && now.Sub(w.start) >= l.window {
		delete(l.entries, key)
		ok = false
	}
	if !ok {
		if len(l.entries) >= l.max {
			for k, o := range l.entries {
				if now.Sub(o.start) >= l.window || o.count < l.limit {
					delete(l.entries, k)
				}
			}
			if len(l.entries) >= l.max {
				return false
			}
		}
		w = &addrWindow{start: now}
		l.entries[key] = w
	}
	if w.count >= l.limit {
		return false
	}
	w.count++
	return true
}
