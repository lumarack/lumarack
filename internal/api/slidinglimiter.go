package api

import (
	"sync"
	"time"
)

// slidingLimiter lets limit attempts per key through in any stretch of
// window, where limiter's fixed windows let twice as many through around
// their border. When it is full, new keys are refused.
type slidingLimiter struct {
	limit  int
	window time.Duration
	max    int
	now    func() time.Time

	mu sync.Mutex
	at map[string][]time.Time
}

func newSlidingLimiter(limit int, per time.Duration, maxKeys int, now func() time.Time) *slidingLimiter {
	return &slidingLimiter{limit: limit, window: per, max: maxKeys, now: now, at: map[string][]time.Time{}}
}

// recent drops the attempts of key that no longer count.
func (l *slidingLimiter) recent(key string, now time.Time) []time.Time {
	list := l.at[key]
	for len(list) > 0 && now.Sub(list[0]) >= l.window {
		list = list[1:]
	}
	if len(list) == 0 {
		delete(l.at, key)
	} else {
		l.at[key] = list
	}
	return list
}

// take counts one attempt for key, or returns false and how long until the
// next one is allowed.
func (l *slidingLimiter) take(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.at) >= l.max {
		for k := range l.at {
			l.recent(k, now)
		}
	}
	list := l.recent(key, now)
	switch {
	case len(list) >= l.limit:
		return false, list[0].Add(l.window).Sub(now)
	case len(list) == 0 && len(l.at) >= l.max:
		return false, l.window
	}
	l.at[key] = append(list, now)
	return true, 0
}

// refund gives the latest attempt back.
func (l *slidingLimiter) refund(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if list := l.at[key]; len(list) > 1 {
		l.at[key] = list[:len(list)-1]
	} else {
		delete(l.at, key)
	}
}
