//go:build desktop && production

package main

import (
	"testing"
	"time"
)

func TestConfirmState(t *testing.T) {
	t.Parallel()
	start := time.Now()
	s := newConfirmState(start)
	if s.armed(start) || s.armed(start.Add(confirmAfter-time.Millisecond)) {
		t.Error("armed at once")
	}
	if !s.armed(start.Add(confirmAfter)) {
		t.Error("never armed")
	}
	s.typed(start.Add(time.Second))
	if s.armed(start.Add(confirmAfter)) {
		t.Error("typing did not delay the accept button")
	}
	if !s.armed(start.Add(time.Second + confirmAfter)) {
		t.Error("not armed after the typing stopped")
	}
	if s.expired(start.Add(confirmTimeout-time.Millisecond)) || !s.expired(start.Add(confirmTimeout)) {
		t.Error("expiry")
	}
}
