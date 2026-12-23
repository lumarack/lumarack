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

// Tab is typing in a terminal and reaches the accept button, so Tab then
// Enter must not accept (T132).
func TestConfirmTabDelaysAccepting(t *testing.T) {
	t.Parallel()
	start := time.Now()
	s := newConfirmState(start)
	at := start.Add(confirmAfter)
	s.tabbed(at)
	if s.armed(at.Add(time.Millisecond)) || !s.enabled(at) {
		t.Error("Tab left the button armed, or disabled it")
	}
	if !s.armed(at.Add(confirmAfter)) {
		t.Error("never armed after Tab")
	}
}
