//go:build desktop && production

package main

import "time"

// The confirmation for turning local terminals on (T111, T132). Script in the
// page sees what the user types and can ask for the dialog in the middle of
// it, so no key meant for something else may accept it: Cancel is the default
// for Enter and Escape, the accept button works only after a short quiet time
// that the dialog shows, and any other key starts that time again.
const (
	// confirmAfter is the quiet time before the accept button works.
	confirmAfter = 2 * time.Second
	// confirmTimeout closes an unanswered dialog, inside the request's own
	// timeout, so that no answer arrives after the page gave up.
	confirmTimeout = 25 * time.Second

	confirmAccept = "Turn on"
	confirmCancel = "Cancel"
)

// confirmState is what an open dialog keeps.
type confirmState struct{ opened, quietSince, tab time.Time }

func newConfirmState(now time.Time) *confirmState {
	return &confirmState{opened: now, quietSince: now}
}

// typed starts the quiet time again.
func (s *confirmState) typed(now time.Time) { s.quietSince = now }

// tabbed is Tab, or an accept that came too early. Tab is ordinary typing in a
// terminal and also moves to the accept button, so it delays accepting too;
// the button stays enabled, else a keyboard could never reach it.
func (s *confirmState) tabbed(now time.Time) { s.tab = now }

// enabled reports whether the accept button can be reached at now.
func (s *confirmState) enabled(now time.Time) bool { return now.Sub(s.quietSince) >= confirmAfter }

// armed reports whether the accept button works at now.
func (s *confirmState) armed(now time.Time) bool {
	return s.enabled(now) && now.Sub(s.tab) >= confirmAfter
}

// expired reports whether the dialog has to close by itself.
func (s *confirmState) expired(now time.Time) bool { return now.Sub(s.opened) >= confirmTimeout }

// status is the line under the buttons.
func (s *confirmState) status(now time.Time) string {
	if !s.armed(now) {
		return "\u201c" + confirmAccept + "\u201d becomes available in a moment."
	}
	return "\u201c" + confirmAccept + "\u201d is available. Enter or Escape cancels."
}
