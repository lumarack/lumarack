//go:build windows && desktop && production

package main

import (
	"os"
	"testing"
	"time"
)

// TestConfirmDialogByHand shows the real task dialog and drives it, so it
// runs only when LUMARACK_DIALOG_TEST is set.
func TestConfirmDialogByHand(t *testing.T) {
	if os.Getenv("LUMARACK_DIALOG_TEST") == "" {
		t.Skip("shows a real dialog; set LUMARACK_DIALOG_TEST=1")
	}
	click := func(at time.Duration, button uintptr) func(uintptr, *confirmState) {
		done := false
		return func(hwnd uintptr, s *confirmState) {
			if !done && time.Since(s.opened) >= at {
				done = true
				_, _, _ = procSendMessage.Call(hwnd, tdmClickButton, button, 0)
			}
		}
	}
	// TDM_CLICK_BUTTON goes through TDN_BUTTON_CLICKED, as a real click does.
	both := func(a, b func(uintptr, *confirmState)) func(uintptr, *confirmState) {
		return func(h uintptr, s *confirmState) { a(h, s); b(h, s) }
	}
	for _, tc := range []struct {
		name  string
		probe func(uintptr, *confirmState)
		want  bool
	}{
		{"accept after the delay", click(confirmAfter+time.Second, confirmButtonID), true},
		{"accept at once is ignored", both(click(0, confirmButtonID), click(3*time.Second, cancelButtonID)), false},
		{"cancel", click(time.Second, cancelButtonID), false},
	} {
		got, err := confirmDialog(0, tc.probe)
		if err != nil || got != tc.want {
			t.Errorf("%s: %v %v, want %v", tc.name, got, err, tc.want)
		}
	}
}
