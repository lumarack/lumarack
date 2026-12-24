//go:build windows && desktop && production

package main

import (
	"math"
	"testing"

	syswin "golang.org/x/sys/windows"
)

// Only a window of this process, and only input of the last seconds, also
// when the tick counter starts again (T176).
func TestPasteAsked(t *testing.T) {
	t.Parallel()
	if inFront(0) || inFront(syswin.GetDesktopWindow()) {
		t.Error("another process's window counts as this app's")
	}
	for name, tc := range map[string]struct {
		now, then uint32
		want      bool
	}{
		"just now":    {10_000, 9_900, true},
		"long ago":    {10_000, 1_000, false},
		"wrapped":     {500, math.MaxUint32 - 500, true},
		"wrapped old": {500_000, math.MaxUint32 - 500, false},
		"from later":  {1_000, 2_000, false},
	} {
		if got := within(tc.now, tc.then, pasteInput); got != tc.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}
