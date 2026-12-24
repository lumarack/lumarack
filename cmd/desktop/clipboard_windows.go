//go:build windows && desktop && production

package main

import (
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
	syswin "golang.org/x/sys/windows"
)

// pasteInput is how long after the last input a paste may still ask. Windows
// counts every input, moving the mouse included.
const pasteInput = 3 * time.Second

var (
	procLastInput = user32.NewProc("GetLastInputInfo")
	procTickCount = kernel32.NewProc("GetTickCount")
)

// pasteAsked reports whether a window of this app is in front and the mouse
// or keyboard was used just now: script in the page cannot read the clipboard
// while the user works elsewhere or is away.
func pasteAsked(*application.App) func() bool {
	return func() bool { return inFront(syswin.GetForegroundWindow()) && justUsed() }
}

// inFront reports whether hwnd belongs to this process.
func inFront(hwnd syswin.HWND) bool {
	if hwnd == 0 {
		return false
	}
	var pid uint32
	_, err := syswin.GetWindowThreadProcessId(hwnd, &pid)
	return err == nil && pid == syswin.GetCurrentProcessId()
}

func justUsed() bool {
	info := struct{ size, tick uint32 }{size: 8}
	if ok, _, _ := procLastInput.Call(uintptr(unsafe.Pointer(&info))); ok == 0 { // #nosec G103
		return false
	}
	now, _, _ := procTickCount.Call()
	return within(uint32(now), info.tick, pasteInput) // #nosec G115 -- a DWORD
}

// within compares two GetTickCount values, which start again at zero every
// 49 days.
func within(now, then uint32, d time.Duration) bool {
	return time.Duration(now-then)*time.Millisecond <= d
}
