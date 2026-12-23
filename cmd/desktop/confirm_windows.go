//go:build windows && desktop && production

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	syswin "golang.org/x/sys/windows"

	"github.com/lumarack/lumarack/internal/localterm"
)

// The Windows form of the confirmation in confirm.go is a task dialog with
// two buttons of its own, so that neither is in the system's language. The
// countdown is the footer's text.
const (
	confirmButtonID = 1000
	cancelButtonID  = 1001

	tdfAllowCancel     = 0x0008
	tdfCallbackTimer   = 0x0800
	tdfRelative        = 0x1000
	tdfSizeToContent   = 0x01000000
	tdWarningIcon      = 0xFFFF
	tdnCreated         = 0
	tdnButtonClicked   = 2
	tdnTimer           = 4
	tdmClickButton     = 0x0400 + 102
	tdmSetElementText  = 0x0400 + 108
	tdmEnableButton    = 0x0400 + 111
	tdeFooter          = 2
	taskDialogConfig   = 160 // sizeof(TASKDIALOGCONFIG), packed, amd64
	taskDialogButton   = 12  // sizeof(TASKDIALOG_BUTTON), packed, amd64
	actctxResourceName = 0x0008
	// shell32's own manifest asking for version 6 of the common controls.
	shellManifestID = 124

	whKeyboard = 2
	vkTab      = 0x09
)

// quietKey reports whether a key works the dialog rather than being typing
// meant for something else: those do not restart the countdown.
func quietKey(vk uintptr) bool {
	switch vk {
	case 0x0D, 0x10, 0x11, 0x12, 0x1B, 0x20: // Enter, Shift, Ctrl, Alt, Escape, Space
		return true
	}
	return false
}

var (
	kernel32           = syswin.NewLazySystemDLL("kernel32.dll")
	procCreateActCtx   = kernel32.NewProc("CreateActCtxW")
	procActivateActCtx = kernel32.NewProc("ActivateActCtx")
	procDeactivate     = kernel32.NewProc("DeactivateActCtx")
	procReleaseActCtx  = kernel32.NewProc("ReleaseActCtx")
	user32             = syswin.NewLazySystemDLL("user32.dll")
	procSendMessage    = user32.NewProc("SendMessageW")
	procSetHook        = user32.NewProc("SetWindowsHookExW")
	procUnhook         = user32.NewProc("UnhookWindowsHookEx")
	procCallNextHook   = user32.NewProc("CallNextHookEx")
)

type actctx struct {
	size               uint32
	flags              uint32
	source             *uint16
	architecture, lang uint16
	assemblyDir        *uint16
	resourceName       uintptr
	applicationName    *uint16
	module             syswin.Handle
}

// withCommonControls6 runs f, on this thread, with version 6 of the common
// controls, which has the task dialog; the app has no manifest of its own.
func withCommonControls6(f func() error) error {
	system, err := syswin.GetSystemDirectory()
	if err != nil {
		return err
	}
	source, err := syswin.UTF16PtrFromString(system + `\shell32.dll`)
	if err != nil {
		return err
	}
	a := actctx{flags: actctxResourceName, source: source, resourceName: shellManifestID}
	a.size = uint32(unsafe.Sizeof(a))                               // #nosec G103 G115
	h, _, err := procCreateActCtx.Call(uintptr(unsafe.Pointer(&a))) // #nosec G103
	if syswin.Handle(h) == syswin.InvalidHandle {
		return fmt.Errorf("creating the activation context: %w", err)
	}
	defer func() { _, _, _ = procReleaseActCtx.Call(h) }()
	var cookie uintptr
	if ok, _, err := procActivateActCtx.Call(h, uintptr(unsafe.Pointer(&cookie))); ok == 0 { // #nosec G103
		return fmt.Errorf("activating the context: %w", err)
	}
	defer func() { _, _, _ = procDeactivate.Call(0, cookie) }()
	return f()
}

// confirmLocalTerminal shows the dialog. Cancel is the default.
func confirmLocalTerminal(context.Context) (bool, error) {
	// The dialog belongs to the app's window when that is in front.
	owner := syswin.GetForegroundWindow()
	var pid uint32
	if owner != 0 {
		if _, err := syswin.GetWindowThreadProcessId(owner, &pid); err != nil || pid != syswin.GetCurrentProcessId() {
			owner = 0
		}
	}
	return confirmDialog(owner, nil)
}

// confirmDialog shows the confirmation. probe, used by the tests, is called
// on every timer tick with the dialog's window.
func confirmDialog(owner syswin.HWND, probe func(hwnd uintptr, s *confirmState)) (bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var pin runtime.Pinner
	defer pin.Unpin()
	text := func(s string) uint64 {
		p, err := syswin.UTF16PtrFromString(s)
		if err != nil {
			p = new(uint16)
		}
		pin.Pin(p)
		return uint64(uintptr(unsafe.Pointer(p))) // #nosec G103
	}

	state := newConfirmState(time.Now())
	var dialog uintptr
	var shown string
	var enabled, timedOut bool
	send := func(m, w, l uintptr) { _, _, _ = procSendMessage.Call(dialog, m, w, l) }
	refresh := func() {
		now := time.Now()
		if on := state.enabled(now); on != enabled {
			enabled = on
			var v uintptr
			if on {
				v = 1
			}
			send(tdmEnableButton, confirmButtonID, v)
		}
		if line := state.status(now); line != shown {
			shown = line
			p, err := syswin.UTF16PtrFromString(line)
			if err == nil {
				send(tdmSetElementText, tdeFooter, uintptr(unsafe.Pointer(p))) // #nosec G103
				runtime.KeepAlive(p)
			}
		}
	}
	callback := syswin.NewCallback(func(hwnd, msg, wParam, _, _ uintptr) uintptr {
		switch msg {
		case tdnCreated:
			dialog = hwnd
			state.opened = time.Now()
			state.typed(state.opened)
			send(tdmEnableButton, confirmButtonID, 0)
			refresh()
		case tdnTimer:
			if probe != nil {
				probe(hwnd, state)
			}
			if state.expired(time.Now()) {
				timedOut = true
				send(tdmClickButton, cancelButtonID, 0)
				return 0
			}
			refresh()
		case tdnButtonClicked:
			if wParam == confirmButtonID && !state.armed(time.Now()) {
				state.tabbed(time.Now())
				refresh()
				return 1 // S_FALSE: stay open
			}
		}
		return 0
	})

	// Keys are watched on this thread only, which runs the dialog's loop.
	hook := syswin.NewCallback(func(code, vk, lParam uintptr) uintptr {
		if int32(code) >= 0 && lParam&(1<<31) == 0 && dialog != 0 { // #nosec G115
			switch {
			case vk == vkTab:
				state.tabbed(time.Now())
				refresh()
			case !quietKey(vk):
				state.typed(time.Now())
				refresh()
			}
		}
		next, _, _ := procCallNextHook.Call(0, code, vk, lParam)
		return next
	})
	h, _, err := procSetHook.Call(whKeyboard, hook, 0, uintptr(syswin.GetCurrentThreadId()))
	if h == 0 {
		// Without the watch a key meant for a terminal could accept.
		return false, fmt.Errorf("watching the keyboard: %w", err)
	}
	defer func() { _, _, _ = procUnhook.Call(h) }()

	le := binary.LittleEndian
	buttons := make([]byte, 2*taskDialogButton)
	le.PutUint32(buttons, confirmButtonID)
	le.PutUint64(buttons[4:], text(confirmAccept))
	le.PutUint32(buttons[taskDialogButton:], cancelButtonID)
	le.PutUint64(buttons[taskDialogButton+4:], text(confirmCancel))
	pin.Pin(&buttons[0])

	c := make([]byte, taskDialogConfig)
	le.PutUint32(c[0:], taskDialogConfig)
	le.PutUint64(c[4:], uint64(owner))
	le.PutUint32(c[20:], tdfAllowCancel|tdfCallbackTimer|tdfRelative|tdfSizeToContent)
	le.PutUint64(c[28:], text("Lumarack"))
	le.PutUint64(c[36:], tdWarningIcon)
	le.PutUint64(c[44:], text(localTerminalTitle))
	le.PutUint64(c[52:], text(localTerminalQuestion))
	le.PutUint32(c[60:], 2)
	le.PutUint64(c[64:], uint64(uintptr(unsafe.Pointer(&buttons[0])))) // #nosec G103
	le.PutUint32(c[72:], cancelButtonID)
	le.PutUint64(c[132:], text(state.status(time.Now())))
	le.PutUint64(c[140:], uint64(callback))
	pin.Pin(&c[0])

	var pressed int32
	err = withCommonControls6(func() error {
		comctl := syswin.NewLazySystemDLL("comctl32.dll")
		proc := comctl.NewProc("TaskDialogIndirect")
		if err := proc.Find(); err != nil {
			return err
		}
		hr, _, _ := proc.Call(uintptr(unsafe.Pointer(&c[0])), uintptr(unsafe.Pointer(&pressed)), 0, 0) // #nosec G103
		if int32(hr) < 0 {                                                                             // #nosec G115
			return fmt.Errorf("task dialog: HRESULT %#x", uint32(hr)) // #nosec G115
		}
		return nil
	})
	runtime.KeepAlive(state)
	if err != nil {
		return false, fmt.Errorf("showing the confirmation: %w", err)
	}
	if timedOut {
		return false, localterm.ErrTimedOut
	}
	return pressed == confirmButtonID && state.armed(time.Now()), nil
}

// status is the line under the buttons. GTK has none: its button is grey.
func (s *confirmState) status(now time.Time) string {
	if !s.armed(now) {
		return "\u201c" + confirmAccept + "\u201d becomes available in a moment."
	}
	return "\u201c" + confirmAccept + "\u201d is available. Escape cancels."
}
