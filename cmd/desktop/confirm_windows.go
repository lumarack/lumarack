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
)

// The confirmation for turning local terminals on is a task dialog whose
// accept button stays disabled until a box is ticked, and is not taken in
// its first moments (T111). Script in the page sees what the user types and
// could open a plain Yes/No box in the middle of it, where a "y" or an arrow
// and Enter would accept. This one needs a deliberate act.
const (
	confirmButtonID = 1000
	cancelButtonID  = 2
	// confirmAfter is how long the dialog ignores its accept button.
	confirmAfter = 2 * time.Second
	// confirmTimeout closes an unanswered dialog, inside the request's own
	// timeout, so that no answer arrives after the page gave up.
	confirmTimeout = 25 * time.Second

	tdfAllowCancel     = 0x0008
	tdfCallbackTimer   = 0x0800
	tdfRelative        = 0x1000
	tdfSizeToContent   = 0x01000000
	tdcbfCancel        = 0x0008
	tdWarningIcon      = 0xFFFF
	tdnCreated         = 0
	tdnButtonClicked   = 2
	tdnTimer           = 4
	tdnVerification    = 8
	tdmClickButton     = 0x0400 + 102
	tdmEnableButton    = 0x0400 + 111
	taskDialogConfig   = 160 // sizeof(TASKDIALOGCONFIG), packed, amd64
	taskDialogButton   = 12  // sizeof(TASKDIALOG_BUTTON), packed, amd64
	actctxResourceName = 0x0008
	// shell32's own manifest asking for version 6 of the common controls.
	shellManifestID = 124
)

var (
	kernel32           = syswin.NewLazySystemDLL("kernel32.dll")
	procCreateActCtx   = kernel32.NewProc("CreateActCtxW")
	procActivateActCtx = kernel32.NewProc("ActivateActCtx")
	procDeactivate     = kernel32.NewProc("DeactivateActCtx")
	procReleaseActCtx  = kernel32.NewProc("ReleaseActCtx")
	user32             = syswin.NewLazySystemDLL("user32.dll")
	procSendMessage    = user32.NewProc("SendMessageW")
)

// confirmState is what the dialog's callback keeps.
type confirmState struct {
	opened  time.Time
	checked bool
}

// accept reports whether a click on button may close the dialog at now.
func (s *confirmState) accept(button uintptr, now time.Time) bool {
	return button != confirmButtonID || s.checked && now.Sub(s.opened) >= confirmAfter
}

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
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// The dialog belongs to the app's window when that is in front.
	owner := syswin.GetForegroundWindow()
	var pid uint32
	if owner != 0 {
		if _, err := syswin.GetWindowThreadProcessId(owner, &pid); err != nil || pid != syswin.GetCurrentProcessId() {
			owner = 0
		}
	}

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

	state := &confirmState{}
	callback := syswin.NewCallback(func(hwnd, msg, wParam, _, _ uintptr) uintptr {
		send := func(m, w, l uintptr) { _, _, _ = procSendMessage.Call(hwnd, m, w, l) }
		switch msg {
		case tdnCreated:
			state.opened = time.Now()
			send(tdmEnableButton, confirmButtonID, 0)
		case tdnVerification:
			state.checked = wParam != 0
			var on uintptr
			if state.checked {
				on = 1
			}
			send(tdmEnableButton, confirmButtonID, on)
		case tdnTimer:
			if time.Since(state.opened) >= confirmTimeout {
				send(tdmClickButton, cancelButtonID, 0)
			}
		case tdnButtonClicked:
			if !state.accept(wParam, time.Now()) {
				return 1 // S_FALSE: stay open
			}
		}
		return 0
	})

	le := binary.LittleEndian
	button := make([]byte, taskDialogButton)
	le.PutUint32(button, confirmButtonID)
	le.PutUint64(button[4:], text("Turn on"))
	pin.Pin(&button[0])

	c := make([]byte, taskDialogConfig)
	le.PutUint32(c[0:], taskDialogConfig)
	le.PutUint64(c[4:], uint64(owner))
	le.PutUint32(c[20:], tdfAllowCancel|tdfCallbackTimer|tdfRelative|tdfSizeToContent)
	le.PutUint32(c[24:], tdcbfCancel)
	le.PutUint64(c[28:], text("Lumarack"))
	le.PutUint64(c[36:], tdWarningIcon)
	le.PutUint64(c[44:], text(localTerminalTitle))
	le.PutUint64(c[52:], text(localTerminalQuestion))
	le.PutUint32(c[60:], 1)
	le.PutUint64(c[64:], uint64(uintptr(unsafe.Pointer(&button[0])))) // #nosec G103
	le.PutUint32(c[72:], cancelButtonID)
	le.PutUint64(c[92:], text(localTerminalCheckbox))
	le.PutUint64(c[140:], uint64(callback))
	pin.Pin(&c[0])

	var pressed int32
	err := withCommonControls6(func() error {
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
	return pressed == confirmButtonID && state.accept(confirmButtonID, time.Now()), nil
}
