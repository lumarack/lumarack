//go:build linux && cgo && gtk3

package webkitguard

/*
#cgo pkg-config: gtk+-3.0 webkit2gtk-4.1
#cgo CFLAGS: -Wno-deprecated-declarations
#include <stdlib.h>
#include "guard_gtk3.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"
)

// The policy and the failure callback are set once, by Install, before the
// GTK loop starts, and only read afterwards.
var (
	mu     sync.Mutex
	active *Policy
	onFail func(error)
)

// Install arms the guard on the GTK main loop. Call it once, after
// application.New and before the application runs, with XDG_DATA_HOME and
// XDG_CACHE_HOME already set to Environment(webviewDir) and the directories
// made (MakeDirs); the guard checks GLib and WebKit follow them.
// It guards every window Wails creates, main or secondary: a window that
// cannot be guarded, a filter that does not compile or a data directory
// WebKit would not use makes fail run, which must end the app (fail
// closed).
func Install(p Policy, webviewDir string, fail func(error)) error {
	rules, err := p.FilterRules()
	if err != nil {
		return err
	}
	if fail == nil {
		return errors.New("webkitguard: a failure handler is required")
	}
	mu.Lock()
	defer mu.Unlock()
	if active != nil {
		return errors.New("webkitguard: already installed")
	}
	cp := p
	active, onFail = &cp, fail

	env, err := Environment(webviewDir)
	if err != nil {
		return err
	}
	dir, js := C.CString(FilterDir(webviewDir)), C.CString(string(rules))
	proxy, ignore := C.CString(DeadProxy), C.CString(ProxyIgnoreHost)
	data, cache := C.CString(env["XDG_DATA_HOME"]), C.CString(env["XDG_CACHE_HOME"])
	defer func() {
		for _, s := range []*C.char{dir, js, proxy, ignore, data, cache} {
			C.free(unsafe.Pointer(s))
		}
	}()
	C.luma_guard_start(dir, js, proxy, ignore, data, cache)
	return nil
}

//export lumarackAllowedURI
func lumarackAllowedURI(uri *C.char) C.int {
	mu.Lock()
	p := active
	mu.Unlock()
	if p == nil || uri == nil || !p.AllowedURI(C.GoString(uri)) {
		return 0
	}
	return 1
}

//export lumarackGuardFailed
func lumarackGuardFailed(msg *C.char) {
	mu.Lock()
	f := onFail
	mu.Unlock()
	if f != nil {
		// Off the GTK thread: the handler quits the app.
		go f(fmt.Errorf("WebView isolation: %s", C.GoString(msg)))
	}
}
