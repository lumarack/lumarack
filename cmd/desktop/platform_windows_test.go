//go:build windows && desktop && production

package main

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/lumarack/lumarack/internal/desktopapp"
)

func checkPlatformOptions(t *testing.T, o application.WebviewWindowOptions) {
	t.Helper()
	if o.Windows.EnableSwipeGestures || o.Windows.GeneralAutofillEnabled || o.Windows.PasswordAutosaveEnabled {
		t.Fatalf("a protection is off: %+v", o.Windows)
	}
	if o.URL != "/" {
		t.Fatalf("start URL %q", o.URL)
	}
}

func TestPlatformAppOptions(t *testing.T) {
	t.Parallel()
	var o application.Options
	platformAppOptions(&o, `C:\data`, 4321)
	if !reflect.DeepEqual(o.Windows.AdditionalBrowserArgs, desktopapp.BrowserArgs(4321)) || len(o.Windows.AdditionalBrowserArgs) == 0 {
		t.Fatalf("browser args: %v", o.Windows.AdditionalBrowserArgs)
	}
	if o.Windows.WebviewUserDataPath != filepath.Join(`C:\data`, desktopapp.WebViewDirName) {
		t.Fatalf("user data path %q", o.Windows.WebviewUserDataPath)
	}
}

// The accept button of the local-terminal dialog needs the ticked box and a
// moment, so that a keystroke meant for something else never accepts (T111).
func TestLocalTerminalConfirmState(t *testing.T) {
	t.Parallel()
	opened := time.Now()
	s := &confirmState{opened: opened}
	later := opened.Add(confirmAfter)
	if s.accept(confirmButtonID, later) {
		t.Error("accepted without the box")
	}
	s.checked = true
	if s.accept(confirmButtonID, opened.Add(time.Second)) {
		t.Error("accepted at once")
	}
	if !s.accept(confirmButtonID, later) || !s.accept(cancelButtonID, opened) {
		t.Error("a deliberate answer refused")
	}
}
