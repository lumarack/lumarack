//go:build windows && desktop && production

package main

import (
	"path/filepath"
	"reflect"
	"testing"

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
