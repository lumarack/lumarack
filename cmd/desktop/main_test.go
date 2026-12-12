//go:build windows && desktop && production

package main

import (
	"reflect"
	"testing"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// Every window has exactly the main window's options but its name, URL and
// screen (T9.2 Decision 4, T72): a new field set on one and not the other
// fails here.
func TestWindowOptions(t *testing.T) {
	t.Parallel()
	main := windowOptions("", "/", nil)
	pop := windowOptions("abcdefghij012345", "/popout?w=abcdefghij012345", &application.Screen{ID: "2"})
	if pop.Name != "abcdefghij012345" || pop.URL != "/popout?w=abcdefghij012345" || pop.Screen == nil {
		t.Fatalf("secondary window: %+v", pop)
	}
	pop.Name, pop.URL, pop.Screen = main.Name, main.URL, main.Screen
	if !reflect.DeepEqual(main, pop) {
		t.Fatalf("a secondary window's options differ from the main window's:\n%+v\n%+v", main, pop)
	}

	// The protections themselves (T59).
	if main.DevToolsEnabled || !main.DefaultContextMenuDisabled || main.EnableFileDrop ||
		main.Windows.EnableSwipeGestures || main.Windows.GeneralAutofillEnabled || main.Windows.PasswordAutosaveEnabled {
		t.Fatalf("a protection is off: %+v", main)
	}
	for _, p := range []application.PermissionType{application.PermissionMicrophone, application.PermissionCamera,
		application.PermissionGeolocation, application.PermissionNotifications, application.PermissionClipboardRead} {
		if main.Permissions[p] != application.PermissionDeny {
			t.Errorf("permission %v is not denied", p)
		}
	}
	if main.HTML != "" || main.JS != "" || main.CSS != "" {
		t.Fatal("a window injects content")
	}
}
