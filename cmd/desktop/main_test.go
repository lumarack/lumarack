//go:build (windows || (linux && cgo && gtk3)) && desktop && production

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/desktop"
)

// Every window has exactly the main window's options but its name, URL and
// screen (T9.2 Decision 4, T72): a new field set on one and not the other
// fails here.
func TestWindowOptions(t *testing.T) {
	t.Parallel()
	main := windowOptions("", "/", nil)
	pop := windowOptions("abcdefghij012345", "/popout?w=abcdefghij012345", &application.Screen{ID: "2"})
	if pop.Name != "abcdefghij012345" || pop.URL != startURL("/popout?w=abcdefghij012345") || pop.Screen == nil {
		t.Fatalf("secondary window: %+v", pop)
	}
	pop.Name, pop.URL, pop.Screen = main.Name, main.URL, main.Screen
	if !reflect.DeepEqual(main, pop) {
		t.Fatalf("a secondary window's options differ from the main window's:\n%+v\n%+v", main, pop)
	}

	// The protections themselves (T59), common to every platform; each
	// platform's own are checked in platform_*_test.go.
	if main.DevToolsEnabled || !main.DefaultContextMenuDisabled || main.EnableFileDrop {
		t.Fatalf("a protection is off: %+v", main)
	}
	for _, p := range []application.PermissionType{application.PermissionMicrophone, application.PermissionCamera,
		application.PermissionGeolocation, application.PermissionNotifications, application.PermissionClipboardRead} {
		if main.Permissions[p] != application.PermissionDeny {
			t.Errorf("permission %v is not denied", p)
		}
	}
	checkPlatformOptions(t, main)
	if main.HTML != "" || main.JS != "" || main.CSS != "" {
		t.Fatal("a window injects content")
	}
}

// The WebView never gets the clipboard (TestWindowOptions): only a paste the
// user can have asked for just now reads it, in Go (T176).
func TestClipboardText(t *testing.T) {
	t.Parallel()
	reads := 0
	asked, ok := false, true
	f := clipboardText(func() bool { return asked }, func() (string, bool) { reads++; return "text", ok })
	if s, err := f(t.Context()); !errors.Is(err, api.ErrClipboardNotAsked) || s != "" || reads != 0 {
		t.Fatalf("unasked: %q %v, %d reads", s, err, reads)
	}
	asked = true
	if s, err := f(t.Context()); err != nil || s != "text" || reads != 1 {
		t.Fatalf("asked: %q %v", s, err)
	}
	ok = false
	if s, err := f(t.Context()); err == nil || s != "" {
		t.Fatalf("no text: %q %v", s, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f(ctx); !errors.Is(err, context.Canceled) || reads != 2 {
		t.Fatalf("cancelled: %v, %d reads", err, reads)
	}
}

// A placed window differs from its options only in its screen, position
// and size, clamped to the screens (T9.2d, T72).
func TestPlacedOptions(t *testing.T) {
	t.Parallel()
	screens := []*application.Screen{
		{ID: "1", WorkArea: application.Rect{X: 0, Y: 0, Width: 1920, Height: 1040}},
		{ID: "2", WorkArea: application.Rect{X: 1920, Y: 0, Width: 1280, Height: 984}},
	}
	o := windowOptions("abcdefghij012345", "/popout?w=abcdefghij012345", nil)
	got := placed(o, screens, desktop.Placement{Screen: 1, X: 900, Y: 10, Width: 1000, Height: 700})
	if got.Screen != screens[1] || got.InitialPosition != application.WindowXY ||
		got.X != 280 || got.Y != 10 || got.Width != 1000 || got.Height != 700 {
		t.Fatalf("placed: screen %v at %d,%d %dx%d", got.Screen, got.X, got.Y, got.Width, got.Height)
	}
	got.Screen, got.InitialPosition, got.X, got.Y, got.Width, got.Height = o.Screen, o.InitialPosition, o.X, o.Y, o.Width, o.Height
	if !reflect.DeepEqual(o, got) {
		t.Fatalf("placing changed another option:\n%+v\n%+v", o, got)
	}
	if got := placed(o, nil, desktop.Placement{Screen: 0, Width: 10, Height: 10}); !reflect.DeepEqual(o, got) {
		t.Fatal("placed without screens changed the options")
	}
}

// --version prints the version and returns before the data directory or the
// toolkit is touched, so the Linux package smoke test can run it in a
// container with no display (T10.4b2). Not parallel: it swaps os.Args and
// os.Stdout.
func TestVersionFlag(t *testing.T) {
	oldArgs, oldStdout, oldVersion := os.Args, os.Stdout, version
	t.Cleanup(func() { os.Args, os.Stdout, version = oldArgs, oldStdout, oldVersion })

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	// Nothing else may happen, whatever else is on the command line.
	data := filepath.Join(t.TempDir(), "must-not-exist")
	os.Args, os.Stdout, version = []string{"lumarack-desktop", "--version", "--data-dir", data}, w, "9.8.7-test"
	runErr := run()
	if _, err := os.Stat(data); !os.IsNotExist(err) {
		t.Errorf("--version touched the data directory: %v", err)
	}
	_ = w.Close()
	out, _ := io.ReadAll(r)
	if runErr != nil {
		t.Fatalf("run --version: %v", runErr)
	}
	if string(out) != "9.8.7-test\n" {
		t.Fatalf("--version printed %q, want %q", out, "9.8.7-test\n")
	}
}
