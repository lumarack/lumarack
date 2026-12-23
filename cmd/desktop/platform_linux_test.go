//go:build linux && cgo && gtk3 && desktop && production

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/lumarack/lumarack/internal/desktop/webkitguard"
)

// checkPlatformOptions: every window loads from the app's own origin, not
// Wails' default wails://localhost (the origin of any Wails app of the same
// user, T91), and sets no Linux-only field that could differ per window.
func checkPlatformOptions(t *testing.T, o application.WebviewWindowOptions) {
	t.Helper()
	if o.URL != "wails://wails/" {
		t.Fatalf("start URL %q", o.URL)
	}
	if !reflect.DeepEqual(o.Linux, application.LinuxWindow{}) {
		t.Fatalf("Linux window options: %+v", o.Linux)
	}
}

func TestStartURL(t *testing.T) {
	t.Parallel()
	if got := startURL("/popout?w=abc"); got != "wails://wails/popout?w=abc" {
		t.Fatal(got)
	}
	if err := (webkitguard.Policy{Origin: appOrigin, Port: 1}).Validate(); err != nil {
		t.Fatal(err)
	}
	// Every URL the windows are given is allowed by the guard's policy.
	p := webkitguard.Policy{Origin: appOrigin, Port: 1}
	for _, rel := range []string{"/", "/popout?w=abcdefghij012345"} {
		if !p.AllowedURI(startURL(rel)) {
			t.Errorf("%s is not allowed by the guard", startURL(rel))
		}
	}
}

func TestPrepareEnvironment(t *testing.T) { // not parallel: sets the environment
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", "/elsewhere/data")
	t.Setenv("XDG_CACHE_HOME", "/elsewhere/cache")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/unused") // CI has no session bus
	if err := prepareEnvironment(dir); err != nil {
		t.Fatal(err)
	}
	wv := filepath.Join(dir, "webview")
	if got := os.Getenv("XDG_DATA_HOME"); got != filepath.Join(wv, "xdg-data") {
		t.Errorf("XDG_DATA_HOME = %q", got)
	}
	if got := os.Getenv("XDG_CACHE_HOME"); got != filepath.Join(wv, "xdg-cache") {
		t.Errorf("XDG_CACHE_HOME = %q", got)
	}
	if _, err := os.Stat(wv); err == nil {
		t.Error("prepareEnvironment created a directory before the data directory is private")
	}
	if err := prepareWebViewDir(dir); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(wv, "xdg-cache")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("xdg-cache: %v %v", fi, err)
	}
}

// An in-process POST gets the app's Origin; the runtime stays refused.
func TestPlatformMiddleware(t *testing.T) {
	t.Parallel()
	var origin string
	h := platformMiddleware(noWailsRuntime(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		origin = r.Header.Get("Origin")
	})))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/x", nil))
	if origin != "wails://wails" {
		t.Fatalf("Origin %q", origin)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/wails/runtime", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("/wails/runtime: %d", rec.Code)
	}
}

// The panel opens in the last folder, in Downloads or in the home folder.
func TestSaveFolder(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if got := saveFolder("/no/such/folder"); got != home {
		t.Errorf("without Downloads: %q", got)
	}
	downloads := filepath.Join(home, "Downloads")
	if err := os.Mkdir(downloads, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := saveFolder(""); got != downloads {
		t.Errorf("first: %q", got)
	}
	if got := saveFolder(home); got != home {
		t.Errorf("last used: %q", got)
	}
}

func TestSessionBus(t *testing.T) {
	run := t.TempDir()
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	t.Setenv("XDG_RUNTIME_DIR", run)
	t.Setenv("PATH", run)
	if sessionBus() || prepareEnvironment(t.TempDir()) == nil {
		t.Error("a missing bus is not noticed")
	}
	if err := os.WriteFile(filepath.Join(run, "bus"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !sessionBus() {
		t.Error("the bus of the runtime directory is not found")
	}
}

func TestSavePanel(t *testing.T) {
	t.Parallel()
	picked := func(path string, err error) func(string) (string, error) {
		return func(string) (string, error) { return path, err }
	}
	yes, no := func(string) bool { return true }, func(string) bool { return false }
	missing, present := func(string) bool { return false }, func(string) bool { return true }
	cancelled, boom := context.WithCancel(context.Background())
	boom()
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		p       savePanel
		want    string
		wantErr bool
	}{
		{"new file", context.Background(), savePanel{picked("/home/u/x.json", nil), missing, no}, "/home/u/x.json", false},
		{"cancel", context.Background(), savePanel{picked("", nil), missing, yes}, "", false},
		{"replace confirmed", context.Background(), savePanel{picked("/home/u/x.json", nil), present, yes}, "/home/u/x.json", false},
		{"replace refused", context.Background(), savePanel{picked("/home/u/x.json", nil), present, no}, "", false},
		{"panel error", context.Background(), savePanel{picked("", errors.New("boom")), missing, yes}, "", true},
		{"context done", cancelled, savePanel{picked("/x", nil), missing, yes}, "", true},
	} {
		got, err := tc.p.dialog(tc.ctx, "export.json")
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("%s: (%q, %v), want (%q, err=%v)", tc.name, got, err, tc.want, tc.wantErr)
		}
	}
}

// The dock shows the icon of the .desktop file whose name is the window's
// app ID; the windows themselves get the same mark.
func TestApplicationIcon(t *testing.T) {
	t.Parallel()
	var o application.Options
	platformAppOptions(&o, "", 0)
	if o.Linux.ApplicationID != applicationID || o.Linux.ProgramName != applicationID || len(o.Icon) == 0 {
		t.Fatalf("app ID %q, program %q, %d icon bytes", o.Linux.ApplicationID, o.Linux.ProgramName, len(o.Icon))
	}
	entry, err := os.ReadFile("../../packaging/linux/" + applicationID + ".desktop")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"Icon=" + applicationID, "StartupWMClass=" + applicationID} {
		if !strings.Contains(string(entry), line) {
			t.Errorf("the .desktop file lacks %q", line)
		}
	}
	nfpm, err := os.ReadFile("../../packaging/linux/nfpm.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if want := "/usr/share/icons/hicolor/scalable/apps/" + applicationID + ".svg"; !strings.Contains(string(nfpm), want) {
		t.Errorf("the packages do not install %s", want)
	}
}
