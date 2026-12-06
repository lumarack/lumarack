//go:build windows && desktop && production

// Command lumarack-desktop is the Lumarack desktop app for Windows (T8.D1):
// a Wails v3 window whose WebView2 is served the API and frontend in
// process, with no network listener. It needs the production tag: without
// it Wails turns devtools and the context menu on whatever the options say,
// so such a build gets the stub instead.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wailsapp/wails/v3/pkg/application"
	syswin "golang.org/x/sys/windows"

	"github.com/lumarack/lumarack/internal/desktop"
	"github.com/lumarack/lumarack/internal/desktopapp"
	"github.com/lumarack/lumarack/web"
)

func main() {
	if err := run(); err != nil {
		// A GUI binary has no console: show the error in a message box.
		title, _ := syswin.UTF16PtrFromString("Lumarack")
		text, _ := syswin.UTF16PtrFromString(err.Error())
		_, _ = syswin.MessageBox(0, text, title, syswin.MB_OK|syswin.MB_ICONERROR)
		os.Exit(1)
	}
}

func run() error {
	fs := flag.NewFlagSet("lumarack-desktop", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", `data directory, which must be private to you (default %LOCALAPPDATA%\Lumarack)`)
	removeData := fs.Bool("remove-data", false, "delete the default data directory and its Credential Manager key, then exit (the uninstaller's opt-in)")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return err
	}
	if *removeData {
		return removeDefaultData(*dataDir)
	}
	dir := *dataDir
	if dir == "" {
		var err error
		if dir, err = desktop.DefaultDataDir(); err != nil {
			return err
		}
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logOut := &lateWriter{}
	log := slog.New(slog.NewTextHandler(logOut, nil))
	// The loopback listener comes first, because the browser arguments name
	// its port (T8.D2 Decision 1). A second launch closes it as it exits
	// inside application.New, without touching the data directory.
	ln, err := desktop.ListenLoopback(ctx, 0, log)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()

	// application.New takes the single-instance lock and exits a second
	// launch, after focusing the first window. It runs before anything
	// touches the data directory, so a second launch never migrates, unseals,
	// marks scans interrupted or writes the log. The handler and the log are
	// filled in once the core is open, before the window loads.
	var handler atomic.Pointer[http.Handler]
	app := newApp(dir, ln.Port(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := handler.Load(); h != nil {
			(*h).ServeHTTP(w, r)
			return
		}
		http.Error(w, "Lumarack is starting.", http.StatusServiceUnavailable)
	}), log)

	if dir, err = desktop.PrepareDataDir(dir); err != nil {
		return err
	}
	logFile, err := desktopapp.OpenLog(dir)
	if err != nil {
		return err
	}
	defer func() { _ = logFile.Close() }()
	logOut.set(logFile)
	log.Info("starting lumarack desktop", "version", appVersion(), "data_dir", dir, "loopback_port", ln.Port())

	core, err := desktopapp.Open(ctx, desktopapp.Options{DataDir: dir, UI: web.UI(), Keychain: desktop.SystemKeychain(),
		Logger: log, Version: appVersion(), Listener: ln, OpenURL: desktop.OpenBrowser,
		OpenRelease: desktop.OpenReleasePage})
	if err != nil {
		log.Error("starting", "err", err)
		return err
	}
	defer core.Close()
	h := core.Handler()
	handler.Store(&h)

	if err := app.Run(); err != nil {
		log.Error("window", "err", err)
		return fmt.Errorf("the window could not be opened; is the WebView2 runtime installed? See %s",
			filepath.Join(dir, desktopapp.LogFileName))
	}
	log.Info("stopped")
	return nil
}

// removeDefaultData is the uninstaller's "Delete my data" (T8.D5 Decision
// 5). It touches only the default data directory, so a mistyped --data-dir
// can never point it at another folder, and it runs before anything opens
// the directory, so a running app (which keeps files in it open) makes it
// fail without deleting anything.
func removeDefaultData(dataDir string) error {
	if dataDir != "" {
		return errors.New("--remove-data removes only the default data directory; do not pass --data-dir")
	}
	dir, err := desktop.DefaultDataDir()
	if err != nil {
		return err
	}
	switch err := desktop.RemoveData(dir, desktop.SystemKeychain()); {
	case errors.Is(err, desktop.ErrDataInUse):
		return fmt.Errorf("your Lumarack data was not deleted: it is in use. It is still in %s; see docs/INSTALL.md, \"Uninstalling\"", dir)
	case err != nil:
		return fmt.Errorf("your Lumarack data was not deleted completely: %w", err)
	}
	return nil
}

// lateWriter discards until set: Wails needs its logger before the data
// directory, and so the log file, is ready.
type lateWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lateWriter) set(w io.Writer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.w = w
}

func (l *lateWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.w == nil {
		return len(p), nil
	}
	return l.w.Write(p)
}

// newApp builds the Wails application and its window (T8.D1 Decisions 2,
// 3 and 8); port is the loopback listener's (T8.D2 Decision 1).
func newApp(dir string, port int, handler http.Handler, log *slog.Logger) *application.App {
	var win *application.WebviewWindow
	app := application.New(application.Options{
		Name:     "Lumarack",
		Logger:   log,
		LogLevel: slog.LevelWarn,
		// The API, in process: no socket (Decision 2). No Wails services
		// are bound and the runtime routes are refused (Decision 3).
		Assets: application.AssetOptions{Handler: handler, Middleware: noWailsRuntime},
		Windows: application.WindowsOptions{
			WebviewUserDataPath: filepath.Join(dir, desktopapp.WebViewDirName),
			// No remote or local content, navigation or popup (T59).
			AdditionalBrowserArgs: desktopapp.BrowserArgs(port),
		},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: "lumarack-desktop-" + filepath.Base(desktop.KeychainTarget(dir)),
			// Anything a second launch sends is ignored: it only brings
			// the window back.
			OnSecondInstanceLaunch: func(application.SecondInstanceData) {
				if win != nil {
					win.Restore()
					win.Focus()
				}
			},
		},
	})
	deny := map[application.PermissionType]application.Permission{
		application.PermissionMicrophone:    application.PermissionDeny,
		application.PermissionCamera:        application.PermissionDeny,
		application.PermissionGeolocation:   application.PermissionDeny,
		application.PermissionNotifications: application.PermissionDeny,
		application.PermissionClipboardRead: application.PermissionDeny,
	}
	win = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:                      "Lumarack",
		Width:                      1280,
		Height:                     800,
		MinWidth:                   960,
		MinHeight:                  600,
		URL:                        "/",
		DevToolsEnabled:            false,
		DefaultContextMenuDisabled: true,
		EnableFileDrop:             false,
		Permissions:                deny,
		Windows: application.WindowsWindow{
			EnableSwipeGestures:     false,
			GeneralAutofillEnabled:  false,
			PasswordAutosaveEnabled: false,
		},
	})
	return app
}

// noWailsRuntime refuses every /wails/ path before Wails' own handlers see
// it: the runtime calls (/wails/runtime), its scripts, event payloads and
// streams. The frontend uses none of them, so script in the page can reach
// no Wails function, only the API's declared and permission-checked routes
// (T60).
func noWailsRuntime(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wails" || strings.HasPrefix(r.URL.Path, "/wails/") {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// version is set only by the release build's linker flags
// (-X main.version=1.1.0); a build from source falls back to build info.
var version string

func appVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "dev"
}
