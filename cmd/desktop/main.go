//go:build (windows || (linux && cgo && gtk3)) && desktop && production

// Command lumarack-desktop is the Lumarack desktop app (T8.D1, T10.4b1): a
// Wails v3 window (WebView2 on Windows, WebKitGTK on Linux) served the API
// and frontend in process. It needs the production tag: without it Wails
// turns devtools and the context menu on whatever the options say, so such
// a build gets the stub instead. What differs per platform is in
// platform_windows.go and platform_linux.go.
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
	"github.com/wailsapp/wails/v3/pkg/events"

	"github.com/lumarack/lumarack/internal/desktop"
	"github.com/lumarack/lumarack/internal/desktopapp"
	"github.com/lumarack/lumarack/web"
)

func main() {
	if err := run(); err != nil {
		showError(err)
		os.Exit(1)
	}
}

func run() error {
	fs := flag.NewFlagSet("lumarack-desktop", flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", dataDirHelp)
	removeData := fs.Bool("remove-data", false, removeDataHelp)
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return err
	}
	// Before anything touches the data directory or the toolkit, so the
	// package smoke test can run it with no display (T10.4b2).
	if *showVersion {
		_, err := fmt.Fprintln(os.Stdout, appVersion())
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
	// What a local shell inherits on Linux: the environment before the app
	// changes it.
	launchEnv := os.Environ()
	// Per-platform environment, before the toolkit starts (application.New).
	if err := prepareEnvironment(dir); err != nil {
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
	app, windows := newApp(dir, ln.Port(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := handler.Load(); h != nil {
			(*h).ServeHTTP(w, r)
			return
		}
		http.Error(w, "Lumarack is starting.", http.StatusServiceUnavailable)
	}), log)

	if dir, err = desktop.PrepareDataDir(dir); err != nil {
		return err
	}
	// Held for the app's lifetime so --remove-data refuses while it runs
	// (a no-op on Windows, which refuses the rename itself).
	lock, err := desktop.LockDataDir(dir)
	if err != nil {
		return err
	}
	defer lock.Release()
	if err := prepareWebViewDir(dir); err != nil {
		return err
	}
	logFile, err := desktopapp.OpenLog(dir)
	if err != nil {
		return err
	}
	defer func() { _ = logFile.Close() }()
	logOut.set(logFile)
	log.Info("starting lumarack desktop", "version", appVersion(), "data_dir", dir, "loopback_port", ln.Port())

	opts := desktopapp.Options{DataDir: dir, UI: web.UI(), Keychain: desktop.SystemKeychain(),
		Logger: log, Version: appVersion(), Listener: ln, OpenURL: desktop.OpenBrowser, OpenBMC: desktop.OpenBMC, OpenLink: desktop.OpenLink,
		OpenRelease: desktop.OpenReleasePage, OpenFolder: desktop.OpenFolder, Windows: windows, LaunchEnv: launchEnv}
	opts.ChooseFolder = chooseFolder(app)
	opts.Clipboard = clipboardText(pasteAsked(app), app.Clipboard.Text)
	platformCore(app, &opts)
	// The WebView's isolation beyond the window options (T59, T91); the app
	// does not run without it.
	if err := guardWebView(app, dir, ln.Port(), log); err != nil {
		return err
	}
	core, err := desktopapp.Open(ctx, opts)
	if err != nil {
		log.Error("starting", "err", err)
		return err
	}
	defer core.Close()
	h := core.Handler()
	handler.Store(&h)

	if err := app.Run(); err != nil {
		log.Error("window", "err", err)
		return fmt.Errorf("the window could not be opened; is %s installed? See %s",
			webViewRuntime, filepath.Join(dir, desktopapp.LogFileName))
	}
	log.Info("stopped")
	return nil
}

// The native confirmation for turning local terminals on (R0.11).
const (
	localTerminalTitle    = "Turn on the local terminal?"
	localTerminalQuestion = "Lumarack will be able to open shells on this computer, with your rights: " +
		"PowerShell, Command Prompt and the others it finds. Whoever can use this Lumarack window can then " +
		"run commands here.\n\nAccept only if you just asked for this."
)

// chooseFolder is the native folder dialog of the file view (R0.11, T126):
// what the user picks in it is the only way a folder of this computer
// becomes visible to the app's page.
func chooseFolder(app *application.App) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		dir, err := app.Dialog.OpenFile().SetTitle("Choose a folder to show in Lumarack").
			CanChooseDirectories(true).CanChooseFiles(false).PromptForSingleSelection()
		// Windows reports a closed dialog as an error.
		if err != nil && strings.Contains(err.Error(), "cancelled by user") {
			return "", nil
		}
		return dir, err
	}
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

// newApp builds the Wails application and its main window (T8.D1
// Decisions 2, 3 and 8); port is the loopback listener's (T8.D2 Decision
// 1). The returned tracker opens the secondary windows (T9.2c).
func newApp(dir string, port int, handler http.Handler, log *slog.Logger) (*application.App, *desktop.Windows) {
	var main *application.WebviewWindow
	opts := application.Options{
		Name:     "Lumarack",
		Logger:   log,
		LogLevel: slog.LevelWarn,
		// The API, in process: no socket (Decision 2). No Wails services
		// are bound and the runtime routes are refused (Decision 3).
		Assets: application.AssetOptions{Handler: handler, Middleware: func(next http.Handler) http.Handler {
			return platformMiddleware(noWailsRuntime(next))
		}},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: "lumarack-desktop-" + filepath.Base(desktop.KeychainTarget(dir)),
			// Anything a second launch sends is ignored: it only brings
			// the main window back.
			OnSecondInstanceLaunch: func(application.SecondInstanceData) {
				if main != nil {
					main.Restore()
					main.Focus()
				}
			},
		},
	}
	platformAppOptions(&opts, dir, port)
	app := application.New(opts)
	windows := desktop.NewWindows(func(id, url string, place *desktop.Placement, closed func()) (desktop.Window, error) {
		o := windowOptions(id, url, nextScreen(app, main))
		if place != nil {
			o = placed(o, app.Screen.GetAll(), *place)
		}
		win := newWindow(app, o)
		win.OnWindowEvent(events.Common.WindowClosing, func(*application.WindowEvent) { closed() })
		return placedWindow{win: win, app: app}, nil
	})
	main = newWindow(app, windowOptions(desktop.MainWindowID, "/", nil))
	// Closing the main window closes the others, and the app ends with
	// the last.
	main.OnWindowEvent(events.Common.WindowClosing, func(*application.WindowEvent) { windows.Shutdown() })
	return app, windows
}

// newWindow is the one constructor of every window, main and secondary
// (T9.2 Decision 4).
func newWindow(app *application.App, o application.WebviewWindowOptions) *application.WebviewWindow {
	return app.Window.NewWithOptions(o)
}

// windowOptions are the options of every window. A secondary window
// differs from the main one only in its name, its URL (built by
// desktop.WindowURL) and the screen it opens on (TestWindowOptions).
// Devtools, the context menu, file drop, swipe navigation and autofill
// are off, and every permission is denied (T59), reading the clipboard
// included: a paste with the right mouse button goes through clipboardText
// (T176). The per-platform fields are set by platformWindowOptions.
func windowOptions(name, url string, screen *application.Screen) application.WebviewWindowOptions {
	o := application.WebviewWindowOptions{
		Name:                       name,
		Title:                      "Lumarack",
		Width:                      1280,
		Height:                     800,
		MinWidth:                   960,
		MinHeight:                  600,
		URL:                        startURL(url),
		Screen:                     screen,
		InitialPosition:            application.WindowCentered,
		DevToolsEnabled:            false,
		DefaultContextMenuDisabled: true,
		EnableFileDrop:             false,
		Permissions: map[application.PermissionType]application.Permission{
			application.PermissionMicrophone:    application.PermissionDeny,
			application.PermissionCamera:        application.PermissionDeny,
			application.PermissionGeolocation:   application.PermissionDeny,
			application.PermissionNotifications: application.PermissionDeny,
			application.PermissionClipboardRead: application.PermissionDeny,
		},
	}
	platformWindowOptions(&o)
	return o
}

// placed is o at a saved layout's placement (T9.2d), clamped to the
// screens there are now (desktop.Place): only the screen, the position
// and the size change (TestPlacedOptions). Without screens, o is kept.
func placed(o application.WebviewWindowOptions, screens []*application.Screen, p desktop.Placement) application.WebviewWindowOptions {
	i, r, ok := desktop.Place(p, workAreas(screens), o.MinWidth, o.MinHeight)
	if !ok {
		return o
	}
	o.Screen = screens[i]
	// With WindowXY and a screen, X and Y are relative to its work area.
	o.InitialPosition = application.WindowXY
	o.X, o.Y, o.Width, o.Height = r.X, r.Y, r.Width, r.Height
	return o
}

func workAreas(screens []*application.Screen) []desktop.Rect {
	out := make([]desktop.Rect, len(screens))
	for i, s := range screens {
		out[i] = desktop.Rect{X: s.WorkArea.X, Y: s.WorkArea.Y, Width: s.WorkArea.Width, Height: s.WorkArea.Height}
	}
	return out
}

// placedWindow is a secondary window that reports where it is, for a
// saved layout.
type placedWindow struct {
	win *application.WebviewWindow
	app *application.App
}

func (w placedWindow) Close() { w.win.Close() }

func (w placedWindow) Placement() (desktop.Placement, bool) {
	b := w.win.Bounds()
	return desktop.PlacementOf(desktop.Rect{X: b.X, Y: b.Y, Width: b.Width, Height: b.Height}, workAreas(w.app.Screen.GetAll()))
}

// nextScreen is the screen beside the main window's (desktop.NextScreen),
// or nil to centre on the main window's screen.
func nextScreen(app *application.App, main *application.WebviewWindow) *application.Screen {
	screens := app.Screen.GetAll()
	if main == nil || len(screens) == 0 {
		return nil
	}
	rects := make([]desktop.Rect, len(screens))
	for i, s := range screens {
		rects[i] = desktop.Rect{X: s.Bounds.X, Y: s.Bounds.Y, Width: s.Bounds.Width, Height: s.Bounds.Height}
	}
	b := main.Bounds()
	if i := desktop.NextScreen(desktop.Rect{X: b.X, Y: b.Y, Width: b.Width, Height: b.Height}, rects); i >= 0 {
		return screens[i]
	}
	return nil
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
