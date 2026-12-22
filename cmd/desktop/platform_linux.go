//go:build linux && cgo && gtk3 && desktop && production

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/lumarack/lumarack/assets/logo"
	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/desktop/webkitguard"
	"github.com/lumarack/lumarack/internal/desktopapp"
)

const (
	dataDirHelp    = "data directory, which must be private to you (default $XDG_DATA_HOME/lumarack, else ~/.local/share/lumarack)"
	removeDataHelp = "delete the default data directory and its Secret Service key, then exit"

	// appOrigin is the origin the app's pages have. Wails' own default on
	// WebKitGTK is wails://localhost, the origin of every Wails app of the
	// same user; the app loads from its own host instead, so that origin
	// is its alone (T91). Wails serves any host of the wails scheme.
	appOrigin = "wails://wails"

	// applicationID is the GTK application id and, through the program
	// name, the Wayland app_id and X11 class: the .desktop file of the
	// package (T10.4b2) names it in StartupWMClass.
	applicationID = "io.github.lumarack.Desktop"

	// webViewRuntime is what the window needs, for the error when it
	// cannot be opened.
	webViewRuntime = "WebKitGTK 4.1"
)

// showError writes err to stderr: a launcher shows nothing, but a terminal
// or the journal does, and the log file in the data directory has the rest.
func showError(err error) {
	fmt.Fprintln(os.Stderr, "lumarack-desktop:", err)
}

func webviewDir(dir string) string { return filepath.Join(dir, desktopapp.WebViewDirName) }

// prepareEnvironment points the XDG data and cache directories into the
// data directory before GTK starts, because GLib reads them once: nothing
// WebKit, GTK or Mesa write then lands in a shared or world-readable cache
// (T92). Child processes get their own minimal environment (open_unix.go).
func prepareEnvironment(dir string) error {
	env, err := webkitguard.Environment(webviewDir(dir))
	if err != nil {
		return err
	}
	for k, v := range env {
		if err := os.Setenv(k, v); err != nil {
			return fmt.Errorf("setting %s: %w", k, err)
		}
	}
	return nil
}

// prepareWebViewDir creates the directories the variables name, mode 0700,
// once the data directory is private.
func prepareWebViewDir(dir string) error { return webkitguard.MakeDirs(webviewDir(dir)) }

// guardWebView arms the WebKitGTK isolation (T59, T91) on every window
// before the app runs. If it cannot hold, the app quits.
func guardWebView(app *application.App, dir string, port int, log *slog.Logger) error {
	return webkitguard.Install(webkitguard.Policy{Origin: appOrigin, Port: port}, webviewDir(dir), func(err error) {
		log.Error("webview isolation failed; quitting", "err", err)
		fmt.Fprintln(os.Stderr, "lumarack-desktop:", err)
		app.Quit()
	})
}

func platformAppOptions(o *application.Options, _ string, _ int) {
	o.Linux = application.LinuxOptions{ApplicationID: applicationID, ProgramName: applicationID}
	// The windows' own icon (X11 and window lists). Under Wayland GNOME
	// takes the dock icon from the .desktop file named after applicationID.
	o.Icon = logo.PNG()
}

// platformWindowOptions: WebKitGTK's windows have no platform fields to
// turn off (gestures, autofill and permissions are in the guard); keep this
// empty so every window stays equal (TestWindowOptions).
func platformWindowOptions(*application.WebviewWindowOptions) {}

// startURL resolves a path against the app's own origin.
func startURL(rel string) string { return appOrigin + rel }

// platformCore sets what WebKit needs and WebView2 does not: the app's
// origin, terminal sockets straight to the loopback listener and the Go-side
// Save panel (T10.4 Decisions 5 and 6).
func platformCore(app *application.App, o *desktopapp.Options) {
	o.Origin = appOrigin
	o.DirectSockets = true
	o.SaveDialog = saveDialog(app)
	o.ConfirmLocalTerminal = confirmLocalTerminal(app)
}

// confirmLocalTerminal asks in a GTK dialog, which script in the page cannot
// answer (T111). "Cancel" is the default button.
func confirmLocalTerminal(app *application.App) func(context.Context) (bool, error) {
	return func(context.Context) (bool, error) {
		answer := make(chan bool, 1)
		d := app.Dialog.Question().SetTitle(localTerminalTitle).SetMessage(localTerminalQuestion)
		yes := d.AddButton("Turn on")
		yes.OnClick(func() { answer <- true })
		no := d.AddButton("Cancel")
		no.OnClick(func() { answer <- false })
		d.SetDefaultButton(no).SetCancelButton(no)
		d.Show()
		return <-answer, nil
	}
}

// savePanel is the native pieces of the Save panel, replaced in tests.
type savePanel struct {
	pick    func(name string) (string, error)
	exists  func(path string) bool
	confirm func(path string) bool
}

// saveDialog is api.SaveDialog on the native GTK panel. GTK's chooser, as
// Wails builds it, does not ask before replacing a file, so a chosen file
// that exists is confirmed here.
func saveDialog(app *application.App) api.SaveDialog {
	return savePanel{
		pick: func(name string) (string, error) {
			return app.Dialog.SaveFile().SetFilename(name).CanCreateDirectories(true).PromptForSingleSelection()
		},
		exists: func(p string) bool { _, err := os.Lstat(p); return err == nil },
		confirm: func(p string) bool {
			answer := make(chan bool, 1)
			d := app.Dialog.Question().SetTitle("Replace file?").
				SetMessage(fmt.Sprintf("%q already exists. Replace it with the export?", filepath.Base(p)))
			yes := d.AddButton("Replace")
			yes.OnClick(func() { answer <- true })
			no := d.AddButton("Cancel")
			no.OnClick(func() { answer <- false })
			d.SetDefaultButton(no).SetCancelButton(no)
			d.Show()
			return <-answer // GTK always answers: a closed dialog maps to Cancel
		},
	}.dialog
}

func (p savePanel) dialog(ctx context.Context, name string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	path, err := p.pick(name)
	if err != nil {
		return "", fmt.Errorf("save panel: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if path == "" {
		return "", nil // cancelled
	}
	if p.exists(path) && !p.confirm(path) {
		return "", nil
	}
	return path, nil
}

// platformMiddleware gives in-process state-changing requests the Origin
// WebKitGTK leaves out (webkitguard.WithOrigin).
func platformMiddleware(next http.Handler) http.Handler {
	return webkitguard.WithOrigin(appOrigin, next)
}
