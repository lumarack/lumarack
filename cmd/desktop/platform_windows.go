//go:build windows && desktop && production

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"

	"github.com/wailsapp/wails/v3/pkg/application"
	syswin "golang.org/x/sys/windows"

	"github.com/lumarack/lumarack/internal/desktopapp"
)

const (
	dataDirHelp    = `data directory, which must be private to you (default %LOCALAPPDATA%\Lumarack)`
	removeDataHelp = "delete the default data directory and its Credential Manager key, then exit (the uninstaller's opt-in)"

	// webViewRuntime is what the window needs, for the error when it
	// cannot be opened.
	webViewRuntime = "the WebView2 runtime"
)

// showError shows err in a message box: a GUI binary has no console.
func showError(err error) {
	title, _ := syswin.UTF16PtrFromString("Lumarack")
	text, _ := syswin.UTF16PtrFromString(err.Error())
	_, _ = syswin.MessageBox(0, text, title, syswin.MB_OK|syswin.MB_ICONERROR)
}

// The Windows WebView is isolated by the browser arguments and needs no
// environment or extra directory.
func prepareEnvironment(string) error { return nil }
func prepareWebViewDir(string) error  { return nil }

func guardWebView(*application.App, string, int, *slog.Logger) error { return nil }

// platformAppOptions sets WebView2's data folder and its isolation: no
// remote or local content, navigation or popup (T59). The arguments are the
// application's, so every window has them.
func platformAppOptions(o *application.Options, dir string, port int) {
	o.Windows = application.WindowsOptions{
		WebviewUserDataPath:   filepath.Join(dir, desktopapp.WebViewDirName),
		AdditionalBrowserArgs: desktopapp.BrowserArgs(port),
	}
}

func platformWindowOptions(o *application.WebviewWindowOptions) {
	o.Windows = application.WindowsWindow{
		EnableSwipeGestures:     false,
		GeneralAutofillEnabled:  false,
		PasswordAutosaveEnabled: false,
	}
}

// startURL is the window's start URL: a path, which Wails resolves against
// http://wails.localhost.
func startURL(rel string) string { return rel }

// platformCore leaves the Windows defaults: origin http://wails.localhost,
// the terminal's socket through the host mapping, the WebView's own Save As.
func platformCore(_ *application.App, o *desktopapp.Options) {
	o.ConfirmLocalTerminal = confirmLocalTerminal
}

// confirmLocalTerminal asks in a Windows message box, which script in the
// page cannot answer (T111). "No" is the default button.
func confirmLocalTerminal(context.Context) (bool, error) {
	title, err := syswin.UTF16PtrFromString(localTerminalTitle)
	if err != nil {
		return false, err
	}
	text, err := syswin.UTF16PtrFromString(localTerminalQuestion)
	if err != nil {
		return false, err
	}
	// The box belongs to the app's window when that is in front.
	owner := syswin.GetForegroundWindow()
	var pid uint32
	if owner != 0 {
		if _, err := syswin.GetWindowThreadProcessId(owner, &pid); err != nil || pid != syswin.GetCurrentProcessId() {
			owner = 0
		}
	}
	const idYes = 6
	ret, err := syswin.MessageBox(owner, text, title,
		syswin.MB_YESNO|syswin.MB_ICONWARNING|syswin.MB_DEFBUTTON2|syswin.MB_SETFOREGROUND|syswin.MB_TASKMODAL)
	if ret == 0 {
		return false, fmt.Errorf("showing the confirmation: %w", err)
	}
	return ret == idYes, nil
}

// platformMiddleware: WebView2 sends the Origin header itself.
func platformMiddleware(next http.Handler) http.Handler { return next }
