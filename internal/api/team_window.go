package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/lumarack/lumarack/internal/desktop"
)

// A team window is the app's own page, with the same origin and local session
// as the main window, so that it has no feature of this computer is enforced
// here and not only in the page (T141, T142). Wails names the window of every
// request from the webview itself, over whatever the page set.

// wailsWindowName is the header Wails sets on a named window's requests.
const wailsWindowName = "X-Wails-Window-Name"

type teamWindowKey struct{}

// teamWindowFrom is the team server whose window asks, "" for any other.
func teamWindowFrom(ctx context.Context) string {
	id, _ := ctx.Value(teamWindowKey{}).(string)
	return id
}

// teamWindowMay says whether the window of server id may ask for path.
func teamWindowMay(method, path, id string) bool {
	switch {
	case !strings.HasPrefix(path, "/api/"):
		return true
	case strings.HasPrefix(path, "/api/desktop/team/"+id+"/"):
		return true
	case method == http.MethodGet && path == "/api/desktop/servers":
		return true
	case method == http.MethodPost:
		// The paths in a socket ticket and in a save are checked by their
		// handlers.
		return path == "/api/desktop/servers/"+id+"/web" || path == "/api/desktop/open-link" ||
			path == "/api/desktop/socket-ticket" ||
			path == "/api/desktop/save" ||
			// A paste into a team server's terminal (T176).
			path == "/api/desktop/clipboard"
	}
	return false
}

func teamWindowGuard(windows DesktopWindows, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The loopback listener's sockets name no window; their ticket was
		// issued to one that was checked here.
		if ticketedUpgrade(r) {
			next.ServeHTTP(w, r)
			return
		}
		id := r.Header.Get(wailsWindowName)
		if !windows.IsTeam(id) {
			// Once a team window has been open, a request that names no
			// window of the app's own is refused: Wails leaves the name out
			// for a window that is closing, and the page could set its own.
			if strings.HasPrefix(r.URL.Path, "/api/") && windows.HasTeam() &&
				id != desktop.MainWindowID && !windows.Owns(id) {
				writeError(w, http.StatusForbidden, "This window is not one of Lumarack’s.")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if !teamWindowMay(r.Method, r.URL.Path, id) {
			writeError(w, http.StatusForbidden, "This window works with a team server only.")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), teamWindowKey{}, id)))
	})
}
