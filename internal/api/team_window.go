package api

import (
	"context"
	"net/http"
	"strings"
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
		// The socket ticket's own path is checked by its handler.
		return path == "/api/desktop/servers/"+id+"/web" || path == "/api/desktop/open-link" ||
			path == "/api/desktop/socket-ticket"
	}
	return false
}

func teamWindowGuard(windows DesktopWindows, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(wailsWindowName)
		if id == "" || !windows.IsTeam(id) {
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
