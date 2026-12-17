package webkitguard

import "net/http"

// WithOrigin adds the app's Origin to a state-changing in-process request
// that has none. WebKitGTK sends no Origin header on a same-origin POST to
// the wails: scheme (checked on WebKitGTK 2.52: only Referer), and the API
// refuses a state-changing request without one (originGuard, T19).
//
// This is not a weakening of that check: the in-process path is reachable
// only by the app's own WebView, whose navigations, frames and subresources
// the guard limits to the app's origin, so every request here is the app's;
// and an Origin that is present is never touched, so a foreign one is still
// refused by the API. The default browser and other local processes reach
// only the loopback listener, which never calls this.
func WithOrigin(origin string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Origin")) == 0 && r.Method != http.MethodGet && r.Method != http.MethodHead {
			r.Header.Set("Origin", origin)
		}
		next.ServeHTTP(w, r)
	})
}
