package api

import (
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// hostGuard rejects requests whose Host is not an allowed host, so a
// DNS-rebinding page cannot reach the server under a foreign name. It runs
// before routing and covers every path.
func hostGuard(allowed map[string]bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed[strings.ToLower(r.Host)] {
			writeError(w, http.StatusMisdirectedRequest, "This server does not answer for that host name. Add it to --allowed-hosts.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// originGuard rejects state-changing requests that do not come from one of
// the allowed origins. Browsers always send Origin on such requests; a
// missing, opaque ("null") or foreign Origin is refused. SameSite=Strict
// alone is not enough, because proxied BMC subdomains are same-site.
func originGuard(allowed map[string]bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if safeMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}
		if !allowedOrigin(r.Header.Get("Origin"), allowed) {
			writeError(w, http.StatusForbidden, "The request did not come from this site.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func safeMethod(m string) bool { return m == http.MethodGet || m == http.MethodHead }

// apiGuard applies to every /api/ request: state-changing requests must be
// JSON (a second CSRF layer, since cross-site forms cannot send it), and
// each request gets read and write deadlines, so a client sending its body
// slowly cannot hold the connection. Long-lived endpoints such as
// WebSockets extend their own deadlines.
func apiGuard(timeout time.Duration, now func() time.Time, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		start := now()
		// Not every ResponseWriter supports deadlines (test recorders do not).
		_ = rc.SetReadDeadline(start.Add(timeout))
		_ = rc.SetWriteDeadline(start.Add(timeout + 5*time.Second))

		if !safeMethod(r.Method) {
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mediaType != "application/json" {
				writeError(w, http.StatusUnsupportedMediaType, "Send the request as application/json.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func allowedOrigin(origin string, allowed map[string]bool) bool {
	if origin == "" || origin == "null" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return allowed[strings.ToLower(u.Host)]
}
