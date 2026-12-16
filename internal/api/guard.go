package api

import (
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// originGuard rejects state-changing requests that do not come from one of
// the allowed origins. Browsers always send Origin on such requests; a
// missing, opaque ("null") or foreign Origin is refused. SameSite=Strict
// alone is not enough, because proxied BMC subdomains are same-site.
func originGuard(o origins, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if safeMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}
		if !o.allowedOrigin(r.Header.Get("Origin")) {
			writeError(w, http.StatusForbidden, "The request did not come from this site.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// rawBodyPath reports whether a request to path takes a raw file body: a
// POST to a workspace's import preview and import (T6.1b), or a PUT of a
// runbook's attached file (T10.2a).
func rawBodyPath(method, path string) bool {
	rest, ok := strings.CutPrefix(path, "/api/workspaces/")
	if !ok {
		return false
	}
	ws, tail, ok := strings.Cut(rest, "/")
	if !ok || ws == "" {
		return false
	}
	switch method {
	case http.MethodPost:
		return tail == "import" || tail == "import/preview"
	case http.MethodPut:
		parts := strings.Split(tail, "/")
		return len(parts) == 4 && parts[0] == "runbooks" && parts[1] != "" && parts[2] == "files" && parts[3] != ""
	}
	return false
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
			// A raw file upload is application/octet-stream, which a
			// cross-site form cannot send either.
			raw := mediaType == "application/octet-stream" && rawBodyPath(r.Method, r.URL.Path)
			if err != nil || (mediaType != "application/json" && !raw) {
				writeError(w, http.StatusUnsupportedMediaType, "Send the request as application/json.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// origins holds the exact origins the server accepts: one scheme and the
// allowed hosts, each as lower-case host:port (T1.7b).
type origins struct {
	// scheme is "https" with TLS or a trusted proxy, "http" on a loopback
	// listen address without either, and empty otherwise, which accepts
	// no Origin.
	scheme string
	hosts  map[string]bool
}

// newOrigins builds the accepted origins. An allowed host without a port
// means the scheme's default port.
func newOrigins(scheme string, allowedHosts []string) origins {
	o := origins{scheme: scheme, hosts: map[string]bool{}}
	for _, h := range allowedHosts {
		if c, ok := canonicalHost(strings.TrimSpace(h), o.hostScheme()); ok {
			o.hosts[c] = true
		}
	}
	return o
}

// hostScheme is the scheme whose default port completes a Host without
// one.
func (o origins) hostScheme() string {
	if o.scheme == "" {
		return "http"
	}
	return o.scheme
}

func (o origins) allowedHost(host string) bool {
	c, ok := canonicalHost(host, o.hostScheme())
	return ok && o.hosts[c]
}

// allowedOrigin reports whether origin matches the scheme, host and port of
// an allowed origin exactly.
func (o origins) allowedOrigin(origin string) bool {
	if origin == "" || origin == "null" || o.scheme == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != o.scheme || u.Opaque != "" || u.Host == "" ||
		u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return false
	}
	return o.allowedHost(u.Host)
}

// canonicalHost returns host as lower-case host:port, with the scheme's
// default port when it has none. An empty host or port is invalid.
func canonicalHost(host, scheme string) (string, bool) {
	host = strings.ToLower(host)
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		name, port = host, defaultPort(scheme)
		if strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]") {
			name = name[1 : len(name)-1]
		}
	}
	if name == "" || port == "" || strings.ContainsAny(name, "[]") {
		return "", false
	}
	return net.JoinHostPort(name, port), true
}

func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}
