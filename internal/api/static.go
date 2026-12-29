package api

import (
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

const (
	indexPage    = "index.html"
	fallbackPage = "200.html"
	immutableDir = "_app/immutable/"
)

const (
	// strictCSP applies to every response that is not an app page: assets,
	// SVGs, JSON, error bodies. Nothing in them may run script or be framed.
	strictCSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; sandbox"
	// pageCSP is sent with the HTML entry pages and covers what a <meta> CSP
	// cannot. Script and style sources are restricted by the hashed meta CSP
	// that SvelteKit writes into each page; browsers enforce both.
	pageCSP = "frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'"
)

// contentTypes is fixed so that responses do not depend on the host's MIME
// configuration; anything else is served as application/octet-stream.
var contentTypes = map[string]string{
	".html":  "text/html; charset=utf-8",
	".js":    "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".json":  "application/json",
	".svg":   "image/svg+xml",
	".png":   "image/png",
	".ico":   "image/x-icon",
	".ttf":   "font/ttf",
	".woff2": "font/woff2",
	".txt":   "text/plain; charset=utf-8",
	".wasm":  "application/wasm",
}

const notBuiltPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Lumarack</title></head>
<body><p>The web UI is not built into this binary. Run <code>make web</code>, then <code>make build</code>.</p></body></html>
`

// securityHeaders sets safe defaults on every response. Handlers loosen only
// what they must: the static handler sets caching for assets and pageCSP for
// the HTML entry pages.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", strictCSP)
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// hstsValue tells browsers to use HTTPS only for this host for a year. No
// includeSubDomains: the operator's other subdomains are not ours to pin.
const hstsValue = "max-age=31536000"

// hsts adds Strict-Transport-Security when the client reached the server
// over HTTPS: the server's own TLS, or a trusted proxy that says so.
func hsts(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requestClient(r).https {
			w.Header().Set("Strict-Transport-Security", hstsValue)
		}
		next.ServeHTTP(w, r)
	})
}

// staticHandler serves the single-page app from ui. Existing files are served
// as they are; paths without a file extension fall back to the SPA entry page
// so the client router can handle them; missing assets and directories are
// 404, so there are no directory listings.
func staticHandler(ui fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" {
			name = indexPage
		}

		if isFile(ui, name) {
			serveFile(w, r, ui, name)
			return
		}
		if path.Ext(name) != "" && name != indexPage {
			http.NotFound(w, r)
			return
		}

		for _, page := range []string{fallbackPage, indexPage} {
			if isFile(ui, page) {
				serveFile(w, r, ui, page)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(notBuiltPage))
		}
	})
}

func isFile(ui fs.FS, name string) bool {
	info, err := fs.Stat(ui, name)
	return err == nil && info.Mode().IsRegular()
}

func serveFile(w http.ResponseWriter, r *http.Request, ui fs.FS, name string) {
	if strings.HasPrefix(name, immutableDir) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}

	f, err := ui.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = f.Close() }()

	contentType, known := contentTypes[path.Ext(name)]
	if !known {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	if name == indexPage || name == fallbackPage {
		w.Header().Set("Content-Security-Policy", pageCSP)
	}

	content, ok := f.(io.ReadSeeker)
	info, statErr := f.Stat()
	if !ok || statErr != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	// ServeContent handles HEAD and Range and keeps the Content-Type set above.
	// Unlike ServeFile it never redirects or lists directories.
	http.ServeContent(w, r, name, info.ModTime(), content)
}
