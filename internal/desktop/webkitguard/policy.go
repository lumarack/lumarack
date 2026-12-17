// Package webkitguard is the WebKitGTK half of the desktop's WebView
// isolation (T59, T91): what WebView2's browser switches do on Windows is
// done here with blocking mechanisms on the native WebKitWebView, because
// Wails v3 exposes none of these hooks on Linux.
//
// This file is the pure-Go part (no cgo): the policy itself, which the cgo
// part (guard_gtk3.go) applies and which tests check on any platform.
package webkitguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	// DeadProxy is the proxy every WebView request that is not the app's
	// own goes through: a name that never resolves (RFC 6761 .invalid), so
	// nothing leaves the machine and no local listener can stand in for it.
	DeadProxy = "http://proxy.invalid:9"
	// ProxyIgnoreHost is the only host the proxy does not apply to: the
	// loopback listener the terminal's WebSocket upgrade goes to
	// (T8.D2, T91). "localhost" and "[::1]" stay behind the dead proxy.
	ProxyIgnoreHost = "127.0.0.1"
	// FilterID names the content filter in its store.
	FilterID = "lumarack-isolation"
)

// ErrUnsupported is returned by Install where the WebKitGTK guard is not
// built in (no cgo, no gtk3 tag, not Linux).
var ErrUnsupported = errors.New("the WebKitGTK guard needs a Linux build with cgo and -tags gtk3")

var originPattern = regexp.MustCompile(`^wails://[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

// Policy says which origin and loopback port the WebView may load from.
type Policy struct {
	// Origin is the app's origin, "wails://<host>": the only scheme and
	// host a navigation, a frame or a subresource may use.
	Origin string
	// Port is the loopback listener's port: the one place a WebSocket may
	// connect to (ws://127.0.0.1:<port>/).
	Port int
}

// Validate refuses an origin that is not a plain wails:// host or a port
// outside 1..65535: a policy that would allow more than the app is refused,
// not trimmed.
func (p Policy) Validate() error {
	if !originPattern.MatchString(p.Origin) {
		return fmt.Errorf("webview origin %q must be wails://<lower-case host>", p.Origin)
	}
	if p.Port < 1 || p.Port > 65535 {
		return fmt.Errorf("loopback port %d out of range", p.Port)
	}
	return nil
}

// AllowedURI reports whether a navigation, frame or response URL is the
// app's own: scheme and host exactly the origin's (nothing is allowed on
// the loopback port by navigation: only the WebSocket filter rule is).
// Everything else, including about:, data:, blob:, file: and every other
// host, is refused. It is called for every policy decision.
func (p Policy) AllowedURI(raw string) bool {
	if raw != p.Origin && !strings.HasPrefix(raw, p.Origin+"/") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil {
		return false
	}
	return u.Scheme+"://"+u.Host == p.Origin
}

type rule struct {
	Trigger struct {
		URLFilter string `json:"url-filter"`
		// Content-blocker filters ignore case unless told otherwise, and a
		// wails: host keeps its case, so wails://WAILS/ would pass.
		CaseSensitive bool `json:"url-filter-is-case-sensitive"`
	} `json:"trigger"`
	Action struct {
		Type string `json:"type"`
	} `json:"action"`
}

func newRule(filter, action string) rule {
	var r rule
	r.Trigger.URLFilter = filter
	r.Trigger.CaseSensitive = true
	r.Action.Type = action
	return r
}

// FilterRules is the WebKit content-blocker rule list for subresources
// (images, scripts, styles, frames, fetch, XHR, WebSocket, prefetch and
// the rest): block everything, then lift the block for the app's own
// origin and the one loopback WebSocket. The same rules, with the same
// meaning, go to WKContentRuleList on macOS (T10.4c).
func (p Policy) FilterRules() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	host := strings.TrimPrefix(p.Origin, "wails://")
	esc := strings.ReplaceAll(host, ".", `\.`)
	rules := []rule{
		newRule(".*", "block"),
		newRule(`^wails://`+esc+`/`, "ignore-previous-rules"),
		newRule(`^wails://`+esc+`$`, "ignore-previous-rules"),
		newRule(`^ws://127\.0\.0\.1:`+strconv.Itoa(p.Port)+`/`, "ignore-previous-rules"),
	}
	return json.Marshal(rules)
}

// Environment returns the XDG variables that put everything WebKitGTK,
// GTK and Mesa would write (website data, caches, shader caches, recent
// files) inside the data directory's webview folder, so nothing lands in a
// shared or world-readable cache (T92). It only computes them: set them
// before GTK starts (GLib reads them once), and call MakeDirs once the data
// directory is private.
func Environment(webviewDir string) (map[string]string, error) {
	if !filepath.IsAbs(webviewDir) {
		return nil, fmt.Errorf("webview directory %q is not absolute", webviewDir)
	}
	return map[string]string{
		"XDG_DATA_HOME":  filepath.Join(webviewDir, "xdg-data"),
		"XDG_CACHE_HOME": filepath.Join(webviewDir, "xdg-cache"),
	}, nil
}

// MakeDirs creates the webview directory with the XDG and filter
// directories under it, mode 0700.
func MakeDirs(webviewDir string) error {
	for _, d := range []string{webviewDir, filepath.Join(webviewDir, "xdg-data"), filepath.Join(webviewDir, "xdg-cache"), FilterDir(webviewDir)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("creating %s: %w", d, err)
		}
	}
	return nil
}

// FilterDir is where the content filter store keeps its compiled rules.
func FilterDir(webviewDir string) string { return filepath.Join(webviewDir, "filters") }
