// Package supermicro logs in to the web panel of Supermicro X11 to X13
// boards.
//
// It was written from published clients, which cover X11 and X12, and tried
// with no real board (docs/tasks/T4.6-supermicro.md lists the sources). That
// X13 is the same is assumed, and so is what is marked below.
package supermicro

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/core/credential"
)

const (
	pathLogin    = "/cgi/login.cgi"
	pathLogout   = "/cgi/logout.cgi"
	pathRedirect = "/cgi/url_redirect.cgi"
	pageMenu     = "topmenu"
	pageMain     = "mainmenu"
	pageConsole  = "man_ikvm_html5_bootstrap"
	placeholder  = "lumarack"
)

// token finds the page's script value: "CSRF_TOKEN", "…", with either
// spelling of the name.
var token = regexp.MustCompile(`("CSRF[_-]TOKEN"\s*,\s*")([^"\\\x00-\x20\x7f-\xff]{8,128})(")`)

// toStart is a page's way back to the login, which some firmware answers
// with instead of a redirect.
var toStart = regexp.MustCompile(`location(?:\.href)?\s*=\s*["']/?["']`)

// Driver implements drivers.Driver.
type Driver struct{}

var _ drivers.Driver = Driver{}

// New returns the driver.
func New() Driver { return Driver{} }

// Name implements drivers.Driver.
func (Driver) Name() string { return "supermicro" }

// Detect implements drivers.Driver. The Redfish root also holds a UUID made
// from the MAC address, which is never kept.
func (Driver) Detect(ctx context.Context, c *http.Client, t drivers.Target) (drivers.Detection, error) {
	r, err := drivers.Call(ctx, c, t, http.MethodGet, "/redfish/v1/", nil, nil)
	if err != nil {
		return drivers.Detection{}, err
	}
	var root struct {
		Vendor string
		Oem    map[string]json.RawMessage
	}
	if r.Status == http.StatusOK && json.Unmarshal(r.Body, &root) == nil {
		_, oem := root.Oem["Supermicro"]
		if oem || strings.EqualFold(root.Vendor, "Supermicro") {
			return drivers.Detection{Match: true}, nil
		}
		if root.Vendor != "" {
			return drivers.Detection{}, nil
		}
	}
	// Redfish is off or tells nothing: the login page posts to login.cgi.
	if r, err = drivers.Call(ctx, c, t, http.MethodGet, "/", nil, nil); err != nil {
		return drivers.Detection{}, err
	}
	return drivers.Detection{Match: r.Status == http.StatusOK && bytes.Contains(r.Body, []byte("/cgi/login.cgi")) &&
		bytes.Contains(r.Body, []byte("ATEN International"))}, nil
}

func page(name string) string { return pathRedirect + "?url_name=" + name }

// referer is what the card's own pages would send. Older X11 firmware
// refuses requests without one, and Lumarack's pages send none.
func referer(t drivers.Target) http.Header {
	return http.Header{"Referer": {strings.TrimSuffix(t.BaseURL.String(), "/") + page(pageMenu)}}
}

// Login implements drivers.Driver. Boards before the base64 form of the
// login refuse it: trying both would be two attempts, so those are left to
// the board's own form.
func (d Driver) Login(ctx context.Context, c *http.Client, t drivers.Target, cred credential.Credential) (*drivers.Auth, error) {
	if err := drivers.CheckLogin(cred, nil); err != nil {
		return nil, err
	}
	b64 := func(b []byte) string { return url.QueryEscape(base64.StdEncoding.EncodeToString(b)) }
	form := []byte("name=" + b64([]byte(cred.Username)) + "&pwd=" + b64(cred.Secret) + "&check=00")
	r, err := drivers.Call(ctx, c, t, http.MethodPost, pathLogin,
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, form)
	switch {
	case err != nil:
		return nil, err
	case r.Status != http.StatusOK:
		return nil, drivers.ErrBMC
	case !bytes.Contains(r.Body, []byte("url_name="+pageMain)) && !bytes.Contains(r.Body, []byte("url_name="+pageMenu)):
		// The board answers a refused login with 200 and its login page.
		// Another page may stand for a session that cannot be used.
		if !bytes.Contains(r.Body, []byte(pathLogin)) {
			_ = d.Logout(ctx, c, t, &drivers.Auth{Headers: referer(t)})
		}
		return nil, drivers.ErrBadCredentials
	}
	a := &drivers.Auth{Headers: referer(t)}
	menu, err := drivers.Call(ctx, c, t, http.MethodGet, page(pageMenu), a.Headers, nil)
	if err != nil || menu.Status != http.StatusOK {
		// The pool logs out what a failed login left (its own time limit).
		return nil, drivers.ErrBMC
	}
	// Firmware without a token has no header to send.
	if m := token.FindSubmatch(menu.Body); m != nil {
		a.Headers.Set("CSRF_TOKEN", string(m[2]))
		a.Headers.Set("CSRF-TOKEN", string(m[2]))
	}
	return a, nil
}

// KeepAlive implements drivers.Driver. Assumed: without a session the menu
// is refused, redirected or holds the way back to the login. Any other
// answer is an error and no sign of a lost session.
func (Driver) KeepAlive(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	r, err := drivers.Call(ctx, c, t, http.MethodGet, page(pageMenu), a.Headers, nil)
	switch {
	case err != nil:
		return err
	case r.Status == http.StatusUnauthorized, r.Status >= 300 && r.Status < 400, bytes.Contains(r.Body, []byte(pathLogin)),
		!token.Match(r.Body) && toStart.Match(r.Body):
		return drivers.ErrSessionGone
	case r.Status != http.StatusOK, a.Headers.Get("CSRF_TOKEN") != "" && !token.Match(r.Body):
		return drivers.ErrBMC
	}
	return nil
}

// Logout implements drivers.Driver.
func (Driver) Logout(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	h := a.Headers
	if h.Get("Referer") == "" { // after a login that did not finish
		h = referer(t)
	}
	r, err := drivers.Call(ctx, c, t, http.MethodGet, pathLogout, h, nil)
	if err == nil && r.Status >= 400 && r.Status != http.StatusUnauthorized {
		err = drivers.ErrBMC
	}
	return err
}

// LogoutRequest implements drivers.Driver.
func (Driver) LogoutRequest(r *http.Request) bool { return drivers.Path(r) == pathLogout }

// shows reports whether r may ask for the page name: which of several
// url_name values the board reads is not known, so any of them counts.
func shows(r *http.Request, name string) bool {
	if drivers.Path(r) != pathRedirect {
		return false
	}
	// By hand: url.ParseQuery drops what it does not like, and the board
	// may not.
	for _, kv := range strings.FieldsFunc(r.URL.RawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
		_, v, _ := strings.Cut(kv, "=")
		if u, err := url.QueryUnescape(v); err == nil {
			v = u
		}
		if strings.Contains(strings.ToLower(v), name) {
			return true
		}
	}
	return false
}

// Console implements drivers.Driver.
func (Driver) Console(r *http.Request) drivers.ConsoleKind {
	switch {
	case drivers.IsUpgrade(r):
		return drivers.ConsoleStream
	case shows(r, pageConsole):
		return drivers.ConsolePage
	}
	return drivers.ConsoleNone
}

// Dropped implements drivers.Driver; the pool confirms it with KeepAlive.
func (Driver) Dropped(r *http.Request, resp *http.Response) bool {
	if !strings.HasPrefix(drivers.Path(r), "/cgi/") {
		return false
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		u, err := url.Parse(resp.Header.Get("Location"))
		return err == nil && (u.Path == "" || u.Path == "/" || strings.EqualFold(u.Path, pathLogin))
	}
	return resp.StatusCode == http.StatusUnauthorized
}

// PanelLogin implements drivers.Driver: the login form, and the panel's
// first page, lead to the main menu.
func (Driver) PanelLogin(r *http.Request) (drivers.Answer, bool) {
	p := drivers.Path(r)
	if p == pathLogin || (p == "/" || p == "/index.html") && r.Method == http.MethodGet {
		return drivers.GoTo(page(pageMain)), true
	}
	return drivers.Answer{}, false
}

// Rewrites implements drivers.Driver: any of the panel's pages may hold the
// token.
func (Driver) Rewrites(r *http.Request) bool { return drivers.Path(r) == pathRedirect }

// RewriteResponse puts a placeholder in place of the page's token.
func (Driver) RewriteResponse(_ *http.Request, in drivers.Rewrite) ([]byte, error) {
	return token.ReplaceAll(in.Body, []byte("${1}"+placeholder+"${3}")), nil
}
