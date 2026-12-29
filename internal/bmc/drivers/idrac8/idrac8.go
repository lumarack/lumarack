// Package idrac8 logs in to the web panel of a Dell iDRAC8.
//
// It was written from published clients. On one real card the login
// worked but its first page did not open; that was corrected in 0.19 and not
// tried again since (docs/tasks/T4.7-idrac8.md lists the sources). What no source says is
// marked "assumed" below. The HTML5 console of this generation connects to
// port 5900, which Lumarack does not pass on: only the panel works.
package idrac8

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/core/credential"
)

const (
	pathLogin  = "/data/login"
	pathLogout = "/data/logout"
	pathIndex  = "/index.html"
	pathAlive  = "/data?get=pwState"
	// pathServer says without a login which generation the server is.
	pathServer = "/data?get=prodServerGen"
	// placeholder is what the browser gets for both session tokens.
	placeholder = "00000000000000000000000000000000"
	// placeholders is the query of the panel's first page in the browser.
	placeholders = "ST1=" + placeholder + ",ST2=" + placeholder
	landing      = "index.html?" + placeholders
)

var (
	title  = regexp.MustCompile(`(?i)<title>[^<]*(?:Integrated Dell Remote Access Controller 8|iDRAC8)`)
	server = regexp.MustCompile(`<prodServerGen>\s*13G\s*</prodServerGen>`)
	tokens = regexp.MustCompile(`[?,&]ST2=([0-9A-Za-z]{8,128})(?:[,&]|$)`)
	first  = regexp.MustCompile(`[?,&]ST1=([0-9A-Za-z]{8,128})(?:[,&]|$)`)
)

// Driver implements drivers.Driver.
type Driver struct{}

var (
	_ drivers.Driver        = Driver{}
	_ drivers.AddressTokens = Driver{}
)

// New returns the driver.
func New() Driver { return Driver{} }

// Name implements drivers.Driver.
func (Driver) Name() string { return "idrac" }

// Detect implements drivers.Driver. The login page of many versions has its
// title from a script, so the card is also asked for the server's generation:
// 13G has an iDRAC8.
func (Driver) Detect(ctx context.Context, c *http.Client, t drivers.Target) (drivers.Detection, error) {
	r, err := drivers.Call(ctx, c, t, http.MethodGet, "/login.html", nil, nil)
	if err != nil {
		return drivers.Detection{}, err
	}
	if r.Status != http.StatusOK {
		return drivers.Detection{}, nil
	}
	if title.Match(r.Body) {
		return drivers.Detection{Match: true}, nil
	}
	if r, err = drivers.Call(ctx, c, t, http.MethodGet, pathServer, nil, nil); err != nil {
		return drivers.Detection{}, err
	}
	return drivers.Detection{Match: r.Status == http.StatusOK && server.Match(r.Body)}, nil
}

// answer is the card's reply to a login.
type answer struct {
	AuthResult string `xml:"authResult"`
	ForwardURL string `xml:"forwardUrl"`
}

// Login implements drivers.Driver.
func (d Driver) Login(ctx context.Context, c *http.Client, t drivers.Target, cred credential.Credential) (*drivers.Auth, error) {
	if err := drivers.CheckLogin(cred, nil); err != nil {
		return nil, err
	}
	form := []byte("user=" + url.QueryEscape(cred.Username) + "&password=" + url.QueryEscape(string(cred.Secret)))
	r, err := drivers.Call(ctx, c, t, http.MethodPost, pathLogin,
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, form)
	if err != nil {
		return nil, err
	}
	var a answer
	if r.Status == http.StatusServiceUnavailable {
		return nil, drivers.ErrSessionLimit
	}
	if r.Status != http.StatusOK || xml.Unmarshal(r.Body, &a) != nil {
		return nil, drivers.ErrBMC
	}
	switch strings.TrimSpace(a.AuthResult) {
	case "0":
		auth := &drivers.Auth{Headers: http.Header{}}
		m := tokens.FindStringSubmatch(strings.TrimSpace(a.ForwardURL))
		if m == nil {
			// Such as a page that asks for a new password first.
			_ = d.Logout(ctx, c, t, auth)
			return nil, fmt.Errorf("%w: no session token", drivers.ErrBMC)
		}
		auth.Headers.Set("ST2", m[1])
		// The panel's first page wants both in its address.
		if m := first.FindStringSubmatch(strings.TrimSpace(a.ForwardURL)); m != nil {
			auth.Key = m[1]
		}
		return auth, nil
	case "1":
		return nil, drivers.ErrBadCredentials
	case "5": // assumed: as on an iDRAC9
		return nil, drivers.ErrSessionLimit
	}
	return nil, drivers.ErrBMC
}

// KeepAlive implements drivers.Driver: the power state is a small answer.
// Assumed: without a session it answers 401 or leads elsewhere. Any other
// answer is an error and no sign of a lost session.
func (Driver) KeepAlive(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	r, err := drivers.Call(ctx, c, t, http.MethodGet, pathAlive, a.Headers, nil)
	switch {
	case err != nil:
		return err
	case r.Status == http.StatusUnauthorized, r.Status >= 300 && r.Status < 400:
		return drivers.ErrSessionGone
	case r.Status != http.StatusOK || !bytes.Contains(r.Body, []byte("<pwState>")):
		return drivers.ErrBMC
	}
	return nil
}

// Logout implements drivers.Driver.
func (Driver) Logout(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	r, err := drivers.Call(ctx, c, t, http.MethodGet, pathLogout, a.Headers, nil)
	if err == nil && r.Status >= 400 && r.Status != http.StatusUnauthorized {
		err = drivers.ErrBMC
	}
	return err
}

// LogoutRequest implements drivers.Driver.
func (Driver) LogoutRequest(r *http.Request) bool { return drivers.Path(r) == pathLogout }

// Console implements drivers.Driver.
func (Driver) Console(r *http.Request) drivers.ConsoleKind {
	switch {
	case drivers.IsUpgrade(r):
		return drivers.ConsoleStream
	case strings.HasPrefix(drivers.Path(r), "/virtualconsole"):
		return drivers.ConsolePage
	}
	return drivers.ConsoleNone
}

// AddTokens implements drivers.AddressTokens: without its two tokens in the
// address a real card sends the panel's first page back to the login. No other
// address gets them, and nothing may stand beside them: a page that repeats a
// part of its address could otherwise be made to give away a part of a token.
func (Driver) AddTokens(r *http.Request, a *drivers.Auth) string {
	if r.Method != http.MethodGet || drivers.Path(r) != pathIndex || r.URL.RawQuery != placeholders || a.Key == "" {
		return r.URL.RawQuery
	}
	return "ST1=" + a.Key + ",ST2=" + a.Headers.Get("ST2")
}

// MaskTokens implements drivers.AddressTokens: some versions write the token
// into the panel's first page (moob reads it there).
func (Driver) MaskTokens(r *http.Request) bool {
	return r.Method == http.MethodGet && drivers.Path(r) == pathIndex
}

// Dropped implements drivers.Driver; the pool confirms it with KeepAlive.
func (Driver) Dropped(r *http.Request, resp *http.Response) bool {
	p := drivers.Path(r)
	if p == pathIndex {
		return drivers.Redirects(resp.StatusCode)
	}
	return resp.StatusCode == http.StatusUnauthorized && (p == "/data" || strings.HasPrefix(p, "/data/"))
}

// PanelLogin implements drivers.Driver: the login form's request gets the
// address the card itself sends the browser to, with placeholders, and the
// panel's first page leads there at once. /login.html stays the card's, so
// that a page that takes the session for lost cannot go round in circles.
func (Driver) PanelLogin(r *http.Request) (drivers.Answer, bool) {
	switch p := drivers.Path(r); {
	case p == pathLogin && r.Method == http.MethodPost:
		return drivers.Answer{Status: http.StatusOK, ContentType: "text/xml", Body: []byte(`<?xml version="1.0" encoding="UTF-8"?>` +
			`<root><status>ok</status><authResult>0</authResult><forwardUrl>` + landing + `</forwardUrl><errorMsg></errorMsg></root>`)}, true
	case (p == "/" || p == "/start.html") && r.Method == http.MethodGet:
		return drivers.GoTo("/" + landing), true
	}
	return drivers.Answer{}, false
}

// Rewrites implements drivers.Driver.
func (Driver) Rewrites(*http.Request) bool { return false }

// RewriteResponse implements drivers.Driver.
func (Driver) RewriteResponse(*http.Request, drivers.Rewrite) ([]byte, error) {
	return nil, drivers.ErrBMC
}
