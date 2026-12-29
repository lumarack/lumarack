// Package supermicro logs in to the web panel of Supermicro X11 to X13
// boards.
//
// It was written from published clients, which cover X11 and X12
// (docs/tasks/T4.6-supermicro.md lists the sources), and corrected after a
// cleaned recording of one board with BMC firmware 01.04
// (docs/tasks/R0.19-bmc-logins-keys.md). That X13 is the same is assumed, and
// so is what is marked below.
package supermicro

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/core/credential"
)

const (
	pathLogin    = "/cgi/login.cgi"
	pathLogout   = "/cgi/logout.cgi"
	pathRedirect = "/cgi/url_redirect.cgi"
	pathData     = "/cgi/xml_dispatcher.cgi"
	pageMenu     = "topmenu"
	pageMain     = "mainmenu"
	pageConsole  = "man_ikvm_html5_bootstrap"
	placeholder  = "lumarack"
	// Newer firmware's page also logs in to Redfish, and its menu says that
	// the session has timed out without that token.
	pathSessions = "/redfish/v1/SessionService/Sessions"
	authHeader   = "X-Auth-Token" // #nosec G101 -- a header name
	// cleanup bounds ending what a failed login left on the board.
	cleanup = 8 * time.Second
)

// start is the panel's first page: it leaves placeholders where the board's
// login page leaves the token and number of its Redfish session, names a
// language, without which the menu finds no texts and stays white, and opens
// the menu. Older firmware does not read them.
const start = `<!doctype html><title>BMC</title><script>` +
	`sessionStorage.setItem("_x_auth","` + placeholder + `");sessionStorage.setItem("_sess_idx","` + placeholder + `");` +
	`localStorage.getItem("language")||localStorage.setItem("language","en");` +
	`localStorage.setItem("auth","` + placeholder + `");localStorage.setItem("idx","` + placeholder + `");` +
	`location.replace("` + pathRedirect + `?url_name=` + pageMenu + `")</script>` +
	`<p><a href="` + pathRedirect + `?url_name=` + pageMenu + `">Open the panel</a></p>`

// sessionID is a Redfish session's ID that can stand in a path.
var sessionID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// token finds the page's script value: "CSRF_TOKEN", "…", with either
// spelling of the name.
var token = regexp.MustCompile(`("(CSRF[_-]TOKEN)"\s*,\s*")([^"\\\x00-\x20\x7f-\xff]{8,128})(")`)

// toStart is a page's way back to the login, which some firmware answers
// with instead of a redirect.
var toStart = regexp.MustCompile(`location(?:\.href)?\s*=\s*["']/?["']`)

// Driver implements drivers.Driver.
type Driver struct{}

var (
	_ drivers.Driver        = Driver{}
	_ drivers.HeaderTrimmer = Driver{}
)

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
// refuses requests without one. Its host is written as in the Host header,
// without the port 443, as browsers do: a board that compares the two refuses
// the menu's requests otherwise.
func referer(t drivers.Target) http.Header {
	return http.Header{"Referer": {origin(t) + page(pageMenu)}}
}

func origin(t drivers.Target) string { return "https://" + t.Host }

// loginHeaders are what the login page's script sends: with some boards the
// login page counts, so it is named, and not the menu.
func loginHeaders(t drivers.Target, contentType string) http.Header {
	return http.Header{"Referer": {origin(t) + "/"}, "Origin": {origin(t)}, "X-Requested-With": {"XMLHttpRequest"},
		"Content-Type": {contentType}}
}

// panelHeaders are the headers of a for the panel's own requests: its pages
// send the Redfish token to Redfish only.
func panelHeaders(a *drivers.Auth) http.Header {
	h := a.Headers.Clone()
	h.Del(authHeader)
	return h
}

// TrimHeaders implements drivers.HeaderTrimmer.
func (Driver) TrimHeaders(r *http.Request) {
	if !strings.HasPrefix(drivers.Path(r), "/redfish/") {
		r.Header.Del(authHeader)
	}
}

var (
	// errNoPoll: the board does not know the request of poll.
	errNoPoll = errors.New("no such request on this board")
	// errNoData: it answered with something else than data. A busy board may
	// do so once, so this alone is no sign of a lost session.
	errNoData = fmt.Errorf("%w: an answer without data", drivers.ErrBMC)
)

// poll asks what the menu of newer firmware asks every ten seconds. The menu
// says that the session has timed out when the answer is no XML.
func poll(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	h := panelHeaders(a)
	h.Set("Origin", origin(t))
	h.Set("X-Requested-With", "XMLHttpRequest")
	h.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	r, err := drivers.Call(ctx, c, t, http.MethodPost, pathData, h, []byte("op=Get_PlatformCap.XML&r=(0%2C0)"))
	switch {
	case err != nil:
		return err
	case r.Status == http.StatusUnauthorized, r.Status >= 300 && r.Status < 400:
		return drivers.ErrSessionGone
	case r.Status == http.StatusNotFound:
		return errNoPoll
	case r.Status != http.StatusOK:
		return drivers.ErrBMC
	case strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "xml"):
		return nil
	case toStart.Match(r.Body):
		return drivers.ErrSessionGone
	}
	return errNoData
}

// redfishLogin opens the Redfish session of newer firmware. It returns nil
// when the board has none to give, as older firmware does: whatever it
// answers then, only 401 is taken for a refused password, so that a wrong one
// is not tried a second time at the other login (T157).
func redfishLogin(ctx context.Context, c *http.Client, t drivers.Target, cred credential.Credential) (*drivers.Auth, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(map[string]string{"UserName": cred.Username, "Password": string(cred.Secret)}); err != nil {
		return nil, drivers.ErrBMC
	}
	defer func() { clear(b.Bytes()) }()
	r, err := drivers.Call(ctx, c, t, http.MethodPost, pathSessions, loginHeaders(t, "application/json"), bytes.TrimRight(b.Bytes(), "\n"))
	switch {
	case err != nil:
		return nil, err
	case r.Status == http.StatusUnauthorized:
		return nil, drivers.ErrBadCredentials
	case r.Status == http.StatusServiceUnavailable:
		return nil, drivers.ErrSessionLimit
	case r.Status != http.StatusCreated && r.Status != http.StatusOK || r.Header.Get(authHeader) == "":
		return nil, nil
	}
	a := &drivers.Auth{Headers: referer(t)}
	a.Headers.Set(authHeader, r.Header.Get(authHeader))
	var body struct {
		ID string `json:"Id"`
	}
	if json.Unmarshal(r.Body, &body) != nil || !sessionID.MatchString(body.ID) {
		// The answer's address names the session as well.
		body.ID = ""
		if u, err := url.Parse(r.Header.Get("Location")); err == nil {
			body.ID = u.Path[strings.LastIndex(u.Path, "/")+1:]
		}
	}
	if sessionID.MatchString(body.ID) {
		a.Ref = body.ID
	}
	return a, nil
}

// Login implements drivers.Driver: first the Redfish session, then the
// panel's own, as the board's page does. Whatever fails after the first ends
// both. Boards before the base64 form of the login refuse it: trying both
// would be two attempts, so those are left to the board's own form.
func (d Driver) Login(ctx context.Context, c *http.Client, t drivers.Target, cred credential.Credential) (*drivers.Auth, error) {
	if err := drivers.CheckLogin(cred, nil); err != nil {
		return nil, err
	}
	a, err := redfishLogin(ctx, c, t, cred)
	if err != nil {
		return nil, err
	}
	redfish := a != nil
	if !redfish {
		a = &drivers.Auth{Headers: referer(t)}
	}
	web, err := panelLogin(ctx, c, t, cred, a)
	if err != nil && (redfish || web) {
		// The login's own time may be over.
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanup)
		defer cancel()
		if redfish {
			_ = endRedfish(lctx, c, t, a)
		}
		if web {
			_ = endPanel(lctx, c, t, a)
		}
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}

// panelLogin logs in to the panel and puts its token into a. web reports
// whether a session of the panel may be open after an error.
func panelLogin(ctx context.Context, c *http.Client, t drivers.Target, cred credential.Credential, a *drivers.Auth) (web bool, err error) {
	b64 := func(b []byte) string { return url.QueryEscape(base64.StdEncoding.EncodeToString(b)) }
	// The page of firmware with a Redfish login has the question mark in the
	// field's name, seen in the recording.
	field := "name="
	if a.Headers.Get(authHeader) != "" {
		field = "?name="
	}
	form := []byte(field + b64([]byte(cred.Username)) + "&pwd=" + b64(cred.Secret) + "&check=00")
	r, err := drivers.Call(ctx, c, t, http.MethodPost, pathLogin, loginHeaders(t, "application/x-www-form-urlencoded; charset=UTF-8"), form)
	switch {
	case err != nil:
		return true, err
	case r.Status != http.StatusOK:
		return true, drivers.ErrBMC
	case !bytes.Contains(r.Body, []byte("url_name="+pageMain)) && !bytes.Contains(r.Body, []byte("url_name="+pageMenu)):
		// The board answers a refused login with 200 and its login page.
		// Another page may stand for a session that cannot be used.
		return !bytes.Contains(r.Body, []byte(pathLogin)), drivers.ErrBadCredentials
	}
	menu, err := drivers.Call(ctx, c, t, http.MethodGet, page(pageMenu), panelHeaders(a), nil)
	if err != nil {
		return true, err
	}
	if menu.Status != http.StatusOK {
		return true, drivers.ErrBMC
	}
	// Firmware without a token has no header to send.
	if m := token.FindSubmatch(menu.Body); m != nil {
		// Under the page's own name, letter by letter: Set would change it.
		a.Headers[string(m[2])] = []string{string(m[3])}
	}
	// A menu whose requests the board refuses would only say that the session
	// has timed out. Better to say here that the login failed.
	if a.Ref != "" {
		if err := poll(ctx, c, t, a); errors.Is(err, drivers.ErrSessionGone) || errors.Is(err, errNoData) {
			return true, drivers.ErrBMC
		}
	}
	return false, nil
}

// KeepAlive implements drivers.Driver. Assumed: without a session the menu
// is refused, redirected or holds the way back to the login. Any other
// answer is an error and no sign of a lost session. Newer firmware is asked as
// its own menu does, and the Redfish session is used as well: the panel gives
// up as soon as that one is gone.
func (Driver) KeepAlive(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	if a.Ref == "" {
		return askMenu(ctx, c, t, a)
	}
	err := poll(ctx, c, t, a)
	if errors.Is(err, errNoPoll) {
		err = askMenu(ctx, c, t, a)
	}
	if err != nil {
		return err
	}
	r, err := drivers.Call(ctx, c, t, http.MethodGet, pathSessions+"/"+a.Ref, a.Headers, nil)
	if err == nil && r.Status == http.StatusUnauthorized {
		err = drivers.ErrSessionGone
	}
	return err
}

func askMenu(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	r, err := drivers.Call(ctx, c, t, http.MethodGet, page(pageMenu), panelHeaders(a), nil)
	switch {
	case err != nil:
		return err
	case r.Status == http.StatusUnauthorized, r.Status >= 300 && r.Status < 400, bytes.Contains(r.Body, []byte(pathLogin)),
		!token.Match(r.Body) && toStart.Match(r.Body):
		return drivers.ErrSessionGone
	case r.Status != http.StatusOK, len(a.Headers["CSRF_TOKEN"])+len(a.Headers["CSRF-TOKEN"]) > 0 && !token.Match(r.Body): //nolint:staticcheck // SA1008: stored under the page's own spelling
		return drivers.ErrBMC
	}
	return nil
}

// Logout implements drivers.Driver: both sessions, even if one of them
// cannot be ended.
func (Driver) Logout(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	return errors.Join(endPanel(ctx, c, t, a), endRedfish(ctx, c, t, a))
}

func endPanel(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	h := panelHeaders(a)
	if h.Get("Referer") == "" { // after a login that did not finish
		h = referer(t)
	}
	r, err := drivers.Call(ctx, c, t, http.MethodGet, pathLogout, h, nil)
	if err == nil && r.Status >= 400 && r.Status != http.StatusUnauthorized {
		err = drivers.ErrBMC
	}
	return err
}

func endRedfish(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	if a.Ref == "" {
		return nil
	}
	r, err := drivers.Call(ctx, c, t, http.MethodDelete, pathSessions+"/"+a.Ref, a.Headers, nil)
	if err == nil && r.Status >= 400 && r.Status != http.StatusUnauthorized && r.Status != http.StatusNotFound {
		err = drivers.ErrBMC
	}
	return err
}

// LogoutRequest implements drivers.Driver: the panel ends both its sessions.
// The end of any Redfish session counts, since one of them is the one all
// users of the host share (T47).
func (Driver) LogoutRequest(r *http.Request) bool {
	p := drivers.Path(r)
	return p == pathLogout && !goodbye(r) || r.Method == http.MethodDelete && strings.HasPrefix(p, strings.ToLower(pathSessions)+"/")
}

// goodbye reports whether r is what a page of the board sends in the
// background when it is left (sendBeacon), and not a Log out button.
func goodbye(r *http.Request) bool {
	return r.Method == http.MethodPost && drivers.Path(r) == pathLogout && r.Header.Get("Sec-Fetch-Mode") == "no-cors"
}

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
	if strings.HasPrefix(drivers.Path(r), "/redfish/") {
		return resp.StatusCode == http.StatusUnauthorized
	}
	if !strings.HasPrefix(drivers.Path(r), "/cgi/") {
		return false
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		u, err := url.Parse(resp.Header.Get("Location"))
		return err == nil && (u.Path == "" || u.Path == "/" || strings.EqualFold(u.Path, pathLogin))
	}
	return resp.StatusCode == http.StatusUnauthorized
}

// PanelLogin implements drivers.Driver: the login form's two requests, and
// the panel's first page, which leads to the menu.
func (Driver) PanelLogin(r *http.Request) (drivers.Answer, bool) {
	p := drivers.Path(r)
	switch {
	case goodbye(r):
		// The menu says goodbye behind the user's back whenever it is left,
		// also to be loaded again. That is no logout.
		return drivers.Answer{Status: http.StatusOK, ContentType: "text/plain"}, true
	case p == pathLogin, (p == "/" || p == "/index.html") && r.Method == http.MethodGet:
		return drivers.Answer{Status: http.StatusOK, ContentType: "text/html; charset=utf-8", Body: []byte(start)}, true
	case p == strings.ToLower(pathSessions) && r.Method == http.MethodPost:
		return drivers.Answer{Status: http.StatusCreated, ContentType: "application/json",
			Body: []byte(`{"Id":"` + placeholder + `"}`), Header: http.Header{authHeader: {placeholder}}}, true
	}
	return drivers.Answer{}, false
}

// Rewrites implements drivers.Driver: any of the panel's pages may hold the
// token.
func (Driver) Rewrites(r *http.Request) bool { return drivers.Path(r) == pathRedirect }

// RewriteResponse puts a placeholder in place of the page's token.
func (Driver) RewriteResponse(_ *http.Request, in drivers.Rewrite) ([]byte, error) {
	return token.ReplaceAll(in.Body, []byte("${1}"+placeholder+"${4}")), nil
}
