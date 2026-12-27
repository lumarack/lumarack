// Package ilo logs in to the web panel of an HPE iLO 5 or iLO 6.
//
// It was written from published clients, which cover iLO 4 and 5, and tried
// with no real card (docs/tasks/T4.5-ilo.md lists the sources). That iLO 6
// is the same is assumed, and so is what is marked below.
package ilo

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/core/credential"
)

const (
	pathLogin  = "/json/login_session"
	pathAlive  = "/json/session_info"
	cookieName = "sessionKey"
	// placeholder is the session key the browser gets.
	placeholder = "00000000000000000000000000000000"
)

var keyForm = regexp.MustCompile(`^[0-9A-Fa-f]{32}$`)

// keyFields are the names under which the card's answers hold the key.
var keyFields = []string{"session_key", "sessionKey"}

// Driver implements drivers.Driver.
type Driver struct{}

var (
	_ drivers.Driver          = Driver{}
	_ drivers.RequestRewriter = Driver{}
)

// New returns the driver.
func New() Driver { return Driver{} }

// Name implements drivers.Driver.
func (Driver) Name() string { return "ilo" }

// Detect implements drivers.Driver. The Redfish root names the generation
// without a login; iLO 4 has another block (Oem.Hp) and does not match.
// /xmldata is never read: it holds the serial number.
func (Driver) Detect(ctx context.Context, c *http.Client, t drivers.Target) (drivers.Detection, error) {
	r, err := drivers.Call(ctx, c, t, http.MethodGet, "/redfish/v1/", nil, nil)
	if err != nil {
		return drivers.Detection{}, err
	}
	var root struct {
		Oem struct {
			Hpe struct {
				Manager []struct{ ManagerType, ManagerFirmwareVersion string }
			}
		}
	}
	if r.Status != http.StatusOK || json.Unmarshal(r.Body, &root) != nil || len(root.Oem.Hpe.Manager) == 0 {
		return drivers.Detection{}, nil
	}
	m := root.Oem.Hpe.Manager[0]
	return drivers.Detection{Match: m.ManagerType == "iLO 5" || m.ManagerType == "iLO 6", Model: m.ManagerType,
		Firmware: m.ManagerFirmwareVersion}, nil
}

// encode is v as JSON. The card's parser is known to hang on a cut \u
// escape, so none is written where a plain character will do.
func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, drivers.ErrBMC
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

var jsonHeader = http.Header{"Content-Type": {"application/json"}}

// Login implements drivers.Driver.
func (d Driver) Login(ctx context.Context, c *http.Client, t drivers.Target, cred credential.Credential) (*drivers.Auth, error) {
	if err := drivers.CheckLogin(cred, nil); err != nil {
		return nil, err
	}
	body, err := encode(map[string]string{"method": "login", "user_login": cred.Username, "password": string(cred.Secret)})
	if err != nil {
		return nil, err
	}
	r, err := drivers.Call(ctx, c, t, http.MethodPost, pathLogin, jsonHeader, body)
	if err != nil {
		return nil, err
	}
	var a struct {
		Key string `json:"session_key"`
	}
	if r.Status == http.StatusOK && json.Unmarshal(r.Body, &a) == nil && keyForm.MatchString(a.Key) {
		// The panel's script sets the cookie itself, so the card may not.
		c.Jar.SetCookies(t.BaseURL, []*http.Cookie{{Name: cookieName, Value: a.Key, Path: "/", Secure: true, HttpOnly: true,
			SameSite: http.SameSiteStrictMode}})
		return &drivers.Auth{Key: a.Key}, nil
	}
	if a.Key != "" && len(a.Key) <= 256 {
		// A key of another form opened a session that cannot be used.
		_ = d.Logout(ctx, c, t, &drivers.Auth{Key: a.Key})
		return nil, drivers.ErrBMC
	}
	for _, refused := range []string{"Invalid login attempt", "JS_ERR_FAILED_LOGIN"} {
		if bytes.Contains(r.Body, []byte(refused)) {
			return nil, drivers.ErrBadCredentials
		}
	}
	if r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden {
		return nil, drivers.ErrBadCredentials
	}
	return nil, drivers.ErrBMC
}

// KeepAlive implements drivers.Driver.
func (Driver) KeepAlive(ctx context.Context, c *http.Client, t drivers.Target, _ *drivers.Auth) error {
	r, err := drivers.Call(ctx, c, t, http.MethodGet, pathAlive, nil, nil)
	switch {
	case err != nil:
		return err
	case r.Status == http.StatusUnauthorized, r.Status == http.StatusForbidden,
		bytes.Contains(r.Body, []byte("JS_ERR_LOST_SESSION")):
		return drivers.ErrSessionGone
	case r.Status >= 400:
		return drivers.ErrBMC
	}
	return nil
}

// Logout implements drivers.Driver.
func (Driver) Logout(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	body, err := encode(map[string]string{"method": "logout", "session_key": a.Key})
	if err != nil {
		return err
	}
	r, err := drivers.Call(ctx, c, t, http.MethodPost, pathLogin, jsonHeader, body)
	if err == nil && r.Status >= 400 && r.Status != http.StatusForbidden && r.Status != http.StatusUnauthorized {
		err = drivers.ErrBMC
	}
	return err
}

// LogoutRequest implements drivers.Driver: the panel logs in and out with
// the same request, which PanelLogin answers.
func (Driver) LogoutRequest(*http.Request) bool { return false }

// Console implements drivers.Driver. Assumed: the viewer's page.
func (Driver) Console(r *http.Request) drivers.ConsoleKind {
	switch p := drivers.Path(r); {
	case drivers.IsUpgrade(r):
		return drivers.ConsoleStream
	case p == "/irc.html" || p == "/html/irc.html":
		return drivers.ConsolePage
	}
	return drivers.ConsoleNone
}

// Dropped implements drivers.Driver; the pool confirms it with KeepAlive.
func (Driver) Dropped(r *http.Request, resp *http.Response) bool {
	return (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) &&
		strings.HasPrefix(drivers.Path(r), "/json/")
}

// first is the panel's first page. The card's login page sets the cookie from
// which its scripts take the session key, so it is set here with the
// placeholder; the browser's cookies never reach the card. Assumed: with it
// /index.html opens the overview. Without, it shows the login page, as before.
const first = `<!doctype html><title>BMC</title><script>document.cookie="` + cookieName + "=" + placeholder +
	`; path=/; SameSite=Strict";location.replace("/index.html")</script><p><a href="/index.html">Open the panel</a></p>`

// PanelLogin implements drivers.Driver. A logout gets the same answer: the
// panel goes back to its login page, and the shared session stays.
func (Driver) PanelLogin(r *http.Request) (drivers.Answer, bool) {
	if r.Method == http.MethodGet && drivers.Path(r) == "/" {
		return drivers.Answer{Status: http.StatusOK, ContentType: "text/html; charset=utf-8", Body: []byte(first)}, true
	}
	if r.Method != http.MethodPost || drivers.Path(r) != pathLogin {
		return drivers.Answer{}, false
	}
	return drivers.Answer{Status: http.StatusOK, ContentType: "application/json",
		Body: []byte(`{"session_key":"` + placeholder + `"}`)}, true
}

// Rewrites implements drivers.Driver: the answers that may hold the key.
func (Driver) Rewrites(r *http.Request) bool {
	switch drivers.Path(r) {
	case pathLogin, pathAlive, "/json/rc_info":
		return true
	}
	return false
}

// RewriteResponse puts the placeholder in place of the session's key.
func (Driver) RewriteResponse(_ *http.Request, in drivers.Rewrite) ([]byte, error) {
	var body map[string]json.RawMessage
	if err := json.Unmarshal(in.Body, &body); err != nil {
		return nil, drivers.ErrBMC
	}
	for _, f := range keyFields {
		if _, ok := body[f]; ok {
			body[f] = json.RawMessage(`"` + placeholder + `"`)
		}
	}
	return encode(body)
}

// RewriteRequest puts the key back where the panel sends the placeholder:
// in the top-level field session_key only, and only for exactly that value.
func (Driver) RewriteRequest(r *http.Request, in []byte, a *drivers.Auth) ([]byte, error) {
	var body map[string]json.RawMessage
	if !strings.HasPrefix(drivers.Path(r), "/json/") || json.Unmarshal(in, &body) != nil {
		return in, nil
	}
	var key string
	if json.Unmarshal(body["session_key"], &key) != nil || key != placeholder {
		return in, nil
	}
	body["session_key"] = json.RawMessage(`"` + a.Key + `"`)
	return encode(body)
}
