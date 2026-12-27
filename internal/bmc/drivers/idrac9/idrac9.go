// Package idrac9 logs in to the web panel of a Dell iDRAC9.
//
// It was written from published clients (docs/tasks/T4.4-idrac9.md lists the
// sources) and corrected after a cleaned recording of one card with firmware
// 7.00 (docs/tasks/R0.19-bmc-logins-keys.md). What neither says is marked
// "assumed" below.
package idrac9

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/core/credential"
)

const (
	pathSession = "/sysmgmt/2015/bmc/session"
	// pathAlive answers 200 with a session only. The panel never reads the
	// session resource, which answers 401 even to a live session.
	pathAlive   = "/sysmgmt/2015/server/privileges"
	pathStart   = "/restgui/start.html"
	pathPanel   = "/restgui/index.html"
	pathConsole = "/sysmgmt/2015/server/vconsole"
	pathViewer  = "/restgui/vconsole/index.html"
	// The card wants one token under two names: the first for /sysmgmt/ and
	// /capconsole/, the second for /redfish/.
	tokenHeader   = "XSRF-TOKEN"   // #nosec G101 -- a header name
	redfishHeader = "X-Auth-Token" // #nosec G101 -- a header name
	// placeholder is the token the browser gets, in the form of a real one.
	// The pool replaces it.
	placeholder = "00000000000000000000000000000000"
)

// Driver implements drivers.Driver.
type Driver struct{}

var _ drivers.Driver = Driver{}

// New returns the driver.
func New() Driver { return Driver{} }

// Name implements drivers.Driver.
func (Driver) Name() string { return "idrac" }

// answer is the card's reply to a login.
type answer struct {
	AuthResult *int `json:"authResult"`
}

func parse(b []byte) (int, bool) {
	var a answer
	if json.Unmarshal(b, &a) != nil || a.AuthResult == nil {
		return 0, false
	}
	return *a.AuthResult, true
}

// Detect implements drivers.Driver: without a session the session resource
// answers with an authResult; an iDRAC8 has neither it nor /restgui/.
func (Driver) Detect(ctx context.Context, c *http.Client, t drivers.Target) (drivers.Detection, error) {
	r, err := drivers.Call(ctx, c, t, http.MethodGet, pathSession, nil, nil)
	if err != nil {
		return drivers.Detection{}, err
	}
	if _, ok := parse(r.Body); ok && (r.Status == http.StatusUnauthorized || r.Status == http.StatusOK) {
		return drivers.Detection{Match: true}, nil
	}
	if r, err = drivers.Call(ctx, c, t, http.MethodGet, "/", nil, nil); err != nil {
		return drivers.Detection{}, err
	}
	u, err := url.Parse(r.Header.Get("Location"))
	return drivers.Detection{Match: err == nil && r.Status >= 300 && r.Status < 400 &&
		strings.HasPrefix(strings.ToLower(u.Path), "/restgui/")}, nil
}

// Login implements drivers.Driver. The panel sends the credential as two
// headers in double quotes; how it would escape one is not published, so a
// value that needed it is refused.
func (d Driver) Login(ctx context.Context, c *http.Client, t drivers.Target, cred credential.Credential) (*drivers.Auth, error) {
	if err := drivers.CheckLogin(cred, func(r rune) bool { return r > 0x7e || r == '"' || r == '\\' }); err != nil {
		return nil, err
	}
	h := http.Header{"User": {`"` + cred.Username + `"`}, "Password": {`"` + string(cred.Secret) + `"`}}
	r, err := drivers.Call(ctx, c, t, http.MethodPost, pathSession, h, nil)
	if err != nil {
		return nil, err
	}
	a := &drivers.Auth{Headers: http.Header{}}
	if token := r.Header.Get(tokenHeader); token != "" {
		a.Headers.Set(tokenHeader, token)
		a.Headers.Set(redfishHeader, token)
	}
	result, ok := parse(r.Body)
	if ok && result == 0 && r.Status < 300 {
		if len(a.Headers) == 0 {
			return nil, fmt.Errorf("%w: no session token", drivers.ErrBMC)
		}
		return a, nil
	}
	if len(a.Headers) > 0 {
		// A session that cannot be used, such as one that must change its
		// password first: do not leave it open.
		_ = d.Logout(ctx, c, t, a)
	}
	switch {
	case r.Status == http.StatusServiceUnavailable, ok && result == 5:
		return nil, drivers.ErrSessionLimit
	case ok && (result == 1 || result == 8):
		return nil, drivers.ErrBadCredentials
	case ok:
		// 7 and 9: the password must be changed; 10, 12, 13: a second factor.
		return nil, fmt.Errorf("%w: login result %d", drivers.ErrBMC, result)
	case r.Status == http.StatusUnauthorized:
		return nil, drivers.ErrBadCredentials
	}
	return nil, drivers.ErrBMC
}

// KeepAlive implements drivers.Driver. Only a 401 says that the session is
// gone: older firmware may not know the path at all.
func (Driver) KeepAlive(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	r, err := drivers.Call(ctx, c, t, http.MethodGet, pathAlive, a.Headers, nil)
	switch {
	case err != nil:
		return err
	case r.Status == http.StatusUnauthorized:
		return drivers.ErrSessionGone
	case r.Status >= 500:
		return drivers.ErrBMC
	}
	return nil
}

// Logout implements drivers.Driver.
func (Driver) Logout(ctx context.Context, c *http.Client, t drivers.Target, a *drivers.Auth) error {
	r, err := drivers.Call(ctx, c, t, http.MethodDelete, pathSession, a.Headers, nil)
	if err == nil && r.Status >= 400 && r.Status != http.StatusUnauthorized {
		err = drivers.ErrBMC
	}
	return err
}

// redfishSessions reports whether p is Redfish's list of sessions, and whether
// it is one of them: the card may list its web session there too.
func redfishSessions(p string) (list, one bool) {
	if !strings.HasPrefix(p, "/redfish/v1/") {
		return false, false
	}
	if strings.HasSuffix(p, "/sessions") {
		return true, false
	}
	return false, strings.HasSuffix(p[:strings.LastIndex(p, "/")], "/sessions")
}

// LogoutRequest implements drivers.Driver.
func (Driver) LogoutRequest(r *http.Request) bool {
	p := drivers.Path(r)
	_, one := redfishSessions(p)
	return r.Method == http.MethodDelete && (p == pathSession || one)
}

// Console implements drivers.Driver.
func (Driver) Console(r *http.Request) drivers.ConsoleKind {
	switch {
	case drivers.IsUpgrade(r):
		return drivers.ConsoleStream
	case drivers.Path(r) == pathViewer:
		return drivers.ConsolePage
	}
	return drivers.ConsoleNone
}

// Dropped implements drivers.Driver; the pool confirms it with KeepAlive.
func (Driver) Dropped(r *http.Request, resp *http.Response) bool {
	if resp.StatusCode != http.StatusUnauthorized {
		return false
	}
	p := drivers.Path(r)
	return strings.HasPrefix(p, "/sysmgmt/") || strings.HasPrefix(p, "/redfish/") || strings.HasPrefix(p, "/capconsole/")
}

// PanelLogin implements drivers.Driver: the login form gets the card's own
// answer with a placeholder for the token, whatever was typed, and the first
// pages lead to the dashboard, to which the card's page hands the token in
// the address.
func (Driver) PanelLogin(r *http.Request) (drivers.Answer, bool) {
	p := drivers.Path(r)
	list, _ := redfishSessions(p)
	switch {
	case r.Method == http.MethodPost && list:
		return drivers.Answer{Status: http.StatusCreated, ContentType: "application/json", Body: []byte(`{"Id":"0"}`),
			Header: http.Header{redfishHeader: {placeholder}}}, true
	case r.Method == http.MethodGet && (p == "/" || p == "/restgui" || p == pathStart):
		return drivers.GoTo(pathPanel + "?" + placeholder), true
	case r.Method != http.MethodPost || p != pathSession:
		return drivers.Answer{}, false
	}
	return drivers.Answer{Status: http.StatusCreated, ContentType: "application/json", Body: []byte(`{"authResult":0}`),
		Header: http.Header{tokenHeader: {placeholder}}}, true
}

// Rewrites implements drivers.Driver.
func (Driver) Rewrites(r *http.Request) bool { return drivers.Path(r) == pathConsole }

// RewriteResponse puts Lumarack's address in place of the card's in the
// console's launch address, from which the viewer builds its connection.
func (Driver) RewriteResponse(_ *http.Request, in drivers.Rewrite) ([]byte, error) {
	var body map[string]json.RawMessage
	if err := json.Unmarshal(in.Body, &body); err != nil {
		return nil, drivers.ErrBMC
	}
	var loc string
	if raw, ok := body["Location"]; !ok || json.Unmarshal(raw, &loc) != nil {
		return in.Body, nil
	}
	u, err := url.Parse(loc)
	if err != nil || u.Opaque != "" || strings.HasPrefix(u.Path, "//") {
		return nil, drivers.ErrBMC
	}
	port := in.Origin.Port()
	if port == "" {
		port = "443"
	}
	q := strings.Split(u.RawQuery, "&")
	for i, kv := range q {
		switch k, _, _ := strings.Cut(kv, "="); strings.ToLower(k) {
		case "ip":
			q[i] = k + "=" + url.QueryEscape(in.Origin.Hostname())
		case "kvmport":
			q[i] = k + "=" + port
		}
	}
	// Relative to Lumarack, whatever host the card named.
	u.Scheme, u.Host, u.User, u.RawQuery = "", "", nil, strings.Join(q, "&")
	if body["Location"], err = json.Marshal(u.String()); err != nil {
		return nil, drivers.ErrBMC
	}
	return json.Marshal(body)
}
