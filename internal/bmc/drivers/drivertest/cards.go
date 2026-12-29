package drivertest

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/coder/websocket"
)

// Card is a vendor's fake web panel. It answers what the sources named in
// the drivers' briefs say, and for an iDRAC 9 and a Supermicro what cleaned
// recordings of two real cards show (R0.19). Its pages (pages.go) take the
// same steps as the cards' own pages; their scripts are written anew.
type Card struct {
	user, password string
	// proto speaks the vendor's protocol; the card's mu is held.
	proto func(c *Card, w http.ResponseWriter, r *http.Request, body []byte) bool

	mu       sync.Mutex
	sessions map[string]string // cookie value to token
	first    string            // the iDRAC8's other token
	redfish  map[string]string // a Supermicro's Redfish sessions, ID to token
	logins   int
	logouts  int
	refuse   string
	seen     []CardRequest
}

// CardRequest is one request a Card got. Target is its path and query.
type CardRequest struct {
	Method, Target string
	Header         http.Header
	Body           string
}

// Refuse makes the card answer logins as in the case how: "password",
// "full", "change" or "gone" (404). With "data", a Supermicro takes the login
// and then refuses what its menu asks.
func (c *Card) Refuse(how string) { c.mu.Lock(); defer c.mu.Unlock(); c.refuse = how }

// Counts returns the login requests, the logouts and the open sessions.
func (c *Card) Counts() (logins, logouts, open int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.logins, c.logouts, len(c.sessions)
}

// Drop forgets every session, as a restarted card does.
func (c *Card) Drop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.sessions)
	clear(c.redfish)
}

// RedfishOpen is the number of open Redfish sessions of a Supermicro.
func (c *Card) RedfishOpen() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.redfish) }

// Seen returns the requests so far.
func (c *Card) Seen() []CardRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]CardRequest(nil), c.seen...)
}

// Secrets returns the open sessions' cookies and tokens.
func (c *Card) Secrets() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for k, v := range c.sessions {
		out = append(out, k, v)
	}
	for _, v := range c.redfish {
		out = append(out, v)
	}
	if c.first != "" {
		out = append(out, c.first)
	}
	return out
}

func (c *Card) open() (cookie, token string) {
	cookie, token = randHex()[:32], randHex()[:32]
	c.sessions[cookie] = token
	return cookie, token
}

// login counts an attempt and says what to answer: "" for a good one.
func (c *Card) login(user, password string) string {
	c.logins++
	switch {
	case c.refuse != "" && c.refuse != "data":
		return c.refuse
	case user != c.user || password != c.password:
		return "password"
	}
	return ""
}

// session returns the request's session, checking its token in header.
func (c *Card) session(r *http.Request, cookie, header string) (id string, ok bool) {
	ck, err := r.Cookie(cookie)
	if err != nil {
		return "", false
	}
	token, ok := c.sessions[ck.Value]
	if ok && header != "" && r.Header.Get(header) != token {
		return "", false
	}
	return ck.Value, ok
}

// ServeHTTP implements http.Handler.
func (c *Card) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	c.mu.Lock()
	c.seen = append(c.seen, CardRequest{Method: r.Method, Target: r.URL.RequestURI(), Header: r.Header.Clone(), Body: string(body)})
	var secrets []string
	for id, token := range c.sessions {
		secrets = append(secrets, id, token)
	}
	switch r.URL.Path {
	case "/header-leak":
		w.Header().Set("Etag", strings.Join(secrets, " "))
	case "/token-leak":
		// The token, or the cookie of a card that has none.
		for id, token := range c.sessions {
			if !strings.Contains(fmt.Sprint(r.Header), token) {
				token = id
			}
			_, _ = io.WriteString(w, "before "+token+" after") // #nosec G705 -- a fake for tests
		}
		c.mu.Unlock()
		return
	}
	done := c.proto(c, w, r, body)
	c.mu.Unlock()
	if done {
		return
	}
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		if ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{"*"}}); err == nil {
			_, _, _ = ws.Read(r.Context())
			_ = ws.CloseNow()
		}
		return
	}
	http.NotFound(w, r)
}

func newCard(proto func(*Card, http.ResponseWriter, *http.Request, []byte) bool) *Card {
	return &Card{user: "root", password: Password, proto: proto, sessions: map[string]string{}, redfish: map[string]string{}}
}

func writePacked(w http.ResponseWriter, contentType, body string) bool {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Encoding", "gzip")
	z := gzip.NewWriter(w)
	_, _ = io.WriteString(z, body)
	_ = z.Close()
	return true
}

func write(w http.ResponseWriter, status int, contentType, body string) bool {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body) // #nosec G705 -- a fake for tests
	return true
}

func setCookie(w http.ResponseWriter, name, value string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

// IDRAC9 is a fake iDRAC9.
func IDRAC9() *Card {
	return newCard(func(c *Card, w http.ResponseWriter, r *http.Request, _ []byte) bool {
		// #nosec G101 -- names
		const session, cookie, token = "/sysmgmt/2015/bmc/session", "-http-session-", "XSRF-TOKEN"
		id, ok := c.session(r, cookie, token)
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Location", "/restgui/start.html")
			w.WriteHeader(http.StatusFound)
			return true
		case r.URL.Path == "/restgui/start.html":
			return write(w, 200, "text/html", idrac9Login)
		case r.URL.Path == "/restgui/index.html":
			return write(w, 200, "text/html", idrac9Panel)
		case r.URL.Path == "/restgui/vconsole/index.html":
			return write(w, 200, "text/html", idrac9Viewer)
		case r.URL.Path == "/sysmgmt/2015/bmc/info":
			// It answers without a session, so it proves nothing.
			return write(w, 200, "application/json", `{"Attributes":{"iDRACName":"idrac-test"}}`)
		case r.URL.Path == session && r.Method == http.MethodPost:
			unquote := func(h string) string { return strings.TrimSuffix(strings.TrimPrefix(r.Header.Get(h), `"`), `"`) }
			user, password, basic := r.BasicAuth()
			if !basic {
				user, password = unquote("user"), unquote("password")
			}
			if user == "" && password == "" {
				return write(w, 400, "text/html", `{"authResult":99}`)
			}
			switch c.login(user, password) {
			case "":
			case "password":
				return write(w, 401, "application/json", `{"authResult":1,"blockingTime":0}`)
			case "full":
				return write(w, 200, "application/json", `{"authResult":5}`)
			case "change":
				ck, tk := c.open()
				setCookie(w, cookie, ck)
				w.Header().Set(token, tk)
				return write(w, 201, "application/json", `{"authResult":7}`)
			default:
				return write(w, 404, "text/html", "gone")
			}
			ck, tk := c.open()
			setCookie(w, cookie, ck)
			w.Header().Set(token, tk)
			return write(w, 201, "application/json", `{"authResult":0}`)
		case strings.HasPrefix(r.URL.Path, "/redfish/v1"):
			// The same token under another name; the first one is not looked at.
			if _, ok := c.session(r, cookie, "X-Auth-Token"); !ok {
				return write(w, 401, "application/json", `{"error":{}}`)
			}
			return write(w, 200, "application/json", `{"ok":true}`)
		case !strings.HasPrefix(r.URL.Path, "/sysmgmt/"):
			return false
		case !ok, r.URL.Path == session && r.Method == http.MethodGet:
			// The session resource cannot be read, not even with a session.
			return write(w, 401, "application/json", `{"authResult":1}`)
		case r.URL.Path == session && r.Method == http.MethodDelete:
			delete(c.sessions, id)
			c.logouts++
			return write(w, 200, "application/json", `{}`)
		case r.URL.Path == "/sysmgmt/2015/server/vconsole":
			// Packed whether or not it was asked for, as the card's pages are.
			return writePacked(w, "application/json", `{"Location":"https://`+Addr+`/restgui/vconsole/index.html?ip=`+Addr+`&kvmport=443&title=a%20b&VCSID=1"}`)
		case r.URL.Path == "/sysmgmt/packed-leak":
			return writePacked(w, "application/json", `{"Location":"/x?VCSID=`+id+`&title=after"}`)
		case r.URL.Path == "/sysmgmt/leak":
			return write(w, 200, "text/plain", "before "+id+" after")
		}
		return write(w, 200, "application/json", `{"ok":true}`)
	})
}

// IDRAC8 is a fake iDRAC8. Its pages are stored packed, as on the card.
func IDRAC8() *Card {
	return newCard(func(c *Card, w http.ResponseWriter, r *http.Request, body []byte) bool {
		const cookie = "-http-session-"
		packed := func(page string) bool {
			if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				return false
			}
			var b bytes.Buffer
			z := gzip.NewWriter(&b)
			_, _ = io.WriteString(z, page)
			_ = z.Close()
			w.Header().Set("Content-Encoding", "gzip")
			return write(w, 200, "text/html", b.String())
		}
		// Its pages load their texts by it, and stop without a word if it is
		// missing (R0.19).
		w.Header()["X_language"] = []string{"en"}
		id, ok := c.session(r, cookie, "ST2")
		answer := func(result, forward string) bool {
			return write(w, 200, "text/xml", `<?xml version="1.0" encoding="UTF-8"?> <root> <status>ok</status> <authResult>`+result+
				`</authResult> <forwardUrl>`+forward+`</forwardUrl> </root>`)
		}
		switch {
		case r.URL.Path == "/login.html":
			return packed(idrac8Login)
		case r.URL.Path == "/":
			w.Header().Set("Location", "/start.html")
			w.WriteHeader(http.StatusFound)
			return true
		case r.URL.Path == "/start.html":
			return packed(`<!doctype html><title></title><script>location.href = '/login.html';</script>`)
		case r.URL.Path == "/ImageLoader.jsesp":
			// A script that the card calls a page (R0.19).
			return packed(`function preloadSysSummary() { return 'Login'; }`)
		case r.URL.Path == "/index.html":
			if c.refuse == "quote" {
				// No address that Go reads, with the tokens in it.
				w.Header().Set("Location", "/%zz?"+r.URL.RawQuery)
				return write(w, http.StatusFound, "text/html", "moved")
			}
			// Only with the session's tokens in its address, and one of them in
			// the page.
			ck, err := r.Cookie(cookie)
			q := "ST1=" + c.first + ",ST2="
			if err != nil || c.sessions[ck.Value] == "" || r.URL.RawQuery != q+c.sessions[ck.Value] {
				w.Header().Set("Location", "/start.html")
				return write(w, http.StatusFound, "text/html", "moved")
			}
			return packed(idrac8Panel + "<script>const TOKEN_VALUE = '" + c.sessions[ck.Value] + "';</script>")
		case r.URL.Path == "/data" && r.URL.RawQuery == "get=prodServerGen":
			return write(w, 200, "text/xml", `<?xml version="1.0" encoding="UTF-8"?> <root> <prodServerGen>13G</prodServerGen> <status>ok</status> </root>`)
		case r.URL.Path == "/data/login" && r.Method == http.MethodPost:
			f := formOf(body)
			switch c.login(f["user"], f["password"]) {
			case "":
				ck, tk := c.open()
				setCookie(w, cookie, ck)
				c.first = randHex()[:32]
				return answer("0", "index.html?ST1="+c.first+",ST2="+tk)
			case "password":
				return answer("1", "")
			case "full":
				return answer("5", "")
			case "change":
				ck, _ := c.open()
				setCookie(w, cookie, ck)
				return answer("0", "defaultcred.html")
			}
			return write(w, 404, "text/html", "gone")
		case r.URL.Path == "/session":
			return write(w, 200, "application/json", `{"aimGetIntProp":{"scl_int_enabled":0},"status":"OK"}`)
		case !strings.HasPrefix(r.URL.Path, "/data"):
			return false
		case !ok && r.URL.Path != "/data/logout":
			return write(w, 401, "text/html", "")
		case r.URL.Path == "/data/logout":
			if ck, err := r.Cookie(cookie); err == nil {
				id = ck.Value
			}
			delete(c.sessions, id)
			c.logouts++
			return write(w, 200, "text/xml", "<root/>")
		}
		return write(w, 200, "text/xml", "<root><pwState>1</pwState></root>")
	})
}

// ILO is a fake iLO of a generation, such as "iLO 5".
func ILO(generation string) *Card {
	return newCard(func(c *Card, w http.ResponseWriter, r *http.Request, body []byte) bool {
		const cookie = "sessionKey"
		id, ok := c.session(r, cookie, "")
		var in struct {
			Method   string `json:"method"`
			User     string `json:"user_login"`
			Password string `json:"password"`
			Key      string `json:"session_key"`
		}
		_ = json.Unmarshal(body, &in)
		lost := func() bool {
			return write(w, 403, "application/x-javascript", `{"message":"JS_ERR_LOST_SESSION","details":"Invalid session."}`)
		}
		switch {
		case strings.TrimSuffix(r.URL.Path, "/") == "/redfish/v1":
			oem := "Hpe"
			if generation == "iLO 4" {
				oem = "Hp"
			}
			return write(w, 200, "application/json", fmt.Sprintf(`{"Vendor":"HPE","Oem":{%q:{"Manager":[{"ManagerType":%q,"ManagerFirmwareVersion":"2.72"}]}}}`, oem, generation))
		case r.URL.Path == "/" || r.URL.Path == "/index.html":
			return write(w, 200, "text/html", iloPage)
		case r.URL.Path == "/json/login_session" && r.Method == http.MethodPost && in.Method == "login":
			switch c.login(in.User, in.Password) {
			case "":
			case "password":
				return write(w, 403, "application/x-javascript", `{"message":"JS_ERR_FAILED_LOGIN_ATTEMPT","details":"Invalid login attempt."}`)
			default:
				return write(w, 500, "application/x-javascript", `{"message":"JS_ERR_OTHER"}`)
			}
			ck, _ := c.open() // the panel's script sets the cookie
			return write(w, 200, "application/x-javascript", `{"session_key":"`+ck+`","user_name":"x"}`)
		case !strings.HasPrefix(r.URL.Path, "/json/"):
			return false
		case !ok || r.Method == http.MethodPost && in.Key != id:
			return lost()
		case r.URL.Path == "/json/login_session" && in.Method == "logout":
			delete(c.sessions, id)
			c.logouts++
			return write(w, 200, "application/x-javascript", `{}`)
		case r.URL.Path == "/json/session_info":
			return write(w, 200, "application/x-javascript; charset=utf-8", `{"session_key":"`+id+`","user_name":"x"}`)
		case r.URL.Path == "/json/leak":
			return write(w, 200, "text/plain", "before "+id+" after")
		}
		return write(w, 200, "application/x-javascript", `{"ok":true}`)
	})
}

// Supermicro is a fake X11 or X12 board; redfish is its service root, or ""
// for a board with older firmware, whose page does not log in to Redfish.
func Supermicro(redfish string) *Card {
	return newCard(func(c *Card, w http.ResponseWriter, r *http.Request, body []byte) bool {
		const cookie = "SID"
		const sessions = "/redfish/v1/SessionService/Sessions"
		loginPage, menu := smcLogin, smcMenu
		if redfish == "" {
			loginPage, menu = smcOldLogin, smcOldMenu
		}
		id, ok := c.session(r, cookie, "")
		rid := ""
		for k, v := range c.redfish {
			if v == r.Header.Get("X-Auth-Token") {
				rid = k
			}
		}
		// Like a board that reads only the first cookie, and the first of a
		// name: an empty one it had deleted must not come back.
		if sent := r.Header.Get("Cookie"); redfish != "" && sent != "" && (!strings.HasPrefix(sent, cookie+"=") || strings.HasPrefix(sent, cookie+"=;")) {
			ok, rid = false, ""
		}
		// The board takes two slashes for one.
		path := strings.ReplaceAll(r.URL.Path, "//", "/")
		switch {
		case r.URL.Path == "/redfish/v1/":
			if redfish == "" {
				return write(w, 404, "text/html", "")
			}
			return write(w, 200, "application/json", redfish)
		case path == sessions && r.Method == http.MethodPost && c.refuse == "gone":
			return write(w, 404, "text/html", "")
		case path == sessions && r.Method == http.MethodPost && redfish != "":
			var in struct{ UserName, Password string }
			_ = json.Unmarshal(body, &in)
			if c.refuse == "password" || in.UserName != c.user || in.Password != c.password {
				c.logins++
				return write(w, 401, "application/json", `{"error":{}}`)
			}
			rid := randHex()[:8]
			c.redfish[rid] = randHex()[:32]
			w.Header().Set("X-Auth-Token", c.redfish[rid])
			w.Header().Set("Location", sessions+"/"+rid)
			// Seen on a real board: the panel's cookie comes here, and
			// others are deleted with a date that Go does not read.
			ck, _ := c.open()
			w.Header().Add("Set-Cookie", cookie+"=; expires=Thursday,01-Jan-1970 00:00:00 GMT; ; Secure; HttpOnly")
			w.Header().Add("Set-Cookie", cookie+"="+ck+"; path=/ ; ; Secure; HttpOnly")
			w.Header().Add("Set-Cookie", "Token=; path=/; expires=Thursday,01-Jan-1970 00:00:00 GMT; ")
			return write(w, 201, "application/json", `{"Id":"`+rid+`"}`)
		case strings.HasPrefix(path, "/redfish/v1/") && redfish != "":
			switch {
			case rid == "":
				return write(w, 401, "application/json", `{"error":{}}`)
			case r.Method == http.MethodDelete && strings.HasPrefix(path, sessions+"/"):
				delete(c.redfish, strings.TrimPrefix(path, sessions+"/"))
				return write(w, 204, "application/json", "")
			}
			return write(w, 200, "application/json", `{"ok":true}`)
		case r.URL.Path == "/":
			return write(w, 200, "text/html", loginPage)
		case r.URL.Path == "/cgi/login.cgi":
			f := formOf(body)
			name := f["name"]
			if redfish != "" {
				name = f["?name"] // so its own page sends it
			}
			user, _ := base64.StdEncoding.DecodeString(name)
			pw, _ := base64.StdEncoding.DecodeString(f["pwd"])
			how := c.login(string(user), string(pw))
			if f["check"] != "00" && how == "" {
				how = "password"
			}
			if how == "gone" {
				return write(w, 404, "text/html", "")
			}
			if how != "" {
				return write(w, 200, "text/html", loginPage)
			}
			if redfish == "" || !ok {
				ck, _ := c.open()
				setCookie(w, cookie, ck)
			}
			if redfish == "" {
				return write(w, 200, "text/html", `<script>location.href="/cgi/url_redirect.cgi?url_name=mainmenu"</script>`)
			}
			return write(w, 200, "text/html", `<script>location.href="/cgi/url_redirect.cgi?url_name=topmenu"</script>`)
		case r.URL.Path == "/js/lang/dictionary_en.js":
			return write(w, 200, "text/javascript", `window.dict = {menu: 'Menu'};`)
		case !strings.HasPrefix(r.URL.Path, "/cgi/"):
			return false
		case !ok || !strings.HasPrefix(r.Header.Get("Referer"), "https://"+r.Host+"/"), r.Header.Get("X-Auth-Token") != "":
			// Some firmware says it inside the page only.
			return write(w, 200, "text/html", `<script>top.location="/"</script>`)
		case r.URL.Path == "/cgi/logout.cgi":
			delete(c.sessions, id)
			c.logouts++
			return write(w, 200, "text/html", "")
		case r.Method == http.MethodPost && r.Header.Get("CSRF_TOKEN") != c.sessions[id]:
			return write(w, 200, "text/html", "refused")
		case r.Method == http.MethodPost && r.URL.Path == "/cgi/xml_dispatcher.cgi" && c.refuse != "data":
			return write(w, 200, "application/xml; charset=UTF-8", `<?xml version="1.0"?><IPMI><Platform Cap="0"/></IPMI>`)
		case strings.EqualFold(r.URL.Query().Get("url_name"), "topmenu"):
			return write(w, 200, "text/html", strings.Replace(menu, "TOKEN_HERE", c.sessions[id], 1))
		case r.URL.Query().Get("url_name") == "mainmenu":
			return write(w, 200, "text/html", strings.Replace(menu, "TOKEN_HERE", c.sessions[id], 1))
		case r.URL.Query().Get("url_name") == "Snapshot":
			// The console's preview comes from the pages' address.
			return write(w, 200, "image/bmp", "BM picture")
		case r.URL.Query().Get("url_name") == "leakpicture":
			return write(w, 200, "image/bmp", "BM "+c.sessions[id]+" after")
		case r.URL.Query().Get("url_name") == "leak":
			return write(w, 200, "text/html", "before "+id+" after")
		}
		return write(w, 200, "text/html", "page")
	})
}

func formOf(body []byte) map[string]string {
	out := map[string]string{}
	r, err := http.NewRequest(http.MethodPost, "/", bytes.NewReader(body)) //nolint:noctx // parsed, never sent
	if err != nil {
		return out
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if r.ParseForm() == nil {
		for k := range r.PostForm {
			out[k] = r.PostForm.Get(k)
		}
	}
	return out
}
