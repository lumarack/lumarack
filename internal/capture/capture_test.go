package capture

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	user     = "capture-user"
	pw       = /* #nosec G101 */ `hunter 2&"ä`
	cookie   = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"
	csrf     = "Zm9vYmFyMTIzNDU2"
	hostName = "bmc-prod-7.corp.example"
)

func q(s string) string { b, _ := json.Marshal(s); return string(b) }

// recording holds each secret in every place a panel is known to put one.
func recording() string {
	b64 := base64.StdEncoding.EncodeToString([]byte(pw))
	return `{"log":{"version":"1.2","creator":{"name":"x"},"entries":[
	{"serverIPAddress":"10.20.30.40","request":{"method":"POST","url":"https://` + hostName + `/cgi/login.cgi?ip=10.20.30.40&url_name=topmenu",
		"headers":[{"name":"Host","value":"` + hostName + `"},{"name":"Content-Type","value":"application/x-www-form-urlencoded"},
			{"name":"password","value":` + q(`"`+pw+`"`) + `},{"name":"Referer","value":"https://` + hostName + `/ABC1234567/x"}],"cookies":[],
		"postData":{"mimeType":"application/x-www-form-urlencoded","text":` + q("name="+user+"&pwd="+url.QueryEscape(b64)+"&check=00") + `}},
	 "response":{"status":200,"headers":[{"name":"Set-Cookie","value":"SID=` + cookie + `; path=/; secure; HttpOnly"}],"cookies":[],
		"content":{"mimeType":"text/html","text":` + q(`<title>`+hostName+`</title> SN CN7016-1234 <script src="/js/util.js"></script>`+
		`<script>SmcCsrfInsert("CSRF_TOKEN", "`+csrf+`"); go("/cgi/url_redirect.cgi?url_name=mainmenu")</script>`) + `}}},
	{"request":{"method":"GET","url":"wss://` + hostName + `:443/wss/ircport?key=` + cookie + `","headers":[{"name":"CSRF_TOKEN","value":"` + csrf + `"},
			{"name":"Cookie","value":"SID=` + cookie + `; lang=en"}],"cookies":[{"name":"SID","value":"` + cookie + `"}]},
	 "response":{"status":101,"headers":[],"content":{"mimeType":"application/json","text":` + q(`{"authResult":0,"session_key":"`+cookie+`",
		"SerialNumber":"CN70161234","mac":"0c:c4:7a:11:22:33","nested":{"note":"server of Alice","00:11:22:33:44:55":true},"list":["10.0.0.9"],"message":"JS_ERR_LOST"}`) + `}},
	 "_webSocketMessages":[{"type":"send","opcode":2,"data":"` + base64.StdEncoding.EncodeToString([]byte("\x01"+cookie)) + `"},
		{"type":"receive","opcode":1,"data":"welcome Alice"}]},
	{"request":{"method":"POST","url":"https://` + hostName + `/json/login_session","headers":[],"postData":{"mimeType":"application/json",
		"text":` + q(`{"method":"login","user_login":`+q(user)+`,"password":`+q(pw)+`}`) + `}},
	 "response":{"status":200,"headers":[],"content":{"mimeType":"text/xml","encoding":"base64","text":"` +
		base64.StdEncoding.EncodeToString([]byte(`<root serial="CN70161234"><authResult>0</authResult><forwardUrl>index.html?ST1=`+cookie+`</forwardUrl></root>`)) + `"}}}
	]}}`
}

func TestScrub(t *testing.T) {
	t.Parallel()
	out, rep, err := Scrub([]byte(recording()))
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for _, secret := range []string{user, pw, "hunter", cookie, csrf, hostName, "prod", "corp", "10.20", "10.0.0.9", "Alice", "CN70", "0c:c4", "00:11:22",
		"ABC123", base64.StdEncoding.EncodeToString([]byte(pw)), url.QueryEscape(pw)} {
		if strings.Contains(got, secret) {
			t.Errorf("holds %q", secret)
		}
	}
	for _, want := range []string{"1. POST /cgi/login.cgi", "url_name=topmenu", "pwd: text <password", "check: text", "names /cgi/url_redirect.cgi",
		"names /js/util.js", "set-cookie: SID = <hex, 32, V", "secure", "2. GET wss:/wss/ircport (port 443)", "authResult: 0", "message: text JS_ERR_LOST",
		"session_key: text <hex, 32, V", "sends message 1: binary, 33 bytes; holds V", "gets message 1: text, 13 bytes", "forwardUrl: text <text",
		"header csrf_token: <", "3 requests, 1 addresses", "3. POST /json/login_session", "method: text login", "password: text <password, V"} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q", want)
		}
	}
	if rep.Requests != 3 || rep.Caught != 0 || rep.Removed[kindCookie] == 0 || rep.Removed[kindFrame] != 2 {
		t.Errorf("report = %+v", rep)
	}
	if t.Failed() {
		t.Log(got)
	}
}

func TestScrubRefuses(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]string{"empty": "", "other JSON": `{"a":1}`, "a page": "<html>secret-value</html>", "no entries": `{"log":{"entries":[]}}`,
		"cut": recording()[:900], "wrong types": `{"log":{"entries":[{"request":{"url":{"secret":"x"}}}]}}`} {
		if out, _, err := Scrub([]byte(in)); !errors.Is(err, ErrNotHAR) || out != nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", name, err)
		}
	}
	many := `{"log":{"entries":[` + strings.Repeat(`{},`, maxEntries) + `{}]}}`
	if _, _, err := Scrub([]byte(many)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("many entries: %v", err)
	}
	// What a hostile card could put into one answer (R3): each ends quickly.
	long := strings.Repeat("n", 1<<20)
	for name, body := range map[string]string{
		"a long name over an array": `{"` + long + `":[` + strings.Repeat("1,", 1<<20) + `1]}`,
		"a long element":            `<?xml version="1.0"?><` + long + strings.Repeat(` a="1"`, 1000) + `></` + long + `>`,
		"spaces before many names":  strings.Repeat(" ", 3<<20) + "[" + strings.Repeat(`{"name":"a"},`, 20000) + "{}]",
		"many links":                strings.Repeat(`"/js/a.js"`, 1<<18),
	} {
		start := time.Now()
		if _, _, err := Scrub([]byte(`{"log":{"entries":[{"response":{"content":{"text":` + q(body) + `}}}]}}`)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s took %s", name, d)
		}
	}
	for name, e := range map[string]string{
		"a form in very many parts": `{"response":{"content":{"mimeType":"application/x-www-form-urlencoded","text":"x=` + strings.Repeat("&a", 2<<20-2) + `"}}}`,
		"a long name before many":   `{"request":{"url":"https://h.example/?` + strings.Repeat("n", 32000) + "token=1" + strings.Repeat("&a", 16000) + `"}}`,
		"an address in many parts":  `{"request":{"url":"https://h.example/?token=` + strings.Repeat("a&", 2<<20) + `"}}`,
	} {
		start := time.Now()
		if _, _, err := Scrub([]byte(`{"log":{"entries":[` + e + `]}}`)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s took %s", name, d)
		}
	}
	for name, e := range map[string]string{
		"many messages":        `{"_webSocketMessages":[` + strings.Repeat("{},", maxMessages) + `{}]}`,
		"many messages in all": strings.Repeat(`{"_webSocketMessages":[{},{},{},{},{},{},{},{}]},`, 2501) + "{}",
		"many headers":         `{"request":{"headers":[` + strings.Repeat("{},", maxParts) + `{}]}}`,
		"a long header":        `{"request":{"headers":[{"name":"x","value":"` + strings.Repeat("a,", maxLine) + `"}]}}`,
	} {
		if _, _, err := Scrub([]byte(`{"log":{"entries":[` + e + `]}}`)); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: %v", name, err)
		}
	}
	deep := `{"log":{"entries":[{"response":{"content":{"text":` + q(strings.Repeat("[", 5000)+`"deep-secret-value"`+strings.Repeat("]", 5000)) + `}}}]}}`
	if out, _, err := Scrub([]byte(deep)); err != nil || strings.Contains(string(out), "deep-secret") {
		t.Errorf("deep: %v", err)
	}
}

// Tokens and passwords in places where names stand (R3).
func TestScrubDisguised(t *testing.T) {
	t.Parallel()
	one := func(req, resp string) string {
		out, _, err := Scrub([]byte(`{"log":{"entries":[{"request":` + req + `,"response":` + resp + `}]}}`))
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	for name, tc := range map[string]struct{ req, resp, gone, stays string }{
		"a WebSocket protocol": {`{"headers":[{"name":"Sec-WebSocket-Protocol","value":"binary, tkQpLmZrWvXs"}]}`, `{}`, "tkqplm", "binary, <"},
		"a token as a path":    {`{"url":"https://h.example/kvm/aB3dE5fGhIjKlMnOp/x.html"}`, `{}`, "aB3dE", "/kvm/<"},
		"a token as a body":    {`{}`, `{"content":{"mimeType":"text/plain","text":"QWxhZGRpbjpvcGVuIHNl="}}`, "QWxh", "left out"},
		"a password in parts":  {`{"url":"https://h.example/l?password=Abc;Winter"}`, `{}`, "Winter", "password=<password"},
		"a form in parts":      {`{"postData":{"mimeType":"application/x-www-form-urlencoded","text":"pwd=Abc&Winter"}}`, `{}`, "Winter", "pwd: text <password"},
		"a short IPv6 address": {`{"url":"https://h.example/fd00::5/a"}`, `{}`, "fd00", "/a"},
	} {
		if out := one(tc.req, tc.resp); strings.Contains(out, tc.gone) || !strings.Contains(out, tc.stays) {
			t.Errorf("%s: %s", name, out)
		}
	}
	for _, v := range []string{"url_redirect.cgi", "man_ikvm_html5_bootstrap", "XSRF-TOKEN", "SmcCsrfInsert", "ManagerFirmwareVersion", "x-auth-token",
		"IPMIPrivilegeLevel2", "iDRAC9.min.js", "getServerInfoAndStatus"} {
		if !plainName(v) {
			t.Errorf("%s is not taken for a name", v)
		}
	}
}

func TestAddressLike(t *testing.T) {
	t.Parallel()
	for _, a := range []string{"fe80::3ec:efff:fe12:3456", "::1:2:3", "fd00::5", "2001:db8:0:1:2:3:4:5", "::1", "fe80::", "10.0.0.1", "0c:c4:7a:01:02:03"} {
		if got := addressLike.ReplaceAllString("at "+a+" x", "-"); got != "at - x" {
			t.Errorf("%s leaves %q", a, got)
		}
	}
	for _, a := range []string{"path=/; secure", "a: b", "1. GET / -> 200", "header x: V1"} {
		if addressLike.MatchString(a) {
			t.Errorf("%q is taken for an address", a)
		}
	}
}

// FuzzScrub puts a secret into any place of a recording: it never comes
// out where its name tells what it is, and nothing of a page's or a
// message's text comes out at all.
func FuzzScrub(f *testing.F) {
	f.Add("s3cr3t-Value", "token", "application/json", "a text", uint8(0))
	f.Add("pässword \"x\"", "pwd", "text/xml", "<html>", uint8(3))
	f.Add("Zm9vYmFyMTIz", "x-auth-token", "", "{", uint8(5))
	f.Fuzz(func(t *testing.T, secret, field, contentType, text string, place uint8) {
		// A value that could be a word of the result proves nothing.
		if len(secret) < 10 || !strings.ContainsAny(secret, "0123456789") || strings.TrimSpace(secret) != secret || strings.Contains(field+contentType+text, secret) ||
			strings.ContainsAny(secret, "<>, ;=\"") || !sensitive.MatchString(field) || strings.ToValidUTF8(secret, "") != secret {
			return
		}
		e := map[string]any{}
		req := map[string]any{"method": "GET", "url": "https://h.example/a"}
		resp := map[string]any{"status": 200}
		e["request"], e["response"] = req, resp
		body := func(v string) map[string]any { return map[string]any{"mimeType": contentType, "text": v} }
		object, _ := json.Marshal(map[string]any{"x": []any{map[string]string{field: secret}}})
		switch place % 8 {
		case 0:
			req["headers"] = []any{map[string]string{"name": field, "value": secret}}
		case 1:
			req["url"] = "https://h.example/a?" + url.QueryEscape(field) + "=" + url.QueryEscape(secret)
		case 2:
			resp["cookies"] = []any{map[string]string{"name": field, "value": secret}}
		case 3:
			req["postData"] = body(string(object))
		case 4:
			req["postData"] = body(url.QueryEscape(field) + "=" + url.QueryEscape(secret))
		case 5:
			resp["content"] = body("<p>" + text + secret + "</p>")
		case 6:
			e["_webSocketMessages"] = []any{map[string]any{"type": "send", "opcode": 1, "data": text + secret}}
		case 7:
			resp["content"] = body(string(object))
		}
		in, err := json.Marshal(map[string]any{"log": map[string]any{"entries": []any{e, e}}})
		if err != nil {
			return
		}
		out, _, err := Scrub(in)
		if err == nil && strings.Contains(string(out), secret) {
			t.Fatalf("place %d: %s", place%8, out)
		}
	})
}
