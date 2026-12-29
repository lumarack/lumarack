package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
)

// TestTokenOnlyOnLogin (G5, T217): a card's token reaches the browser only in
// the answer to a login by hand that worked, and a session cookie never does.
func TestTokenOnlyOnLogin(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	status := http.StatusCreated
	e.serve(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("XSRF-TOKEN", "token-of-idrac")
		w.Header().Set("X-Auth-Token", "token-of-redfish")
		w.Header().Set("Set-Cookie", "-http-session-=secret-session; Path=/; Secure; HttpOnly")
		w.WriteHeader(status)
	})
	_, c := e.open(t)
	const idrac, redfish = "/sysmgmt/2015/bmc/session", "/redfish/v1/SessionService/Sessions"
	for _, tc := range []struct {
		name, method, path string
		status             int
		header             string // the one passed down
	}{
		{"iDRAC login", http.MethodPost, idrac, http.StatusCreated, "Xsrf-Token"},
		{"Redfish login", http.MethodPost, redfish, http.StatusCreated, "X-Auth-Token"},
		{"Redfish login, slash", http.MethodPost, redfish + "/", http.StatusOK, "X-Auth-Token"},
		{"refused login", http.MethodPost, redfish, http.StatusUnauthorized, ""},
		{"reading sessions", http.MethodGet, redfish, http.StatusOK, ""},
		{"ending a session", http.MethodDelete, idrac, http.StatusOK, ""},
		{"another path", http.MethodPost, "/redfish/v1/Systems", http.StatusOK, ""},
		{"below the login", http.MethodPost, redfish + "/7", http.StatusOK, ""},
	} {
		status = tc.status
		var body io.Reader
		if tc.method == http.MethodPost {
			body = strings.NewReader("{}")
		}
		rec, _ := e.do(e.req(t, c, tc.method, tc.path, body))
		if rec.Code != tc.status {
			t.Fatalf("%s: %d", tc.name, rec.Code)
		}
		for _, h := range []string{"Xsrf-Token", "X-Auth-Token"} {
			if got := rec.Header().Get(h) != ""; got != (h == tc.header) {
				t.Errorf("%s: %s passed %v", tc.name, h, got)
			}
		}
		if strings.Contains(strings.Join(rec.Header()["Set-Cookie"], ";"), "secret-session") {
			t.Errorf("%s: session cookie in the browser", tc.name)
		}
	}
}

// TestILOKeyFromAnswerOnly (T27, T28): the session key of an iLO comes from
// the card's own login answer; one the browser names reaches no card.
func TestILOKeyFromAnswerOnly(t *testing.T) {
	t.Parallel()
	const key = "0123456789abcdef0123456789ABCDEF"
	for _, tc := range []struct{ name, answer, want string }{
		{"key", `{"session_key":"` + key + `","user_name":"x"}`, key},
		{"not a key", `{"session_key":"x; Domain=evil"}`, ""},
		{"no JSON", `<html>`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newBMCEnv(t)
			e.serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, tc.answer) })
			_, c := e.open(t)
			sent := func() string {
				rs := e.requests()
				ck, err := rs[len(rs)-1].Cookie("sessionKey")
				if err != nil {
					return ""
				}
				return ck.Value
			}
			get := func() {
				r := e.req(t, c, http.MethodGet, "/json/overview", nil)
				r.AddCookie(&http.Cookie{Name: "sessionKey", Value: "fedcba9876543210fedcba9876543210"}) //nolint:gosec // G124: a request cookie
				e.do(r)
			}
			get()
			if got := sent(); got != "" {
				t.Fatalf("planted key %q reached the card", got)
			}
			rec, _ := e.do(e.req(t, c, http.MethodPost, "/json/login_session", strings.NewReader("{}")))
			if rec.Body.String() != tc.answer {
				t.Fatalf("answer %q", rec.Body)
			}
			get()
			if got := sent(); got != tc.want {
				t.Fatalf("key %q, want %q", got, tc.want)
			}
		})
	}
}

// TestLoginActions (T218): the links of the page about a failed login work
// only by a click on the panel's own origin; Open directly leads to the
// stored address and is written down.
func TestLoginActions(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	_, c := e.open(t)
	click := map[string]string{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-User": "?1"}
	do := func(cookie, method, action string, change map[string]string) (int, http.Header) {
		r := e.req(t, cookie, method, actionPrefix+action, nil)
		for k, v := range click {
			r.Header.Set(k, v)
		}
		for k, v := range change {
			if v == "" {
				r.Header.Del(k)
			} else {
				r.Header.Set(k, v)
			}
		}
		rec, _ := e.do(r)
		return rec.Code, rec.Header()
	}
	for _, action := range []string{actionRetry, actionManual, actionDirect} {
		for name, change := range map[string]map[string]string{
			"another site":  {"Sec-Fetch-Site": "cross-site"},
			"the app":       {"Sec-Fetch-Site": "same-site"},
			"a script":      {"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"},
			"no click":      {"Sec-Fetch-User": ""},
			"an old caller": {"Sec-Fetch-Site": ""},
		} {
			if code, h := do(c, http.MethodGet, action, change); code != http.StatusForbidden || h.Get("Location") != "" {
				t.Errorf("%s by %s: %d", action, name, code)
			}
		}
		if code, _ := do("", http.MethodGet, action, nil); code != http.StatusForbidden {
			t.Errorf("%s without a session: %d", action, code)
		}
	}
	if n := len(e.requests()); n != 0 {
		t.Fatalf("%d requests reached the card", n)
	}
	if evs := e.events(t, ActionDirect); len(evs) != 0 {
		t.Fatalf("events %v", evs)
	}
	code, h := do(c, http.MethodGet, actionDirect, nil)
	if code != http.StatusSeeOther || h.Get("Location") != "https://"+bmcAddr+"/" || h.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("direct: %d %v", code, h)
	}
	if evs := e.events(t, ActionDirect); len(evs) != 1 {
		t.Fatalf("events %v", evs)
	}
	for _, action := range []string{actionManual, actionRetry} {
		if code, h := do(c, http.MethodGet, action, nil); code != http.StatusOK || h.Get("Clear-Site-Data") != clearStorage {
			t.Fatalf("%s: %d %v", action, code, h)
		}
	}
}

// TestBounced: a panel that comes back to its first page again and again is
// stopped; slower visits are a person's.
func TestBounced(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	fast, slow := &session{}, &session{}
	for i := range maxBounces {
		if got := fast.bounced(now.Add(time.Duration(i) * time.Second)); got != (i == maxBounces-1) {
			t.Fatalf("visit %d: %v", i, got)
		}
	}
	for i := range 3 * maxBounces {
		if slow.bounced(now.Add(time.Duration(i) * bounceWindow / 2)) {
			t.Fatalf("slow visit %d", i)
		}
	}
}

// TestLoginFailureKinds: a failure is still one of the pool's refusals, and
// every reason has words of its own.
func TestLoginFailureKinds(t *testing.T) {
	t.Parallel()
	if err := error(&LoginFailure{Reason: ReasonFull}); !errors.Is(err, ErrBMCFull) || errors.Is(err, ErrBMCLogin) {
		t.Error("full")
	}
	if err := error(&LoginFailure{Reason: ReasonPassword}); !errors.Is(err, ErrBMCLogin) || errors.Is(err, tlslegacy.ErrPinUnconfirmed) {
		t.Error("password")
	}
	for r, text := range reasonText {
		if _, err := json.Marshal(r); err != nil || text == "" || url.QueryEscape(r) != r {
			t.Errorf("reason %q", r)
		}
	}
}

// TestLoginByHandEnds (T217): a login by hand ends on the card with the proxy
// session, so what the browser still knows of it is worth nothing.
func TestLoginByHandEnds(t *testing.T) {
	t.Parallel()
	const key = "0123456789abcdef0123456789abcdef"
	for _, tc := range []struct{ name, login, method, end, header, value string }{
		{"iDRAC", "/sysmgmt/2015/bmc/session", http.MethodDelete, "/sysmgmt/2015/bmc/session", "Xsrf-Token", "idrac-token"},
		{"Supermicro", "/redfish/v1/SessionService/Sessions", http.MethodDelete, "/redfish/v1/SessionService/Sessions/7", "X-Auth-Token", "redfish-token"},
		{"iLO", "/json/login_session", http.MethodPost, "/json/login_session", "Cookie", "sessionKey=" + key},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newBMCEnv(t)
			e.serve(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("XSRF-TOKEN", "idrac-token")
				w.Header().Set("X-Auth-Token", "redfish-token")
				w.Header().Set("Location", "https://evil.example/redfish/v1/SessionService/Sessions/7")
				_, _ = io.WriteString(w, `{"session_key":"`+key+`"}`)
			})
			ps, c := e.open(t)
			// Two tabs log in; both sessions end.
			for range 2 {
				e.do(e.req(t, c, http.MethodPost, tc.login, strings.NewReader("{}")))
			}
			e.svc.end(t.Context(), ps, endPanelLogout)
			var last *http.Request
			for range 500 {
				if rs := e.requests(); len(rs) > 3 {
					last = rs[len(rs)-1]
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if last == nil || last.Method != tc.method || last.URL.Path != tc.end || last.Header.Get(tc.header) != tc.value {
				t.Fatalf("logout %+v", last)
			}
			// The page that says so clears what the panel stored.
			r := e.req(t, c, http.MethodGet, "/", nil)
			r.Header.Set("Sec-Fetch-Mode", "navigate")
			r.Header.Set("Sec-Fetch-Dest", "document")
			rec, _ := e.do(r)
			if rec.Header().Get("Clear-Site-Data") != clearStorage || !strings.HasPrefix(rec.Header().Get("Set-Cookie"), "sessionKey=;") {
				t.Fatalf("left over: %d %v", rec.Code, rec.Header())
			}
		})
	}
}

// TestTypedLogin: an iDRAC 9's page sends what was typed in the Authorization
// header, which the script in the page gives another name. It reaches the card
// with the login only; what the browser adds by itself never does (T28).
func TestTypedLogin(t *testing.T) {
	t.Parallel()
	const login, typed = "/sysmgmt/2015/bmc/session", "Basic dHlwZWQ6eA=="
	for name, tc := range map[string]struct {
		method, path string
		own          string // Authorization, as the browser or a proxy adds it
		sent         []string
		want         string
	}{
		"the login":                {http.MethodPost, login, "", []string{typed}, typed},
		"behind a proxy's login":   {http.MethodPost, login, "Bearer front", []string{typed}, typed},
		"a proxy's Basic":          {http.MethodPost, login, "Basic ZnJvbnQ6eA==", nil, ""},
		"a proxy's Digest":         {http.MethodPost, login, `Digest username="front", nc=00000002`, nil, ""},
		"a proxy's Negotiate":      {http.MethodPost, login, "Negotiate YII=", nil, ""},
		"another method":           {http.MethodDelete, login, "", []string{typed}, ""},
		"another path":             {http.MethodPost, "/redfish/v1/SessionService/Sessions", "", []string{typed}, ""},
		"a path below":             {http.MethodPost, login + "/x", "", []string{typed}, ""},
		"an escaped path":          {http.MethodPost, "/sysmgmt/2015/bmc%2Fsession", "", []string{typed}, ""},
		"two of them":              {http.MethodPost, login, "", []string{typed, typed}, ""},
		"one that is far too long": {http.MethodPost, login, "", []string{"Basic " + strings.Repeat("a", maxAuthorization)}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newBMCEnv(t)
			_, cookie := e.open(t)
			r := e.req(t, cookie, tc.method, tc.path, nil)
			if tc.own != "" {
				r.Header.Set("Authorization", tc.own)
			}
			for _, v := range tc.sent {
				r.Header.Add(typedHeader, v)
			}
			e.do(r)
			got := e.requests()
			if len(got) != 1 {
				t.Fatalf("%d requests", len(got))
			}
			if v := got[0].Header.Values("Authorization"); strings.Join(v, "|") != tc.want {
				t.Errorf("sent %q, want %q", v, tc.want)
			}
			if v := got[0].Header.Values(typedHeader); len(v) != 0 {
				t.Errorf("Lumarack's own header reached the card: %q", v)
			}
		})
	}
}
