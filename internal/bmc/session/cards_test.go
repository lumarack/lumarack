package session

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/drivers/drivertest"
	"github.com/lumarack/lumarack/internal/bmc/drivers/idrac8"
	"github.com/lumarack/lumarack/internal/bmc/drivers/idrac9"
	"github.com/lumarack/lumarack/internal/bmc/drivers/ilo"
	"github.com/lumarack/lumarack/internal/bmc/drivers/supermicro"
	"github.com/lumarack/lumarack/internal/bmc/proxy"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
)

// The four vendors' drivers against fake cards, through the real pool and
// proxy. The fakes follow published sources; no real card was seen.

var registry = drivers.Registry{"idrac": {idrac9.New(), idrac8.New()}, "ilo": {ilo.New()}, "supermicro": {supermicro.New()}}

const smcRoot = `{"RedfishVersion":"1.11.0","Product":null,"UUID":"00000000-0000-0000-0000-000000000000","Oem":{"Supermicro":{"DumpService":{}}}}`

type cardCase struct {
	name, driver string
	card         func() *drivertest.Card
	// alive needs the session; leak is an answer that holds the cookie.
	alive, leak string
	login       [3]string // the panel's own login: method, path, part of the answer
	logout      [2]string
	// first is a GET answered with a way past the login form.
	first, viewer string
	// refusals are the audit reasons for the fake's kinds of refusal.
	refusals map[string]string
}

var cards = []cardCase{
	{name: "idrac9", driver: "idrac", card: drivertest.IDRAC9, alive: "/sysmgmt/2015/server/privileges", leak: "/sysmgmt/leak",
		login: [3]string{"POST", "/sysmgmt/2015/bmc/session", `"authResult":0`}, logout: [2]string{"DELETE", "/sysmgmt/2015/bmc/session"},
		first:    "/restgui/start.html",
		viewer:   "/restgui/vconsole/index.html",
		refusals: map[string]string{"password": "bad_credentials", "full": "session_limit", "change": "bmc_error", "gone": "bmc_error"}},
	{name: "idrac8", driver: "idrac", card: drivertest.IDRAC8, alive: "/data?get=x",
		login: [3]string{"POST", "/data/login", "<authResult>0</authResult>"}, logout: [2]string{"GET", "/data/logout"},
		first: "/start.html", viewer: "/virtualconsolehtml5.html",
		refusals: map[string]string{"password": "bad_credentials", "full": "session_limit", "change": "bmc_error", "gone": "bmc_error"}},
	{name: "ilo5", driver: "ilo", card: func() *drivertest.Card { return drivertest.ILO("iLO 5") }, alive: "/json/overview", leak: "/json/leak",
		login: [3]string{"POST", "/json/login_session", `"session_key":"0000`},
		first: "/", viewer: "/irc.html",
		refusals: map[string]string{"password": "bad_credentials", "gone": "bmc_error"}},
	{name: "supermicro", driver: "supermicro", card: func() *drivertest.Card { return drivertest.Supermicro(smcRoot) },
		alive: "/cgi/url_redirect.cgi?url_name=servh_sensor", leak: "/cgi/url_redirect.cgi?url_name=leak",
		login: [3]string{"POST", "/cgi/login.cgi", "url_name=topmenu"}, logout: [2]string{"GET", "/cgi/logout.cgi"},
		first: "/", viewer: "/cgi/url_redirect.cgi?url_name=x&URL_NAME=Man_IKVM_html5_bootstrap",
		refusals: map[string]string{"password": "bad_credentials", "gone": "bmc_error", "data": "bmc_error"}},
}

func newCardProxy(t *testing.T, driver string, card http.Handler) *proxyEnv {
	t.Helper()
	return newProxyOf(t, newPoolEnv(t, drivertest.NewEnvWith(t, drivertest.EnvOptions{Driver: driver, Card: card}), registry))
}

// ask sends one browser request. h is name, value, …
func (e *proxyEnv) ask(t *testing.T, cookie, method, target, body string, h ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), method, target, strings.NewReader(body))
	r.Host = e.host()
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Origin", "https://"+e.host())
	r.Header.Set("Accept-Encoding", "gzip, deflate, br")
	for i := 0; i+1 < len(h); i += 2 {
		r.Header.Set(h[i], h[i+1])
	}
	r.AddCookie(&http.Cookie{Name: proxy.CookieName, Value: cookie}) // #nosec G124 -- request side
	rec := httptest.NewRecorder()
	func() {
		// The proxy cuts an answer by aborting the connection.
		defer func() {
			if v := recover(); v != nil && v != http.ErrAbortHandler { //nolint:errorlint // a recovered value
				panic(v)
			}
		}()
		e.svc.ServeHTTP(rec, r)
	}()
	return rec
}

func TestCards(t *testing.T) {
	t.Parallel()
	for _, tc := range cards {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			card := tc.card()
			e := newCardProxy(t, tc.driver, card)
			var answers strings.Builder
			ask := func(cookie, method, target, body string, h ...string) *httptest.ResponseRecorder {
				rec := e.ask(t, cookie, method, target, body, h...)
				answers.WriteString(rec.Body.String())
				for k, vs := range rec.Header() {
					answers.WriteString(k + strings.Join(vs, " "))
				}
				return rec
			}
			a, b := e.redeem(t, e.Oper), e.redeem(t, e.Admin)
			for _, c := range []string{a, b} {
				if rec := ask(c, "GET", tc.alive, ""); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "top.location") {
					t.Fatalf("panel = %d %s", rec.Code, rec.Body)
				}
			}
			if logins, _, open := card.Counts(); logins != 1 || open != 1 {
				t.Fatalf("%d logins, %d sessions for two users", logins, open)
			}

			// The panel's own login and logout never reach the card.
			before := len(card.Seen())
			if rec := ask(a, tc.login[0], tc.login[1], "typed-by-hand", "User", "typed-by-hand"); rec.Code/100 != 2 ||
				!strings.Contains(rec.Body.String(), tc.login[2]) {
				t.Errorf("panel login = %d %s", rec.Code, rec.Body)
			}
			if tc.first != "" {
				if rec := ask(a, "GET", tc.first, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `>Open the panel</a>`) {
					t.Errorf("first page = %d %s", rec.Code, rec.Body)
				}
			}
			if tc.logout[0] != "" {
				ask(b, tc.logout[0], tc.logout[1], "")
			}
			if got := len(card.Seen()); got != before {
				t.Errorf("%d requests reached the card", got-before)
			}
			if rec := ask(a, "GET", tc.alive, ""); rec.Code != http.StatusOK {
				t.Errorf("after the other's logout = %d", rec.Code)
			}

			// The viewer's page and every WebSocket are the console.
			drv := e.pool.detectedDriver(t)
			for target, want := range map[string]drivers.ConsoleKind{tc.viewer: drivers.ConsolePage, tc.alive: drivers.ConsoleNone} {
				if got := drv.Console(httptest.NewRequestWithContext(t.Context(), "GET", target, nil)); got != want {
					t.Errorf("Console(%s) = %v", target, got)
				}
			}
			ws := httptest.NewRequestWithContext(t.Context(), "GET", "/any/thing", nil)
			ws.Header.Set("Upgrade", "WebSocket")
			if drv.Console(ws) != drivers.ConsoleStream {
				t.Error("a WebSocket is not the console")
			}

			// An answer that holds the session is cut before it.
			if tc.leak != "" {
				if rec := ask(a, "GET", tc.leak, ""); strings.Contains(rec.Body.String(), "after") {
					t.Errorf("leak = %d %q", rec.Code, rec.Body)
				}
				if !strings.Contains(e.logs.String(), "holds its session") {
					t.Error("the cut was not logged")
				}
			}

			// The Supermicro's pictures come from the address of its pages.
			if tc.name == "supermicro" {
				if rec := ask(a, "GET", "/cgi/url_redirect.cgi?url_name=Snapshot", ""); rec.Code != http.StatusOK || rec.Body.String() != "BM picture" {
					t.Errorf("picture = %d %q", rec.Code, rec.Body)
				}
				if rec := ask(a, "GET", "/cgi/url_redirect.cgi?url_name=leakpicture", ""); strings.Contains(rec.Body.String(), "after") {
					t.Errorf("a token in a picture = %d %q", rec.Code, rec.Body)
				}
			}

			// Nor does one get past in a header, in halves, or under another
			// spelling of a path or method.
			if rec := ask(a, "GET", "/header-leak", ""); rec.Code != http.StatusBadGateway {
				t.Errorf("a session in a header = %d", rec.Code)
			}
			if rec := ask(a, "GET", "/token-leak", "", "Range", "bytes=0-9"); strings.Contains(rec.Body.String(), "after") {
				t.Errorf("a token in a page = %d %q", rec.Code, rec.Body)
			}
			if r := card.Seen(); r[len(r)-1].Header.Get("Range") != "" {
				t.Error("a range was asked for")
			}
			if tc.logout[0] != "" {
				before = len(card.Seen())
				for _, tail := range []string{"/", "%00", "%20", "%09", "%0a", "%7f", "%3F", "%23", "%2500"} {
					ask(b, tc.logout[0], tc.logout[1]+tail, "")
				}
				if got := len(card.Seen()); got != before {
					t.Errorf("%d spellings of the logout reached the card", got-before)
				}
			}
			ask(b, "GET", tc.alive, "", "X-HTTP-Method-Override", "DELETE")
			if r := card.Seen(); r[len(r)-1].Header.Get("X-Http-Method-Override") != "" {
				t.Error("another method was named to the card")
			}

			// The credential went into the one login only, and no secret
			// into an answer, a log line or an event.
			secrets := card.Secrets()
			for _, s := range append(secrets, drivertest.Password, "typed-by-hand") {
				if s != "" && (strings.Contains(answers.String(), s) || strings.Contains(e.logs.String(), s) || strings.Contains(e.AllEvents(t), s)) {
					t.Error("a secret got out")
				}
			}

			// A restarted card: the session is found lost, and made anew.
			e.clock.add(dropGuard)
			card.Drop()
			for range 2 {
				ask(a, "GET", tc.alive, "")
				if tc.first != "" {
					ask(a, "GET", tc.first, "")
				}
			}
			if rec := ask(a, "GET", tc.alive, ""); rec.Code != http.StatusOK {
				t.Errorf("after a restart = %d %s", rec.Code, rec.Body)
			}
			if logins, _, open := card.Counts(); logins != 2 || open != 1 {
				t.Errorf("after a restart: %d logins, %d open", logins, open)
			}

			// Turning the switch off logs out, and the card's form is back.
			e.SwitchLogin(t, false)
			e.pool.sweep(t.Context())
			if _, logouts, open := card.Counts(); logouts < 1 || open != 0 {
				t.Errorf("switched off: %d logouts, %d open", logouts, open)
			}
			ask(a, "GET", tc.alive, "") // says that the session ended
			ask(a, tc.login[0], tc.login[1], "by-hand")
			if s := card.Seen(); s[len(s)-1].Method != tc.login[0] || s[len(s)-1].Body != "by-hand" {
				t.Error("the card's own form does not work with the switch off")
			}
		})
	}
}

// detectedDriver is the driver the one endpoint was found to need.
func (p *Pool) detectedDriver(t *testing.T) drivers.Driver {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, d := range p.detected {
		return d.drv
	}
	t.Fatal("nothing detected")
	return nil
}

// A refused login is one attempt, leaves no session behind, is audited with
// its reason, and gives the user the card's own form.
func TestCardRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range cards {
		for how, reason := range tc.refusals {
			t.Run(tc.name+"/"+how, func(t *testing.T) {
				t.Parallel()
				card := tc.card()
				card.Refuse(how)
				e := newCardProxy(t, tc.driver, card)
				a := e.redeem(t, e.Oper)
				for range 3 {
					e.ask(t, a, "GET", tc.alive, "")
				}
				e.ask(t, e.redeem(t, e.Admin), "GET", tc.alive, "") // backs off
				logins, _, open := card.Counts()
				if logins != 1 || open != 0 || card.RedfishOpen() != 0 {
					t.Errorf("%d logins, %d and %d sessions left", logins, open, card.RedfishOpen())
				}
				if got := e.logins(t, "failure"); len(got) != 2 || got[0]["reason"] != reason || got[1]["reason"] != "backoff" {
					t.Errorf("events = %v", got)
				}
				card.Refuse("")
				e.manual(t, a)
				e.ask(t, a, tc.login[0], tc.login[1], "by-hand")
				if s := card.Seen(); s[len(s)-1].Body != "by-hand" {
					t.Error("the card's own form does not work")
				}
			})
		}
	}
}

// A user name or password the login cannot carry is never sent.
func TestCardUnsupportedSecret(t *testing.T) {
	t.Parallel()
	for _, tc := range cards {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			card := tc.card()
			e := newCardProxy(t, tc.driver, card)
			bad := strings.Repeat("x", 257)
			if tc.name == "idrac9" {
				bad = `with"quote`
			}
			if _, err := e.Creds.UpdateProfile(t.Context(), e.Admin, e.WS, e.Profile.ID, credential.ProfileUpdate{Secret: []byte(bad)}); err != nil {
				t.Fatal(err)
			}
			e.ask(t, e.redeem(t, e.Oper), "GET", tc.alive, "")
			if logins, _, _ := card.Counts(); logins != 0 {
				t.Error("sent")
			}
			if got := e.logins(t, "failure"); len(got) != 1 || got[0]["reason"] != "unsupported_secret" {
				t.Errorf("events = %v", got)
			}
		})
	}
}

// Each family knows its own cards only, and looks without a login.
func TestCardDetection(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		driver string
		card   *drivertest.Card
		alive  string
		match  bool
	}{
		"ilo6":              {"ilo", drivertest.ILO("iLO 6"), "/json/x", true},
		"ilo4":              {"ilo", drivertest.ILO("iLO 4"), "/json/x", false},
		"ilo7":              {"ilo", drivertest.ILO("iLO 7"), "/json/x", false},
		"no redfish":        {"supermicro", drivertest.Supermicro(""), "/cgi/x", true},
		"vendor only":       {"supermicro", drivertest.Supermicro(`{"Vendor":"Supermicro"}`), "/cgi/x", true},
		"other vendor":      {"supermicro", drivertest.Supermicro(`{"Vendor":"Dell"}`), "/cgi/x", false},
		"idrac as ilo":      {"ilo", drivertest.IDRAC9(), "/x", false},
		"ilo as idrac":      {"idrac", drivertest.ILO("iLO 5"), "/x", false},
		"smc as idrac":      {"idrac", drivertest.Supermicro(smcRoot), "/x", false},
		"idrac8 as smc":     {"supermicro", drivertest.IDRAC8(), "/x", false},
		"redfish not known": {"redfish", drivertest.IDRAC9(), "/x", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newPoolEnv(t, drivertest.NewEnvWith(t, drivertest.EnvOptions{Driver: "idrac", Card: tc.card}), registry)
			on := tc.driver != "redfish"
			u := inventoryUpdate(tc.driver, on)
			if _, err := e.Inventory.UpdateEndpoint(t.Context(), "actor", e.WS, e.Host.ID, e.Endpoint.ID, u); err != nil {
				t.Fatal(err)
			}
			if up := e.open(t, e.Oper); pooled(up) != tc.match {
				t.Errorf("pooled = %t", pooled(up))
			}
			for _, r := range tc.card.Seen() {
				if r.Method == http.MethodGet && !tc.match && (r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Password") != "") {
					t.Errorf("%s carried a secret", r.Target)
				}
				if !tc.match && r.Method != http.MethodGet {
					t.Errorf("%s %s without a match", r.Method, r.Target)
				}
			}
		})
	}
}

// What each panel's script needs beyond the login.
func TestCardDetails(t *testing.T) {
	t.Parallel()
	t.Run("idrac9 console address", func(t *testing.T) {
		t.Parallel()
		e := newCardProxy(t, "idrac", drivertest.IDRAC9())
		rec := e.ask(t, e.redeem(t, e.Oper), "GET", "/sysmgmt/2015/server/vconsole", "")
		// As the card sends it, packed or not; the page's script does the rest
		// (TestInBrowser).
		if rec.Code != 200 || rec.Header().Get("Content-Encoding") != "" || !strings.Contains(rec.Body.String(), "ip="+drivertest.Addr+"&kvmport=443") {
			t.Errorf("%d %v %s", rec.Code, rec.Header(), rec.Body)
		}
		// One that holds the session is cut, packed as it is.
		if rec := e.ask(t, e.redeem(t, e.Oper), "GET", "/sysmgmt/packed-leak", ""); strings.Contains(rec.Body.String(), "after") ||
			!strings.Contains(e.logs.String(), "holds its session") {
			t.Errorf("packed leak: %d %s", rec.Code, rec.Body)
		}
	})
	t.Run("idrac8 packed page", func(t *testing.T) {
		t.Parallel()
		e := newCardProxy(t, "idrac", drivertest.IDRAC8())
		zeros := strings.Repeat("0", 32)
		a := e.redeem(t, e.Oper)
		rec := e.ask(t, a, "GET", "/index.html?ST1="+zeros+",ST2="+zeros, "")
		// Unpacked on the way, so that it can be searched for the session.
		if rec.Code != 200 || rec.Header().Get("Content-Encoding") != "" || !strings.Contains(rec.Body.String(), "Log out") ||
			!strings.Contains(rec.Body.String(), "TOKEN_VALUE = '"+zeros+"'") {
			t.Errorf("%d %v %q", rec.Code, rec.Header(), rec.Body)
		}
		// Other values stay as they are, and a redirect has no text.
		if rec := e.ask(t, a, "GET", "/index.html?ST1=1234567890,ST2="+zeros, ""); rec.Code != http.StatusFound ||
			rec.Header().Get("Location") == "" || rec.Body.Len() != 0 {
			t.Errorf("%d %v %q", rec.Code, rec.Header(), rec.Body)
		}
	})
	// http.Client quotes a redirect that it cannot read, and
	// with it the tokens.
	t.Run("idrac8 quoted address", func(t *testing.T) {
		t.Parallel()
		card := drivertest.IDRAC8()
		e := newCardProxy(t, "idrac", card)
		a := e.redeem(t, e.Oper)
		e.ask(t, a, "GET", "/data?get=x", "")
		card.Refuse("quote")
		zeros := strings.Repeat("0", 32)
		rec := e.ask(t, a, "GET", "/index.html?ST1="+zeros+",ST2="+zeros, "")
		if rec.Code != http.StatusBadGateway {
			t.Errorf("%d %s", rec.Code, rec.Body)
		}
		seen := card.Seen()
		if s := card.Secrets(); len(s) != 3 || !strings.Contains(seen[len(seen)-1].Target, s[2]) {
			t.Fatal("the card got no tokens")
		}
		for _, s := range card.Secrets() {
			if strings.Contains(e.logs.String()+rec.Body.String()+e.AllEvents(t), s) {
				t.Error("a token is in the log, the page or an event")
			}
		}
	})
	t.Run("ilo key", func(t *testing.T) {
		t.Parallel()
		card := drivertest.ILO("iLO 5")
		e := newCardProxy(t, "ilo", card)
		a := e.redeem(t, e.Oper)
		const zeros = "00000000000000000000000000000000"
		if rec := e.ask(t, a, "GET", "/json/session_info", ""); !strings.Contains(rec.Body.String(), `"session_key":"`+zeros+`"`) {
			t.Errorf("session_info = %d %s", rec.Code, rec.Body)
		}
		post := func(contentType, body string) string {
			rec := e.ask(t, a, "POST", "/json/power", body, "Content-Type", contentType)
			return rec.Body.String()
		}
		if got := post("application/json", `{"method":"x","session_key":"`+zeros+`"}`); got != `{"ok":true}` {
			t.Errorf("with the placeholder: %s", got)
		}
		key := card.Secrets()[0]
		for _, body := range []string{`{"session_key":"x","name":"` + zeros + `"}`, `{"a":{"session_key":"` + zeros + `"}}`, `[]`, `{`} {
			post("application/json", body)
			if s := card.Seen(); strings.Contains(s[len(s)-1].Body, key) {
				t.Errorf("%s got the key", body)
			}
		}
		post("text/plain", `{"session_key":"`+zeros+`"}`)
		post("application/json", `{"session_key":"`+zeros+`","pad":"`+strings.Repeat("x", drivers.MaxRequestRewrite)+`"}`)
		for _, s := range card.Seen()[len(card.Seen())-2:] {
			if strings.Contains(s.Body, key) {
				t.Error("the key went into another kind of body")
			}
		}
	})
	t.Run("supermicro token", func(t *testing.T) {
		t.Parallel()
		card := drivertest.Supermicro(smcRoot)
		e := newCardProxy(t, "supermicro", card)
		a := e.redeem(t, e.Oper)
		for _, q := range []string{"url_name=topmenu", "url_name=x&url_name=TopMenu", "url_name=%74opmenu;"} {
			rec := e.ask(t, a, "GET", "/cgi/url_redirect.cgi?"+q, "")
			for _, s := range card.Secrets() {
				if strings.Contains(rec.Body.String(), s) {
					t.Errorf("%s holds a secret", q)
				}
			}
		}
		if rec := e.ask(t, a, "POST", "/cgi/op.cgi", "op=x", "CSRF_TOKEN", "lumarack"); rec.Body.String() != "page" {
			t.Errorf("post = %d %s", rec.Code, rec.Body)
		}
		// What the menu asks, byte by byte as a browser sends it to the card.
		if rec := e.ask(t, a, "POST", "/cgi/xml_dispatcher.cgi", "op=x", "CSRF_TOKEN", "lumarack"); !strings.Contains(rec.Body.String(), "<?xml") {
			t.Errorf("the menu's request = %d %s", rec.Code, rec.Body)
		}
		asBrowsersDo(t, e.Wire())
		h := http.Header{"CSRF-TOKEN": {"lumarack"}, "Csrf_token": {"lumarack"}, "X-Other": {"1"}}
		putHeaders(h, &drivers.Auth{Headers: http.Header{"CSRF_TOKEN": {"real"}}})
		if len(h) != 2 || len(h["CSRF_TOKEN"]) != 1 || h["CSRF_TOKEN"][0] != "real" { //nolint:staticcheck // SA1008: the exact spelling is the point
			t.Errorf("headers %v", h)
		}
	})
}

func inventoryUpdate(driver string, on bool) inventory.EndpointUpdate {
	return inventory.EndpointUpdate{Driver: &driver, ExperimentalLogin: &on}
}

// Another driver on the endpoint ends the session of the old one, with the
// switch on all the time (T173).
func TestDriverChange(t *testing.T) {
	t.Parallel()
	card := drivertest.IDRAC9()
	e := newCardProxy(t, "idrac", card)
	up := e.open(t, e.Oper)
	defer up.Close("")
	secrets := card.Secrets()
	if _, err := e.Inventory.UpdateEndpoint(t.Context(), "actor", e.WS, e.Host.ID, e.Endpoint.ID, inventoryUpdate("supermicro", true)); err != nil {
		t.Fatal(err)
	}
	e.pool.sweep(t.Context())
	if _, logouts, open := card.Counts(); logouts != 1 || open != 0 {
		t.Errorf("%d logouts, %d open", logouts, open)
	}
	// An answer still on its way is searched for the ended session too.
	c, ok := up.(proxy.SecretChecker)
	if !ok {
		t.Fatal("the upstream checks no secrets")
	}
	for _, s := range secrets {
		if !c.EchoesSecret([]byte("x" + s + "x")) {
			t.Error("a secret of the ended session passes")
		}
	}
}
