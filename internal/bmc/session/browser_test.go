package session

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/bmc/drivers/drivertest"
	"github.com/lumarack/lumarack/internal/bmc/proxy"
)

// These tests open the fake cards' pages in a real browser, through the real
// proxy. Requests made by hand carry the headers their author thinks of; that
// hid for ten releases that a browser sends others (R0.19). They are skipped
// where no Chrome is installed; LUMARACK_CHROME names another one.

func chromePath() string {
	if p := os.Getenv("LUMARACK_CHROME"); p != "" {
		return p
	}
	for _, n := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"} {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	for _, dir := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")} {
		p := filepath.Join(dir, "Google", "Chrome", "Application", "chrome.exe")
		if _, err := os.Stat(p); dir != "" && err == nil { //nolint:gosec // G703: fixed places of a browser
			return p
		}
	}
	return ""
}

// browser is one Chrome without a window, with a profile of its own.
type browser struct{ port string }

func startBrowser(t *testing.T) *browser {
	t.Helper()
	path := chromePath()
	if path == "" {
		t.Skip("no Chrome found")
	}
	dir, err := os.MkdirTemp("", "lumarack-chrome-")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"--headless=new", "--remote-debugging-port=0", "--user-data-dir=" + dir, "--no-first-run",
		"--no-default-browser-check", "--disable-gpu", "--disable-extensions", "--disable-background-networking",
		"--disable-component-update", "--disable-sync", "--no-proxy-server"}
	if runtime.GOOS == "linux" && os.Getenv("CI") != "" {
		args = append(args, "--no-sandbox", "--disable-dev-shm-usage")
	}
	cmd := exec.Command(path, append(args, "about:blank")...) //nolint:gosec,noctx // the browser of the machine that runs the test
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	b := &browser{}
	t.Cleanup(func() {
		b.close()
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		for range 20 { // Windows keeps the files for a moment
			if os.RemoveAll(dir) == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		raw, err := os.ReadFile(filepath.Join(dir, "DevToolsActivePort")) //nolint:gosec // the test's own folder
		if port, _, ok := strings.Cut(string(raw), "\n"); err == nil && ok {
			b.port = strings.TrimSpace(port)
			return b
		}
	}
	t.Fatal("Chrome did not start")
	return nil
}

func (b *browser) call(method, path string, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, method, "http://127.0.0.1:"+b.port+path, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	return json.NewDecoder(resp.Body).Decode(out)
}

func (b *browser) close() {
	var v struct{ WebSocketDebuggerURL string }
	if b.port == "" || b.call(http.MethodGet, "/json/version", &v) != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, _, err := websocket.Dial(ctx, v.WebSocketDebuggerURL, nil); err == nil { //nolint:bodyclose // the library closes it
		_ = c.Write(ctx, websocket.MessageText, []byte(`{"id":1,"method":"Browser.close"}`))
		_, _, _ = c.Read(ctx)
		_ = c.CloseNow()
	}
}

// tab is one page of the browser.
type tab struct {
	t  *testing.T
	c  *websocket.Conn
	id int
}

func (b *browser) open(t *testing.T) *tab {
	t.Helper()
	var v struct{ WebSocketDebuggerURL string }
	if err := b.call(http.MethodPut, "/json/new?about:blank", &v); err != nil {
		t.Fatal(err)
	}
	c, _, err := websocket.Dial(t.Context(), v.WebSocketDebuggerURL, nil) //nolint:bodyclose // the library closes it
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadLimit(8 << 20)
	p := &tab{t: t, c: c}
	t.Cleanup(func() { _ = c.CloseNow() })
	return p
}

func (p *tab) send(method string, params any) json.RawMessage {
	p.t.Helper()
	p.id++
	ctx, cancel := context.WithTimeout(p.t.Context(), 20*time.Second)
	defer cancel()
	msg, _ := json.Marshal(map[string]any{"id": p.id, "method": method, "params": params})
	if err := p.c.Write(ctx, websocket.MessageText, msg); err != nil {
		p.t.Fatal(err)
	}
	for {
		_, raw, err := p.c.Read(ctx)
		if err != nil {
			p.t.Fatalf("%s: %v", method, err)
		}
		var a struct {
			ID     int
			Result json.RawMessage
		}
		if json.Unmarshal(raw, &a) == nil && a.ID == p.id {
			return a.Result
		}
	}
}

// eval runs script as if the user had clicked, and returns its string.
func (p *tab) eval(script string) string {
	p.t.Helper()
	var r struct{ Result struct{ Value any } }
	_ = json.Unmarshal(p.send("Runtime.evaluate", map[string]any{"expression": script, "userGesture": true, "returnByValue": true}), &r)
	return fmt.Sprint(r.Result.Value)
}

func (p *tab) goTo(url string) { p.t.Helper(); p.send("Page.navigate", map[string]any{"url": url}) }

// wait waits until the page's title is want.
func (p *tab) wait(want string) {
	p.t.Helper()
	got := ""
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(30 * time.Millisecond) {
		if got = p.eval("document.title"); got == want {
			return
		}
	}
	p.t.Fatalf("the page is %q, not %q: %s %s", got, want, p.eval("location.pathname"), p.eval("document.body.innerText"))
}

func (p *tab) logIn(user, password string) {
	p.t.Helper()
	p.eval(fmt.Sprintf(`document.getElementById('u').value=%q;document.getElementById('p').value=%q;document.getElementById('go').click()`, user, password))
}

// everything is what a script of the page can read of the browser's stores.
const everything = `location.href+document.cookie+JSON.stringify(localStorage)+JSON.stringify(sessionStorage)`

// serve puts the proxy on a loopback port under a .localhost name, as the
// desktop app does.
func serve(t *testing.T, e *poolEnv) *proxyEnv {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // a test's listener
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	svc := proxy.New(proxy.Config{Domain: "lumarack.localhost", Port: port, Scheme: "http", Pins: e.Pins, Audit: e.Audit,
		Upstreams: e.pool, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	srv := &http.Server{Handler: svc, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { svc.Close(context.Background()); _ = srv.Close() })
	return &proxyEnv{poolEnv: e, svc: svc}
}

func (e *proxyEnv) ticket(t *testing.T) string {
	t.Helper()
	raw, err := e.svc.Issue(t.Context(), proxy.TicketRequest{UserID: e.Oper, AppRef: "app", WorkspaceID: e.WS, HostID: e.Host.ID,
		EndpointID: e.Endpoint.ID, Check: func(context.Context, bool) (string, error) { return e.Oper, nil }})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// asBrowsersDo checks the bytes that a Supermicro got from its own menu: names
// and values as a browser sends them to the card itself.
func asBrowsersDo(t *testing.T, wire string) {
	t.Helper()
	posts := 0
	for _, r := range strings.Split(wire, "\r\n\r\n") {
		if strings.Contains(r, ":443/") {
			t.Errorf("a port that browsers leave out: %q", r)
		}
		i := strings.Index(r, "POST /cgi/xml_dispatcher.cgi")
		if i < 0 {
			continue
		}
		posts++
		if r = r[i:]; strings.Count(r, "\r\nCSRF_TOKEN: ") != 1 || strings.Contains(r, "X-Auth-Token") ||
			!strings.Contains(r, "\r\nReferer: https://"+drivertest.Addr+"/cgi/url_redirect.cgi?url_name=topmenu") {
			t.Errorf("not what a browser sends: %q", r)
		}
	}
	if posts == 0 {
		t.Error("the menu asked nothing")
	}
}

// TestInBrowser logs in to every fake card in Chrome: by hand, and by
// Lumarack; then a refused login, which says why and still leads to the form.
func TestInBrowser(t *testing.T) {
	t.Parallel()
	b := startBrowser(t)
	for name, tc := range map[string]struct {
		driver string
		card   func() *drivertest.Card
	}{
		"idrac9":         {"idrac", drivertest.IDRAC9},
		"idrac8":         {"idrac", drivertest.IDRAC8},
		"ilo5":           {"ilo", func() *drivertest.Card { return drivertest.ILO("iLO 5") }},
		"supermicro":     {"supermicro", func() *drivertest.Card { return drivertest.Supermicro(smcRoot) }},
		"supermicro old": {"supermicro", func() *drivertest.Card { return drivertest.Supermicro("") }},
	} {
		setup := func(t *testing.T) (*drivertest.Card, *proxyEnv, *tab) {
			card := tc.card()
			e := serve(t, newPoolEnv(t, drivertest.NewEnvWith(t, drivertest.EnvOptions{Driver: tc.driver, Card: card}), registry))
			return card, e, b.open(t)
		}
		none := func(t *testing.T, card *drivertest.Card) {
			t.Helper()
			for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				_, _, open := card.Counts()
				if open == 0 && card.RedfishOpen() == 0 {
					return
				}
				if time.Now().After(end) {
					t.Errorf("%d sessions and %d Redfish sessions stay on the card", open, card.RedfishOpen())
					return
				}
			}
		}
		t.Run(name+" by hand", func(t *testing.T) {
			card, e, p := setup(t)
			e.SwitchLogin(t, false)
			p.goTo(e.ticket(t))
			p.eval("0")
			if name == "idrac8" {
				p.wait("Integrated Dell Remote Access Controller 8 - Login en")
			} else {
				p.wait("login")
			}
			p.logIn("root", drivertest.Password)
			p.wait("dashboard")
			if logins, _, open := card.Counts(); logins != 1 || open != 1 {
				t.Errorf("%d logins, %d open", logins, open)
			}
			if name == "idrac9" {
				p.eval("document.getElementById('kvm').click()")
				p.wait("console")
			}
			if name == "supermicro" {
				asBrowsersDo(t, e.Wire())
			}
			p.eval("document.getElementById('out').click()")
			none(t, card)
			// Nothing of it is left for the next time.
			p.goTo(e.ticket(t))
			if name == "idrac8" {
				p.wait("Integrated Dell Remote Access Controller 8 - Login en")
			} else {
				p.wait("login")
			}
			if got := p.eval("localStorage.length+sessionStorage.length"); got != "0" {
				t.Errorf("%s entries are left", got)
			}
		})
		t.Run(name+" by Lumarack", func(t *testing.T) {
			card, e, p := setup(t)
			p.goTo(e.ticket(t))
			p.wait("dashboard")
			if logins, _, open := card.Counts(); logins != 1 || open != 1 {
				t.Errorf("%d logins, %d open", logins, open)
			}
			for _, s := range card.Secrets() {
				if strings.Contains(p.eval(everything), s) {
					t.Error("the browser holds the card's session")
				}
			}
			if name == "supermicro" {
				asBrowsersDo(t, e.Wire())
			}
			// Longer than loginCheck, then the first page once more.
			e.clock.add(2 * loginCheck)
			p.goTo("http://" + strings.TrimPrefix(p.eval("location.host"), "http://") + "/")
			p.wait("dashboard")
			if logins, _, open := card.Counts(); logins != 1 || open != 1 {
				t.Errorf("after the first page once more: %d logins, %d open", logins, open)
			}
			if st, ok := e.svc.LoginState(e.WS, e.Host.ID, e.Endpoint.ID); !ok || st.Reason != "" {
				t.Errorf("state = %+v", st)
			}
			if name == "idrac9" {
				p.eval("document.getElementById('kvm').click()")
				p.wait("console")
			}
			if name != "ilo5" { // its logout is answered like a login
				p.eval("document.getElementById('out').click()")
				for end := time.Now().Add(5 * time.Second); len(e.pool.attached()) > 0 && time.Now().Before(end); {
					time.Sleep(20 * time.Millisecond)
				}
				if _, _, open := card.Counts(); open != 1 || len(e.pool.attached()) != 0 {
					t.Error("leaving the panel ended the shared session, or did not leave it")
				}
			}
			e.pool.Close(t.Context())
			none(t, card)
		})
		t.Run(name+" refused", func(t *testing.T) {
			card, e, p := setup(t)
			card.Refuse("password")
			p.goTo(e.ticket(t))
			p.wait("Lumarack BMC panel")
			for end := time.Now().Add(5 * time.Second); !strings.Contains(p.eval("document.body.innerText"), "refused the user name"); time.Sleep(30 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("page = %s", p.eval("document.body.innerText"))
				}
			}
			none(t, card)
			card.Refuse("")
			p.eval("document.querySelector('a[href$=manual]').click()")
			if name == "idrac8" {
				p.wait("Integrated Dell Remote Access Controller 8 - Login en")
			} else {
				p.wait("login")
			}
			p.logIn("root", drivertest.Password)
			p.wait("dashboard")
		})
	}
}

// TestPageAuthorization sets the Authorization header in every way a page can.
// The card gets it with the login only, and each request keeps what else was
// asked of it (T28).
func TestPageAuthorization(t *testing.T) {
	t.Parallel()
	b := startBrowser(t)
	card := drivertest.IDRAC9()
	e := serve(t, newPoolEnv(t, drivertest.NewEnvWith(t, drivertest.EnvOptions{Driver: "idrac", Card: card}), registry))
	e.AssignProfile(t, "")
	p := b.open(t)
	p.goTo(e.ticket(t))
	p.wait("login")
	p.eval(`(async () => {
  const at = '/sysmgmt/2015/bmc/session?', method = 'POST', body = 'b', to = {method, body};
  await fetch(at + 'object', {...to, headers: {authorization: 'typed', 'X-Other': 'kept'}});
  await fetch(at + 'list', {...to, headers: [['Authorization', 'typed'], ['X-Other', 'kept']]});
  await fetch(at + 'headers', {...to, headers: new Headers({Authorization: 'typed', 'X-Other': 'kept'})});
  await fetch(new Request(at + 'request', {...to, headers: {Authorization: 'typed', 'X-Other': 'kept'}}));
  await fetch(new Request(at + 'both', {method, headers: {Authorization: 'old'}}), {body, headers: {Authorization: 'typed', 'X-Other': 'kept'}});
  await fetch(at + 'init', new Request('/x', {method, headers: {Authorization: 'typed', 'X-Other': 'kept'}})); // with a body, HTTP/1.1 cannot
  await fetch(at + 'once', {...to, headers: new Map([['X-Other', 'kept']]).entries()});
  await fetch(new Request(at + 'plain', {...to, headers: {'X-Other': 'kept'}}));
  let late = '';
  try { fetch(at, {headers: {'not a name': 'x'}}).catch(() => { late = 'yes'; }); } catch (e) { late = 'thrown'; }
  await new Promise((done) => setTimeout(done, 20));
  if (late !== 'yes') throw new Error('wrong headers: ' + late);
  await new Promise((done) => {
    const x = new XMLHttpRequest();
    x.open(method, at + 'xhr');
    x.setRequestHeader('AUTHORIZATION', 'typed');
    x.setRequestHeader('X-Other', 'kept');
    x.onloadend = done;
    x.send(body);
  });
  await fetch('/sysmgmt/2015/other?elsewhere', {...to, headers: {Authorization: 'typed', 'X-Other': 'kept'}});
  await fetch(at + 'without', {...to, headers: {'X-Other': 'kept'}});
  document.title = 'sent';
})().catch((e) => { document.title = String(e); })`)
	p.wait("sent")
	got := map[string]drivertest.CardRequest{}
	for _, r := range card.Seen() {
		if _, q, ok := strings.Cut(r.Target, "?"); ok {
			got[q] = r
		}
	}
	for name, want := range map[string]string{"object": "typed", "list": "typed", "headers": "typed", "request": "typed", "both": "typed",
		"init": "typed", "once": "", "plain": "", "xhr": "typed", "elsewhere": "", "without": ""} {
		r := got[name]
		if v := strings.Join(r.Header.Values("Authorization"), "|"); v != want {
			t.Errorf("%s: Authorization = %q, want %q", name, v, want)
		}
		body := "b"
		if name == "init" {
			body = ""
		}
		if r.Method != http.MethodPost || r.Body != body || r.Header.Get("X-Other") != "kept" || r.Header.Get("X-Lumarack-Authorization") != "" {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// attached lists the upstreams that use a session.
func (p *Pool) attached() []*upstream {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []*upstream
	for _, e := range p.live {
		for u := range e.attached {
			out = append(out, u)
		}
	}
	return out
}
