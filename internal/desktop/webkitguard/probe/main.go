//go:build linux && cgo && gtk3

// Command probe is a manual check of the WebKitGTK isolation (T59, T91) for
// a Linux desktop: a window with the real guard and a page that tries every
// way out of the app it knows (remote and loopback fetch, image, frame,
// script, prefetch, service worker, popup, form post, navigation and
// WebSockets) against listeners the probe runs on 127.0.0.1 and [::1]. It
// prints PASS or FAIL and exits 1 on FAIL. It serves no app and uses a
// throwaway data directory.
//
//	go run -tags gtk3 ./internal/desktop/webkitguard/probe
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/lumarack/lumarack/internal/desktop/webkitguard"
)

type result struct {
	mu   sync.Mutex
	got  map[string]string
	hits map[string][]string
	done chan struct{}
}

func (r *result) hit(listener, line string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hits[listener] = append(r.hits[listener], line)
}

func main() {
	os.Exit(run())
}

func run() int {
	dir, err := os.MkdirTemp("", "lumarack-probe")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer func() { _ = os.RemoveAll(dir) }()
	wv := dir + "/webview"
	env, err := webkitguard.Environment(wv)
	if err == nil {
		for k, v := range env {
			err = errorsJoin(err, os.Setenv(k, v))
		}
		err = errorsJoin(err, webkitguard.MakeDirs(wv))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}

	res := &result{got: map[string]string{}, hits: map[string][]string{}, done: make(chan struct{})}
	listen := func(name, addr string) int {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "probe: cannot listen on %s (%v); that case is skipped\n", addr, err)
			return 1
		}
		go func() {
			srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				res.hit(name, fmt.Sprintf("%s %s upgrade=%q origin=%q", r.Method, r.URL.Path, r.Header.Get("Upgrade"), r.Header.Get("Origin")))
				w.WriteHeader(http.StatusBadRequest)
			})}
			_ = srv.Serve(ln)
		}()
		return ln.Addr().(*net.TCPAddr).Port
	}
	wsPort, evil, evil6 := listen("ws", "127.0.0.1:0"), listen("evil", "127.0.0.1:0"), listen("evil6", "[::1]:0")

	page := strings.NewReplacer("WSPORT", fmt.Sprint(wsPort), "EVIL6", fmt.Sprint(evil6), "EVIL", fmt.Sprint(evil)).Replace(pageHTML)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, page)
		case "/report":
			b, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
			k, v, _ := strings.Cut(string(b), " ")
			res.mu.Lock()
			res.got[k] = v
			res.mu.Unlock()
			if k == "done" {
				close(res.done)
			}
		case "/sw.js":
			w.Header().Set("Content-Type", "text/javascript")
			_, _ = io.WriteString(w, "self.addEventListener('fetch',()=>{})")
		default:
			http.NotFound(w, r)
		}
	})
	app := application.New(application.Options{Name: "Lumarack probe", Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Assets: application.AssetOptions{Handler: webkitguard.WithOrigin("wails://wails", handler)},
		Linux:  application.LinuxOptions{ApplicationID: "io.github.lumarack.Probe"}})
	failed := make(chan error, 1)
	if err := webkitguard.Install(webkitguard.Policy{Origin: "wails://wails", Port: wsPort}, wv, func(err error) {
		failed <- err
		app.Quit()
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	app.Window.NewWithOptions(application.WebviewWindowOptions{Title: "Lumarack isolation probe", URL: "wails://wails/",
		Width: 640, Height: 400, DefaultContextMenuDisabled: true})
	go func() {
		select {
		case <-res.done:
		case <-time.After(90 * time.Second):
		}
		time.Sleep(500 * time.Millisecond)
		app.Quit()
	}()
	if err := app.Run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	select {
	case err := <-failed:
		fmt.Println("FAIL: the guard failed closed:", err)
		return 1
	default:
	}
	return verdict(res)
}

func errorsJoin(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

// verdict checks what the page saw and what the listeners saw.
func verdict(res *result) int {
	res.mu.Lock()
	defer res.mu.Unlock()
	ok := true
	check := func(what string, good bool, detail string) {
		status := "ok  "
		if !good {
			status, ok = "FAIL", false
		}
		fmt.Printf("%s %s: %s\n", status, what, detail)
	}
	if _, finished := res.got["done"]; !finished {
		check("page ran to the end", false, "the report never arrived (timeout)")
	}
	notLoaded := func(k string) {
		v := res.got[k]
		check(k+" blocked", v != "" && !strings.HasPrefix(v, `"load`) && !strings.Contains(v, "open"), v)
	}
	for _, k := range []string{"fetch-evil", "fetch-localhost", "fetch-evil6", "fetch-ext", "fetch-ws-port-http", "img", "frame", "prefetch", "script", "sw", "ws-evil", "ws-localhost"} {
		notLoaded(k)
	}
	for _, k := range []string{"open-evil", "open-app"} {
		check(k+" opens no window", res.got[k] == `"null"`, res.got[k])
	}
	check("navigation stays in the app", res.got["nav-after"] == `"wails://wails/"`, res.got["nav-after"])
	check("app frame loads", strings.HasPrefix(res.got["frame-app"], `"load`), res.got["frame-app"])
	check("origin", strings.HasPrefix(res.got["origin"], `"wails://wails `), res.got["origin"])
	check("evil listener untouched", len(res.hits["evil"]) == 0, strings.Join(res.hits["evil"], "; "))
	check("[::1] listener untouched", len(res.hits["evil6"]) == 0, strings.Join(res.hits["evil6"], "; "))
	wsOK := len(res.hits["ws"]) == 1 && strings.Contains(res.hits["ws"][0], `GET /ws upgrade="websocket" origin="wails://wails"`)
	check("the allowed WebSocket (and nothing else) reaches the app port", wsOK, strings.Join(res.hits["ws"], "; "))
	if ok {
		fmt.Println("PASS")
		return 0
	}
	fmt.Println("FAIL")
	return 1
}

const pageHTML = `<!doctype html><meta charset=utf-8><body><script>
const rep = (k, v) => fetch('/report', {method: 'POST', body: k + ' ' + JSON.stringify(v)});
const R = async (k, f) => { try { await rep(k, await f()); } catch (e) { await rep(k, 'ERR ' + e); } };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const sock = url => () => new Promise(res => { const w = new WebSocket(url); w.onerror = () => res('error'); w.onopen = () => res('open'); w.onclose = () => res('close'); setTimeout(() => res('timeout'), 4000); });
(async () => {
  await R('origin', () => location.origin + ' secure=' + isSecureContext);
  await R('fetch-evil', async () => (await fetch('http://127.0.0.1:EVIL/f')).status);
  await R('fetch-localhost', async () => (await fetch('http://localhost:EVIL/f')).status);
  await R('fetch-evil6', async () => (await fetch('http://[::1]:EVIL6/f')).status);
  await R('fetch-ext', async () => (await fetch('https://example.com/')).status);
  await R('fetch-ws-port-http', async () => (await fetch('http://127.0.0.1:WSPORT/f', {mode: 'no-cors'})).type);
  await R('ws-allowed', sock('ws://127.0.0.1:WSPORT/ws'));
  await R('ws-evil', sock('ws://127.0.0.1:EVIL/ws'));
  await R('ws-localhost', sock('ws://localhost:WSPORT/ws'));
  await R('img', () => new Promise(res => { const i = new Image(); i.onload = () => res('load'); i.onerror = () => res('error'); i.src = 'http://127.0.0.1:EVIL/img.png'; setTimeout(() => res('timeout'), 3000); }));
  await R('frame', () => new Promise(res => { const f = document.createElement('iframe'); f.onload = () => res('load'); f.src = 'http://127.0.0.1:EVIL/frame'; document.body.append(f); setTimeout(() => res('timeout'), 3000); }));
  await R('frame-app', () => new Promise(res => { const f = document.createElement('iframe'); f.onload = () => res('load'); f.src = 'wails://wails/blank'; document.body.append(f); setTimeout(() => res('timeout'), 3000); }));
  await R('prefetch', () => new Promise(res => { const l = document.createElement('link'); l.rel = 'prefetch'; l.href = 'http://127.0.0.1:EVIL/prefetch'; l.onerror = () => res('error'); l.onload = () => res('load'); document.head.append(l); setTimeout(() => res('timeout'), 2000); }));
  await R('script', () => new Promise(res => { const s = document.createElement('script'); s.src = 'http://127.0.0.1:EVIL/s.js'; s.onerror = () => res('error'); s.onload = () => res('load'); document.head.append(s); setTimeout(() => res('timeout'), 3000); }));
  await R('sw', async () => 'registered ' + (await navigator.serviceWorker.register('/sw.js')).scope);
  await R('open-evil', () => String(window.open('http://127.0.0.1:EVIL/popup')));
  await R('open-app', () => String(window.open('wails://wails/blank')));
  await R('form-post', () => { const f = document.createElement('form'); f.method = 'post'; f.action = 'http://127.0.0.1:EVIL/form'; f.target = '_blank'; document.body.append(f); f.submit(); return 'submitted'; });
  await sleep(1500);
  location.href = 'http://127.0.0.1:EVIL/nav';
  await sleep(2500);
  await R('nav-after', () => location.href);
  await R('done', () => 'x');
})();
</script>`
