package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
)

func TestPrologue(t *testing.T) {
	t.Parallel()
	for page, want := range map[string]string{
		`<!DOCTYPE html><html lang="en"><head><meta charset="x">`:     `<!DOCTYPE html><html lang="en"><head>|<meta charset="x">`,
		"\xef\xbb\xbf<!doctype html>\n<!-- a > b --><title>x</title>": "\xef\xbb\xbf<!doctype html>\n<!-- a > b -->|<title>x</title>",
		`<html><header>`:            `<html>|<header>`,
		`<script>location="/"`:      `|<script>location="/"`,
		`text`:                      `|text`,
		``:                          `|`,
		`<!-- never closed`:         `|<!-- never closed`,
		`<HTML><HEAD ><body>`:       `<HTML><HEAD >|<body>`,
		`<html><head>`:              `<html><head>|`,
		"<?xml version='1'?><html>": "<?xml version='1'?><html>|",
	} {
		want = strings.Replace(want, "|", shimTag, 1)
		for name, r := range map[string]io.Reader{"whole": strings.NewReader(page), "by the byte": iotest.OneByteReader(strings.NewReader(page))} {
			got, err := io.ReadAll(&shimmed{r: r})
			if err != nil || string(got) != want {
				t.Errorf("%s: %q, %v, want %q", name, got, err, want)
			}
		}
	}
	for _, wide := range []string{"\xff\xfe<\x00h\x00", "\xfe\xff\x00<\x00h"} {
		if got, err := io.ReadAll(&shimmed{r: iotest.OneByteReader(strings.NewReader(wide))}); err != nil || string(got) != wide {
			t.Errorf("UTF-16: %q, %v", got, err)
		}
	}
	long := "<!--" + strings.Repeat("x", 3*maxPrologue) + "--><p>"
	if got, err := io.ReadAll(&shimmed{r: strings.NewReader(long)}); err != nil || string(got) != shimTag+long {
		t.Errorf("long: %d bytes, %v", len(got), err)
	}
}

func FuzzPrologue(f *testing.F) {
	f.Add([]byte("<!doctype html><html><head><title>"))
	f.Add([]byte("<!--"))
	f.Fuzz(func(t *testing.T, page []byte) {
		got, err := io.ReadAll(&shimmed{r: iotest.HalfReader(bytes.NewReader(page))})
		if err != nil || !bytes.Equal(bytes.Replace(got, []byte(shimTag), nil, 1), page) && !bytes.Contains(page, []byte(shimTag[:8])) {
			t.Fatalf("%q, %v", got, err)
		}
	})
}

// TestShim (T225): whole pages get the script, nothing else does, and only a
// page of an open panel is told the card's address.
func TestShim(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	const page = "<!doctype html><title>x</title>"
	kind, coding, as := "text/html; charset=utf-8", "", ""
	e.serve(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", kind)
		w.Header().Set("Etag", `"1"`)
		if as != "" {
			w.Header().Set("Content-Disposition", as)
		}
		if coding == "" {
			_, _ = io.WriteString(w, page)
			return
		}
		w.Header().Set("Content-Encoding", coding)
		z := gzip.NewWriter(w)
		_, _ = io.WriteString(z, page)
		_ = z.Close()
	})
	ps, c := e.open(t)
	get := func(cookie, path, dest string) (int, http.Header, string) {
		r := e.req(t, cookie, http.MethodGet, path, nil)
		r.Header.Set("Sec-Fetch-Dest", dest)
		r.Header.Set("Accept-Encoding", "gzip")
		rec, _ := e.do(r)
		return rec.Code, rec.Header(), rec.Body.String()
	}
	const with = "<!doctype html>" + shimTag + "<title>x</title>"
	for _, dest := range []string{"document", "iframe", "frame"} {
		if code, h, b := get(c, "/", dest); code != 200 || b != with || h.Get("Content-Length") != "" || h.Get("Etag") != "" {
			t.Errorf("%s: %d %v %q", dest, code, h, b)
		}
	}
	if _, _, b := get(c, "/", "empty"); b != page {
		t.Errorf("a part of a page: %q", b)
	}
	coding = "gzip"
	if _, h, b := get(c, "/", "document"); b != with || h.Get("Content-Encoding") != "" {
		t.Errorf("packed: %v %q", h, b)
	}
	coding, as = "", `attachment; filename="log.html"`
	if _, _, b := get(c, "/", "document"); b != page {
		t.Errorf("a download: %q", b)
	}
	as, kind = "", "text/html; charset=UTF-16LE"
	if _, _, b := get(c, "/", "document"); b != page {
		t.Errorf("UTF-16: %q", b)
	}
	kind = "text/plain"
	if _, _, b := get(c, "/", "document"); b != page {
		t.Errorf("text: %q", b)
	}
	n := len(e.requests())
	if code, h, b := get(c, shimPath, "script"); code != 200 || !strings.Contains(b, `const cards = ["`+canonHost(e.ep.Address)+`"]`) ||
		!strings.HasPrefix(h.Get("Content-Type"), "text/javascript") {
		t.Errorf("script: %d %v", code, h)
	}
	if code, _, b := get("nobody", shimPath, "script"); code != http.StatusForbidden || strings.Contains(b, e.ep.Address) {
		t.Errorf("without a panel: %d", code)
	}
	if len(e.requests()) != n {
		t.Error("the card was asked for the script")
	}
	// A card known by a name is also known by the address that was dialled.
	if d := ps.dialed.Load(); d == nil || *d != bmcAddr {
		t.Fatalf("dialled %v", d)
	}
	named := &session{ready: tlslegacy.Ready{Address: "BMC-a.example"}}
	ip := "2001:db8::5"
	named.dialed.Store(&ip)
	rec := httptest.NewRecorder()
	e.svc.shim(rec, named)
	if !strings.Contains(rec.Body.String(), `const cards = ["bmc-a.example","[2001:db8::5]"]`) {
		t.Errorf("%.120s", rec.Body)
	}
}

// TestShimBadPage: a page that is not packed as it says, is cut, or unpacks to
// more than the limit never ends as a whole one.
func TestShimBadPage(t *testing.T) {
	t.Parallel()
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	_, _ = z.Write(append([]byte("<html>"), bytes.Repeat([]byte("a"), 1<<20)...))
	_ = z.Close()
	for name, body := range map[string][]byte{"not packed": []byte("<html>plain"), "cut": packed.Bytes()[:packed.Len()/2], "too large": packed.Bytes()} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newBMCEnv(t)
			if name == "too large" {
				e.svc.bounds.response = 64 << 10
			}
			e.serve(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				w.Header().Set("Content-Encoding", "gzip")
				_, _ = w.Write(body)
			})
			_, c := e.open(t)
			r := e.req(t, c, http.MethodGet, "/", nil)
			r.Header.Set("Sec-Fetch-Dest", "document")
			defer func() {
				if v := recover(); v != http.ErrAbortHandler { //nolint:errorlint // a panic's value
					t.Errorf("ended with %v", v)
				}
			}()
			e.svc.ServeHTTP(httptest.NewRecorder(), r)
		})
	}
}

// TestMislabeledScript: an iDRAC8 calls a script of its login page text/html.
// A browser takes it only without nosniff, which stays on everything else and
// where the card asks for it (R0.19).
func TestMislabeledScript(t *testing.T) {
	t.Parallel()
	e := newBMCEnv(t)
	own := ""
	e.serve(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if own != "" {
			w.Header().Set("X-Content-Type-Options", own)
		}
		_, _ = io.WriteString(w, "var a = 1;")
	})
	_, cookie := e.open(t)
	for _, tc := range []struct{ dest, own, want string }{
		{"script", "", ""}, {"style", "", ""},
		{"script", "nosniff", "nosniff"}, {"style", "nosniff", "nosniff"},
		{"document", "", "nosniff"}, {"iframe", "", "nosniff"}, {"empty", "", "nosniff"}, {"worker", "", "nosniff"},
		{"image", "", "nosniff"}, {"", "", "nosniff"},
	} {
		own = tc.own
		r := e.req(t, cookie, http.MethodGet, "/a.jsesp", nil)
		if tc.dest != "" {
			r.Header.Set("Sec-Fetch-Dest", tc.dest)
		} else {
			r.Header.Del("Sec-Fetch-Dest")
		}
		rec, _ := e.do(r)
		if got := rec.Header().Get("X-Content-Type-Options"); rec.Code != http.StatusOK || got != tc.want {
			t.Errorf("%q, card %q: %d, %q, want %q", tc.dest, tc.own, rec.Code, got, tc.want)
		}
		if rec.Header().Get("Content-Security-Policy") != proxyCSP {
			t.Errorf("%q: no policy", tc.dest)
		}
	}
}
