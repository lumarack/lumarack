package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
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
	kind, coding := "text/html; charset=utf-8", ""
	e.serve(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", kind)
		w.Header().Set("Etag", `"1"`)
		if coding == "" {
			_, _ = io.WriteString(w, page)
			return
		}
		w.Header().Set("Content-Encoding", coding)
		z := gzip.NewWriter(w)
		_, _ = io.WriteString(z, page)
		_ = z.Close()
	})
	_, c := e.open(t)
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
	coding, kind = "", "text/plain"
	if _, _, b := get(c, "/", "document"); b != page {
		t.Errorf("text: %q", b)
	}
	n := len(e.requests())
	if code, h, b := get(c, shimPath, "script"); code != 200 || !strings.Contains(b, `const card = "`+canonHost(e.ep.Address)+`"`) ||
		!strings.HasPrefix(h.Get("Content-Type"), "text/javascript") {
		t.Errorf("script: %d %v", code, h)
	}
	if code, _, b := get("nobody", shimPath, "script"); code != http.StatusForbidden || strings.Contains(b, e.ep.Address) {
		t.Errorf("without a panel: %d", code)
	}
	if len(e.requests()) != n {
		t.Error("the card was asked for the script")
	}
}
