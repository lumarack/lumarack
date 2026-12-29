package drivers

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/credential"
)

// ErrUnsupportedSecret means that the stored user name or password holds
// characters this family's login cannot carry. Nothing was sent.
var ErrUnsupportedSecret = errors.New("the BMC's login cannot carry this user name or password")

// maxLoginField bounds a user name and a password sent to a card.
const maxLoginField = 256

// Reply is a card's answer to one of a driver's own requests.
type Reply struct {
	Status int
	Header http.Header
	// Body is at most MaxDetectBody bytes, cut there, and unpacked.
	Body []byte
}

// Call sends one request of a driver's own. target is a path with its
// query. gzip is accepted because an iDRAC8 stores its pages packed and
// answers 404 without it. body may hold a credential: it is cleared.
func Call(ctx context.Context, c *http.Client, t Target, method, target string, h http.Header, body []byte) (*Reply, error) {
	defer clear(body)
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(t.BaseURL.String(), "/")+target, rd)
	if err != nil {
		// Its text could quote the URL only, but no driver needs it.
		return nil, ErrBMC
	}
	if h != nil {
		req.Header = h.Clone()
	}
	req.Header.Set("Accept-Encoding", "gzip")
	req.Host = t.Host
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var in io.Reader = resp.Body
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		z, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("%w: an unreadable answer", ErrBMC)
		}
		in = z
	}
	out, err := io.ReadAll(io.LimitReader(in, MaxDetectBody))
	if err != nil {
		return nil, fmt.Errorf("%w: an unreadable answer", ErrBMC)
	}
	return &Reply{Status: resp.StatusCode, Header: resp.Header, Body: out}, nil
}

// CheckLogin refuses a user name or password that is empty, not text, too
// long or holds a control character, and what bad reports, before anything
// is sent.
func CheckLogin(cred credential.Credential, bad func(r rune) bool) error {
	for _, v := range []string{cred.Username, string(cred.Secret)} {
		if v == "" || len(v) > maxLoginField || !utf8.ValidString(v) || strings.ContainsFunc(v, func(r rune) bool {
			return r < 0x20 || r == 0x7f || bad != nil && bad(r)
		}) {
			return ErrUnsupportedSecret
		}
	}
	return nil
}

// Redirects reports whether a browser follows an answer with this status.
func Redirects(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// Path is r's path for matching, in lower case and without a slash at the
// end: the cards' web servers are not known to tell the spellings apart.
func Path(r *http.Request) string {
	p := strings.ToLower(r.URL.Path)
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

// IsUpgrade reports whether r asks for a WebSocket. Every one of a card's
// panel is taken for its console, so that a stream under an unknown path is
// locked too (T47).
func IsUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

// RequestRewriter is an optional Driver method pair, for a panel whose
// script repeats the session's key in its JSON requests. The browser only
// has a placeholder; the pool puts Auth.Key in its place on the way to the
// card (T4.5 item 2). It is asked for POST requests with a JSON body of at
// most MaxRequestRewrite bytes.
type RequestRewriter interface {
	RewriteRequest(r *http.Request, body []byte, a *Auth) ([]byte, error)
}

// MaxRequestRewrite bounds a request body that is buffered for
// RewriteRequest; a longer one passes with the placeholder.
const MaxRequestRewrite = 64 << 10

// GoTo is an Answer that leads the browser to target, a constant path of
// the card. An Answer cannot carry a Location header.
func GoTo(target string) Answer {
	t := html.EscapeString(target)
	return Answer{Status: http.StatusOK, ContentType: "text/html; charset=utf-8",
		Body: []byte(`<!doctype html><title>BMC</title><meta http-equiv="refresh" content="0; url=` + t +
			`"><p><a href="` + t + `">Open the panel</a></p>`)}
}

// pictures are the types that a browser shows as a picture and never reads as
// a document. SVG and other XML can hold scripts.
var pictures = map[string]bool{"image/bmp": true, "image/x-ms-bmp": true, "image/jpeg": true, "image/png": true,
	"image/gif": true, "image/webp": true, "image/x-icon": true}

// Picture reports whether resp says, once, that it is a plain picture. A card
// may send one from an address whose pages are rewritten (Supermicro's preview
// of the console). It is not rewritten; the pool searches it for the session's
// secrets, as it does every other answer that is not (G5). Both ask here, so
// that no answer is neither.
func Picture(resp *http.Response) bool {
	vs := resp.Header.Values("Content-Type")
	if len(vs) != 1 {
		return false // the browser may go by another one
	}
	mt, _, err := mime.ParseMediaType(vs[0])
	return err == nil && pictures[mt]
}
