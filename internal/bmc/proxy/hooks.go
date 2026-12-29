package proxy

import (
	"io"
	"mime"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
)

// LoginAnswerer is an Upstream whose driver recognises the panel's own
// login request. The proxy answers it with the driver's constant answer
// and never forwards it, so whatever a user types into the vendor form
// is never read, kept or sent, and no second BMC session is made
// (T4.4 item 5, T47).
type LoginAnswerer interface {
	PanelLogin(r *http.Request) (drivers.Answer, bool)
}

// ResponseRewriter is an Upstream whose driver rewrites chosen answers
// (T4.4 item 6).
type ResponseRewriter interface {
	Rewrites(r *http.Request) bool
	RewriteResponse(r *http.Request, in drivers.Rewrite) ([]byte, error)
}

// SecretChecker is an Upstream that can tell whether bytes hold one of
// its BMC session's secrets: a session header value or a BMC cookie
// value. A driver answer or rewrite holding one is refused (G5).
type SecretChecker interface {
	EchoesSecret(b []byte) bool
}

// msgDriver answers a driver answer or rewrite the proxy refused.
const msgDriver = "The BMC's response could not be passed on."

// rewriteTypes are the content types RewriteResponse may see.
var rewriteTypes = map[string]bool{"application/json": true, "text/html": true, "text/javascript": true,
	"application/javascript": true, "application/x-javascript": true}

// answerDenied are headers a panel-login answer may not set: the proxy's
// own security headers, cookies, redirects, CORS and framing, and those
// it sets itself.
var answerDenied = map[string]bool{"Set-Cookie": true, "Set-Cookie2": true, "Location": true, "Refresh": true,
	"Content-Length": true, "Content-Type": true, "Content-Security-Policy": true,
	"Content-Security-Policy-Report-Only": true, "X-Frame-Options": true, "Referrer-Policy": true,
	"X-Content-Type-Options": true, "Cross-Origin-Opener-Policy": true, "Cross-Origin-Resource-Policy": true,
	"Cross-Origin-Embedder-Policy": true, "Cache-Control": true, "Strict-Transport-Security": true,
	"Www-Authenticate": true, "Link": true, "Clear-Site-Data": true, "Service-Worker-Allowed": true,
	"Transfer-Encoding": true, "Content-Encoding": true, "Connection": true, "Trailer": true,
	"X-Xss-Protection": true, "X-Permitted-Cross-Domain-Policies": true, "X-Dns-Prefetch-Control": true}

// noRewriteConditionals are request headers dropped on rewritten paths,
// whose answers would otherwise be a part or a 304 of the BMC's bytes.
var noRewriteConditionals = []string{"Range", "If-Range", "If-Match", "If-None-Match", "If-Modified-Since",
	"If-Unmodified-Since"}

// answerTypes are the content types a panel-login answer may have.
var answerTypes = map[string]bool{"application/json": true, "text/plain": true, "text/html": true,
	"application/json; charset=utf-8": true, "text/plain; charset=utf-8": true, "text/html; charset=utf-8": true,
	"text/xml": true}

// maxAnswerHeaderValue bounds a panel-login answer header's value.
const maxAnswerHeaderValue = 256

// echoes reports whether up says b holds one of its session's secrets.
func echoes(up Upstream, b []byte) bool {
	c, ok := up.(SecretChecker)
	return ok && c.EchoesSecret(b)
}

// panelLogin answers the panel's own login request with the driver's
// answer, after checking it, and reports whether r was one. The request
// body is never read (T4.4 item 5).
func (s *Service) panelLogin(w http.ResponseWriter, r *http.Request, ps *session, up Upstream) bool {
	m, ok := up.(LoginAnswerer)
	if !ok {
		return false
	}
	a, ok := m.PanelLogin(r)
	if !ok {
		return false
	}
	if r.Method == http.MethodGet && ps.bounced(s.cfg.Now()) {
		s.loginFailed(w, ps, &LoginFailure{Reason: ReasonLoop})
		return true
	}
	h, ok := answerHeader(a)
	if !ok || echoes(up, a.Body) {
		s.page(w, http.StatusBadGateway, msgDriver, "")
		return true
	}
	for _, vs := range h {
		if echoes(up, []byte(strings.Join(vs, "\n"))) {
			s.page(w, http.StatusBadGateway, msgDriver, "")
			return true
		}
	}
	for k, vs := range h {
		w.Header()[k] = vs
	}
	w.Header().Set("Content-Type", a.ContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(a.Body)))
	securePanel(w.Header())
	w.WriteHeader(a.Status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(a.Body)
	}
	return true
}

// answerHeader checks a driver's answer against its bounds and returns
// the headers it may set.
func answerHeader(a drivers.Answer) (http.Header, bool) {
	if a.Status < 200 || a.Status > 299 || len(a.Body) > drivers.MaxAnswerBody ||
		len(a.Header) > drivers.MaxAnswerHeaders || !answerTypes[strings.ToLower(a.ContentType)] {
		return nil, false
	}
	out := http.Header{}
	for k, vs := range a.Header {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		// Only a panel's own X- headers (and its XSRF token's name), never
		// one the browser acts on (G6).
		own := strings.HasPrefix(ck, "X-") || ck == "Xsrf-Token"
		if !own || answerDenied[ck] || hasPrefix(ck, []string{"Access-Control-", "Sec-", "Proxy-", "X-Forwarded-"}) ||
			!validHeaderName(ck) || len(vs) != 1 || len(vs[0]) > maxAnswerHeaderValue || !printable(vs[0]) {
			return nil, false
		}
		out[ck] = []string{vs[0]}
	}
	return out, true
}

// printable reports whether v is printable ASCII.
func printable(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] >= 0x7f {
			return false
		}
	}
	return true
}

// validHeaderName reports whether k is a header token.
func validHeaderName(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		alnum := c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
		if c != '-' && !alnum {
			return false
		}
	}
	return true
}

// rewrites reports whether the answer to r goes through the driver's
// RewriteResponse: driver upstreams only, GET only.
func rewrites(up Upstream, r *http.Request) (ResponseRewriter, bool) {
	rw, ok := up.(ResponseRewriter)
	if !ok || r.Method != http.MethodGet || !rw.Rewrites(r) {
		return nil, false
	}
	return rw, true
}

// rewrite buffers a 200 answer and returns the driver's new body, or
// false for an answer the proxy refuses: an encoded body, another content
// type, a body over its bound, a driver error, or a result over its bound
// or holding a session secret (T4.4 item 6). Headers stay the proxy's.
func (s *Service) rewrite(x *exchange, r *http.Request, resp *http.Response, up Upstream, rw ResponseRewriter, origin string) ([]byte, bool) {
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		return nil, false
	}
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || !rewriteTypes[strings.ToLower(mt)] || resp.ContentLength > drivers.MaxRewriteIn {
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, drivers.MaxRewriteIn+1))
	if err != nil || len(body) > drivers.MaxRewriteIn || x.ctx.Err() != nil {
		return nil, false
	}
	x.progress()
	o, err := url.Parse(origin)
	if err != nil {
		return nil, false
	}
	out, err := rw.RewriteResponse(r, drivers.Rewrite{ContentType: mt, Body: body, Origin: o})
	if err != nil || len(out) > drivers.MaxRewriteOut || echoes(up, out) {
		return nil, false
	}
	return out, true
}
