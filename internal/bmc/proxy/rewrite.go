package proxy

import (
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Bounds on the request headers sent to a BMC.
const (
	maxUpHeaderBytes  = 64 << 10
	maxUpHeaderFields = 100
)

// proxyCSP lets a vendor panel run its inline code and eval, but load
// from, connect to, submit to or be framed by its own proxy origin only:
// never the app (T25), another BMC host (T27), the BMC's real address or
// anything outside (G6). The BMC's own policy is dropped.
const proxyCSP = "default-src 'self' 'unsafe-inline' 'unsafe-eval' data: blob:; connect-src 'self'; " +
	"frame-ancestors 'self'; form-action 'self'; base-uri 'self'; object-src 'none'"

// dropUp are request headers never sent to a BMC (T28): the browser's
// cookies (the upstream adds the BMC's own), credentials, forwarding
// headers, hop-by-hop headers and headers rebuilt from the endpoint. The one
// exception is typedLogin.
var dropUp = map[string]bool{
	"Cookie": true, "Authorization": true, "Proxy-Authorization": true, "Forwarded": true, "X-Real-Ip": true,
	"Via": true, "X-Csrf-Token": true, "Connection": true, "Keep-Alive": true, "Proxy-Connection": true,
	"Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true, "Accept-Encoding": true,
	"Host": true, "Origin": true, "Referer": true, "Content-Length": true, "Expect": true, "Http2-Settings": true,
	"Service-Worker": true, "True-Client-Ip": true, "X-Client-Ip": true, "Client-Ip": true,
	"X-Cluster-Client-Ip": true, "X-Original-Forwarded-For": true, "Fastly-Client-Ip": true,
	// A card that follows one would take a request for another than the
	// driver matched (T47).
	typedHeader: true, "X-Http-Method-Override": true, "X-Http-Method": true, "X-Method-Override": true,
}

// dropUpPrefix are request header prefixes never sent to a BMC.
var dropUpPrefix = []string{"X-Forwarded-", "Sec-", "Proxy-", "Cf-"}

// passDown are the BMC response headers a browser may see, besides
// Content-Length, Location and Refresh, which are checked on their own
// (G5, T25, T28). Everything else, Set-Cookie, WWW-Authenticate, CORS,
// HSTS, CSP and session token headers included, is dropped.
var passDown = []string{"Content-Type", "Content-Disposition", "Content-Range", "Content-Language",
	"Accept-Ranges", "Etag", "Last-Modified", "Expires", "Vary"}

// cardLanguage is the header with the language of an iDRAC 8, whose pages load
// no texts without it. Only the language itself passes.
const cardLanguage = "X_language"

var aLanguage = regexp.MustCompile(`^[A-Za-z]{2}([-_][A-Za-z]{2,4})?\b`)

// language is what passes of cardLanguage: English, which every card has, for
// a value that is none.
func language(v string) string {
	if l := aLanguage.FindString(strings.TrimSpace(v)); l != "" {
		return l
	}
	return "en"
}

// spelled are headers whose spelling a card minds, by the one Go gives them:
// the page of a Supermicro sends its token under exactly these names, and Go
// changes them on the way.
var spelled = map[string]string{"Csrf_token": "CSRF_TOKEN", "Csrf-Token": "CSRF-TOKEN"} // #nosec G101 -- header names

// upHeader rebuilds the browser's request headers for the BMC at
// bmcOrigin (https://<address>[:port]); proxyOrigin is this proxy host's
// origin. It reports false when the result is over the bounds.
func upHeader(in http.Header, proxyOrigin, bmcOrigin string) (http.Header, bool) {
	named := map[string]bool{}
	for _, v := range in.Values("Connection") {
		for _, t := range strings.Split(v, ",") {
			named[textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(t))] = true
		}
	}
	out := http.Header{}
	size, fields := 0, 0
	add := func(k, v string) {
		out[k] = append(out[k], v)
		size += len(k) + len(v) + 4
		fields++
	}
	for k, vs := range in {
		k = textproto.CanonicalMIMEHeaderKey(k)
		if dropUp[k] || named[k] || hasPrefix(k, dropUpPrefix) {
			continue
		}
		if s := spelled[k]; s != "" {
			k = s
		}
		for _, v := range vs {
			add(k, v)
		}
	}
	// Packed pages pass as they are: an iDRAC8 has its pages in no other
	// form. No other coding is taken, since downHeader names only this one.
	if acceptsGzip(in) {
		add("Accept-Encoding", "gzip")
	} else {
		add("Accept-Encoding", "identity")
	}
	if len(in.Values("Origin")) > 0 {
		add("Origin", bmcOrigin)
	}
	if ref := in.Values("Referer"); len(ref) == 1 {
		if u, err := url.Parse(ref[0]); err == nil && u.User == nil && strings.EqualFold(u.Scheme+"://"+u.Host, proxyOrigin) {
			add("Referer", bmcOrigin+pathQuery(u))
		}
	}
	return out, size <= maxUpHeaderBytes && fields <= maxUpHeaderFields
}

// acceptsGzip reports whether the browser takes gzip.
func acceptsGzip(in http.Header) bool {
	for _, v := range in.Values("Accept-Encoding") {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), "gzip") {
				return true
			}
		}
	}
	return false
}

func hasPrefix(k string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

// pathQuery is u's path (at least "/"), query and fragment.
func pathQuery(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	if u.RawQuery != "" || u.ForceQuery {
		p += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		p += "#" + u.EscapedFragment()
	}
	return p
}

// target is where a proxy session's requests go: the endpoint's address
// and port, never anything the browser names (T26).
type target struct {
	address string // canonical: lower case, IP literals normalized
	port    int
	origin  string // https://<address>[:port], for Origin and Referer
	host    string // the Host header: <address>[:port]
}

func newTarget(address string, port int) target {
	h := address
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if port != 443 {
		h += ":" + strconv.Itoa(port)
	}
	return target{address: canonHost(address), port: port, origin: "https://" + h, host: h}
}

// url is the BMC URL of a browser request's path and query.
func (t target) url(r *http.Request) *url.URL {
	return &url.URL{Scheme: "https", Host: net.JoinHostPort(t.address, strconv.Itoa(t.port)),
		Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
}

// location checks a Location or Refresh URL from the BMC (T26). A relative
// URL passes as it is; an absolute one for the BMC's own address, over
// http or https on the endpoint's port or the scheme's default port, is
// rewritten to the proxy origin. Anything else is refused: another host,
// another scheme or port, user info, or characters a browser might read
// as another host (backslashes, controls, spaces).
func (t target) location(v, proxyOrigin string) (string, bool) {
	if v == "" || strings.ContainsFunc(v, func(r rune) bool { return r == '\\' || r <= ' ' || r == 0x7f }) {
		return "", false
	}
	u, err := url.Parse(v)
	if err != nil || u.User != nil || u.Opaque != "" {
		return "", false
	}
	if u.Scheme == "" && u.Host == "" {
		// Browsers read any run of slashes as an authority (///host).
		return v, !strings.HasPrefix(v, "//")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "https" // a network-path reference: the page's scheme
	}
	def := map[string]string{"http": "80", "https": "443"}[scheme]
	if def == "" || canonHost(u.Hostname()) != t.address {
		return "", false
	}
	port := u.Port()
	if port == "" {
		port = def
	}
	if port != strconv.Itoa(t.port) && port != def {
		return "", false
	}
	return proxyOrigin + pathQuery(u), true
}

// refresh checks a Refresh header: "<seconds>" or
// "<seconds>; url=<url>", the URL as for location.
func (t target) refresh(v, proxyOrigin string) (string, bool) {
	secs, rest, found := strings.Cut(v, ";")
	if !found {
		secs, rest, _ = strings.Cut(v, ",")
	}
	secs = strings.TrimSpace(secs)
	if secs == "" || strings.Trim(secs, "0123456789.") != "" {
		return "", false
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return secs, true
	}
	if len(rest) >= 4 && strings.EqualFold(rest[:4], "url=") {
		rest = strings.TrimSpace(rest[4:])
	}
	rest = strings.Trim(rest, `'"`)
	u, ok := t.location(rest, proxyOrigin)
	if !ok {
		return "", false
	}
	return secs + "; url=" + u, true
}

// downHeader builds the browser's response headers from the BMC's: the
// allowlist plus extra, Content-Length as the client read it, Location and
// Refresh checked, and the proxy's own security headers (G6, T24). It
// reports false when a Location or Refresh leaves the endpoint.
func (t target) downHeader(resp *http.Response, extra []string, proxyOrigin string, head bool) (http.Header, bool) {
	out := http.Header{}
	for _, k := range append(passDown, extra...) {
		k = textproto.CanonicalMIMEHeaderKey(k)
		if vs := resp.Header.Values(k); len(vs) > 0 && k != "Set-Cookie" {
			out[k] = append([]string(nil), vs...)
		}
	}
	if vs := resp.Header.Values(cardLanguage); len(vs) > 0 {
		out.Set(cardLanguage, language(vs[0]))
	}
	if vs := resp.Header.Values("Content-Encoding"); len(vs) == 1 && strings.EqualFold(strings.TrimSpace(vs[0]), "gzip") {
		out.Set("Content-Encoding", "gzip")
	}
	if !head && resp.ContentLength >= 0 {
		out.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	} else if vs := resp.Header.Values("Content-Length"); head && len(vs) == 1 {
		if n, err := strconv.ParseInt(vs[0], 10, 64); err == nil && n >= 0 {
			out.Set("Content-Length", vs[0])
		}
	}
	for _, h := range []struct {
		name string
		fn   func(string, string) (string, bool)
	}{{"Location", t.location}, {"Refresh", t.refresh}} {
		vs := resp.Header.Values(h.name)
		if len(vs) == 0 {
			continue
		}
		if len(vs) > 1 {
			return nil, false
		}
		v, ok := h.fn(vs[0], proxyOrigin)
		if !ok {
			return nil, false
		}
		out.Set(h.name, v)
	}
	securePanel(out)
	return out, true
}

// mislabeled says that resp may be a script or style sheet that the card calls
// something else, as an iDRAC8 does with a script of its login page. With
// nosniff the browser would refuse it, and does not where the card itself says
// nothing. Only what the browser asked for as such is excepted: opened as a
// page, the same answer keeps the header.
func mislabeled(r *http.Request, resp *http.Response) bool {
	return (oneOf(r.Header, "Sec-Fetch-Dest", "script") || oneOf(r.Header, "Sec-Fetch-Dest", "style")) &&
		len(resp.Header.Values("X-Content-Type-Options")) == 0
}

// securePanel sets the proxy's security headers on a proxied response.
func securePanel(h http.Header) {
	h.Set("Content-Security-Policy", proxyCSP)
	h.Set("X-Frame-Options", "SAMEORIGIN")
	// Not no-referrer: a browser would send a form with "Origin: null" and
	// no Referer, which precheck and older cards refuse (R0.19). Nothing
	// leaves the panel's own origin.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
}
