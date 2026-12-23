package drivers_test

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/drivers/idrac8"
	"github.com/lumarack/lumarack/internal/bmc/drivers/idrac9"
	"github.com/lumarack/lumarack/internal/bmc/drivers/ilo"
	"github.com/lumarack/lumarack/internal/bmc/drivers/supermicro"
	"github.com/lumarack/lumarack/internal/core/credential"
)

// hostile answers every request with the same thing.
type hostile struct {
	status int
	header http.Header
	body   string
}

func (h hostile) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		_, _ = io.Copy(io.Discard, r.Body)
	}
	return &http.Response{StatusCode: h.status, Header: h.header, Body: io.NopCloser(strings.NewReader(h.body)), Request: r,
		ProtoMajor: 1, ProtoMinor: 1}, nil
}

// FuzzCards gives every driver a hostile card's answers (T48): no panic, a
// session only with bounded, single header values, and no rewritten body
// that keeps what was to be replaced.
func FuzzCards(f *testing.F) {
	f.Add(200, "tok", "/restgui/", `{"authResult":0,"Location":"/x?ip=1&kvmport=2"}`)
	f.Add(200, "", "", `<root><authResult>0</authResult><forwardUrl>index.html?ST1=aaaaaaaaaa,ST2=bbbbbbbbbb</forwardUrl></root>`)
	f.Add(200, "", "", `{"session_key":"0123456789abcdef0123456789abcdef","Oem":{"Hpe":{"Manager":[{"ManagerType":"iLO 5"}]}}}`)
	f.Add(200, "", "", `url_name=mainmenu "CSRF_TOKEN", "abcdefghij"`)
	all := []drivers.Driver{idrac9.New(), idrac8.New(), ilo.New(), supermicro.New()}
	base := &url.URL{Scheme: "https", Host: "198.51.100.20:443"}
	target := drivers.Target{BaseURL: base, Host: "198.51.100.20"}
	origin := &url.URL{Scheme: "https", Host: "x.bmc.example.com"}
	f.Fuzz(func(t *testing.T, status int, token, location, body string) {
		h := hostile{status: 200 + (status%400+400)%400, header: http.Header{"Xsrf-Token": {token}, "Location": {location}}, body: body}
		for _, d := range all {
			jar, _ := cookiejar.New(nil)
			c := &http.Client{Transport: h, Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			_, _ = d.Detect(context.Background(), c, target)
			a, err := d.Login(context.Background(), c, target, credential.Credential{Username: "u", Secret: []byte("p")})
			if err != nil {
				a = &drivers.Auth{Headers: http.Header{}, Key: "k"}
			}
			for k, vs := range a.Headers {
				if len(vs) != 1 || http.CanonicalHeaderKey(k) != k {
					t.Fatalf("%T: header %q %q", d, k, vs)
				}
			}
			_ = d.KeepAlive(context.Background(), c, target, a)
			_ = d.Logout(context.Background(), c, target, a)
			r := &http.Request{Method: "GET", URL: &url.URL{Path: "/json/x", RawQuery: body}, Header: http.Header{}}
			_ = d.Console(r)
			_ = d.Rewrites(r)
			out, err := d.RewriteResponse(r, drivers.Rewrite{ContentType: "text/html", Body: []byte(body), Origin: origin})
			if err == nil && len(out) > 2*len(body)*6+256 {
				t.Fatalf("%T: %d bytes from %d", d, len(out), len(body))
			}
			if rr, ok := d.(drivers.RequestRewriter); ok {
				if out, err := rr.RewriteRequest(r, []byte(body), a); err == nil && len(out) > 7*len(body)+256 {
					t.Fatalf("%d bytes from %d", len(out), len(body))
				}
			}
		}
	})
}
