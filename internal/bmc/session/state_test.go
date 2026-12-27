package session

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/proxy"
)

// TestSignClean (G5): what is logged about a dropped session is a short plain
// path, never something that holds a part of the session.
func TestSignClean(t *testing.T) {
	t.Parallel()
	const cookie, token, key, ref = "cookie-0123456789", "token-0123456789", "key-0123456789", "/sessions/ref-012345"
	jar := proxy.NewJar("192.0.2.10")
	jar.SetCookies(&url.URL{Scheme: "https", Host: "192.0.2.10", Path: "/"}, []*http.Cookie{{Name: "s", Value: cookie, Path: "/"}}) //nolint:gosec // G124: a request cookie
	e := &entry{jar: jar, auth: &drivers.Auth{Key: key, Ref: ref, Headers: http.Header{"X-Auth-Token": {token}}}}
	for path, want := range map[string]string{
		"/sysmgmt/2015/server":           "/sysmgmt/2015/server",
		"/a\r\nFAKE line\x1b[0m\u202e/b": "/aFAKEline[0m/b",
		"/x/" + cookie:                   "hidden",
		"/x/" + token + "/y":             "hidden",
		"/x/" + key:                      "hidden",
		ref:                              "hidden",
		"/" + strings.Repeat("a", 500):   "/" + strings.Repeat("a", maxSignPath-1),
	} {
		if got := (sign{path: path, status: 401}).clean(e); got.path != want || got.status != 401 {
			t.Errorf("%q: %+v, want %q", path, got, want)
		}
	}
}

// TestStatesBounded: the table of login states has a bound, and the oldest
// entry makes room.
func TestStatesBounded(t *testing.T) {
	t.Parallel()
	p := &Pool{states: map[stateKey]proxy.LoginState{}}
	at := time.Unix(1_800_000_000, 0)
	for i := range maxBackoffKeys + 5 {
		p.setState(stateKey{"w", "h", strconv.Itoa(i)}, proxy.LoginState{Reason: proxy.ReasonFull, At: at.Add(time.Duration(i) * time.Second)})
	}
	if len(p.states) != maxBackoffKeys {
		t.Fatalf("%d states", len(p.states))
	}
	if _, ok := p.LoginState("w", "h", "4"); ok {
		t.Error("the oldest entry is still there")
	}
	if st, ok := p.LoginState("w", "h", "5"); !ok || st.Reason != proxy.ReasonFull {
		t.Errorf("state %+v, %v", st, ok)
	}
	if _, ok := p.LoginState("other", "h", "5"); ok {
		t.Error("another workspace's state")
	}
}
