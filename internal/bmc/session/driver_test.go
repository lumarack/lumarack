package session

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/drivers/drivertest"
	"github.com/lumarack/lumarack/internal/bmc/proxy"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// reasons returns the reasons of the failed bmc.session start events.
func (e *poolEnv) reasons(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, ev := range e.logins(t, "failure") {
		r, _ := ev["reason"].(string)
		out = append(out, r)
	}
	return out
}

func pooled(up proxy.Upstream) bool {
	_, ok := up.(*upstream)
	return ok
}

// TestDetect: the first family member that recognises the BMC logs in;
// detection sends no credential, cookie or token, runs before the login
// and is reused (T4.4 item 3, T31).
func TestDetect(t *testing.T) {
	t.Parallel()
	other := &drivertest.Driver{Want: "another-card"}
	e := newPoolFamily(t, other, &drivertest.Driver{})
	up := e.open(t, e.Oper)
	defer up.Close("")
	if !pooled(up) {
		t.Fatal("detected BMC not pooled")
	}
	wantOK(t, up)
	if other.Detects() != 1 || e.drv.Detects() != 1 || len(other.Seen()) != 0 || len(e.drv.Seen()) != 1 {
		t.Fatalf("detects %d/%d, logins %d/%d", other.Detects(), e.drv.Detects(), len(other.Seen()), len(e.drv.Seen()))
	}
	detectAt, loginAt := -1, -1
	for i, r := range e.BMC.Requests() {
		switch r.Path {
		case drivertest.PathDetect:
			if r.Cookie != "" || r.Token != "" || r.Authorization != "" {
				t.Fatalf("detection sent a session or credential: %+v", r)
			}
			if detectAt < 0 {
				detectAt = i
			}
		case drivertest.PathLogin:
			loginAt = i
		}
	}
	if detectAt < 0 || loginAt < detectAt {
		t.Fatalf("detect at %d, login at %d", detectAt, loginAt)
	}
	// A second user reuses the detection and the session.
	up2 := e.open(t, e.Member(t, rbac.RoleOperator))
	defer up2.Close("")
	if e.BMC.Detects() != 2 { // one per family member, once
		t.Fatalf("BMC detects %d", e.BMC.Detects())
	}
	ok := e.logins(t, "success")
	if len(ok) != 1 || ok[0]["model"] != drivertest.Model || ok[0]["firmware"] != "1.2.3" {
		t.Fatalf("login events %v", ok)
	}
	// After the cache's lifetime, the next new session detects again.
	up.Close("")
	up2.Close("")
	e.clock.add(detectTTL)
	e.pool.sweep(context.Background())
	up3 := e.open(t, e.Oper)
	defer up3.Close("")
	if e.BMC.Detects() != 4 {
		t.Fatalf("BMC detects after the TTL %d", e.BMC.Detects())
	}
}

// TestDetectMismatch: a BMC no family member recognises gets Direct, its
// credential is never read, and the refusal is audited once a minute
// (T4.4 Decision 2).
func TestDetectMismatch(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	e.BMC.SetModel("another-card", false)
	for range 2 {
		up := e.open(t, e.Oper)
		if pooled(up) {
			t.Fatal("mismatched BMC pooled")
		}
		up.Close("")
	}
	if logins, _, _, _ := e.counts(); logins != 0 || len(e.drv.Seen()) != 0 || e.BMC.Detects() != 1 {
		t.Fatalf("logins %d, credentials used %d, detects %d", logins, len(e.drv.Seen()), e.BMC.Detects())
	}
	if r := e.reasons(t); len(r) != 1 || r[0] != "driver_mismatch" {
		t.Fatalf("failure reasons %v", r)
	}
	if strings.Contains(e.AllEvents(t), drivertest.Password) {
		t.Fatal("password in audit")
	}
}

// TestDetectFailed: an unreadable BMC gets Direct and is not asked again
// until its backoff passed; once readable, it logs in.
func TestDetectFailed(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	e.BMC.SetModel(drivertest.Model, true)
	for range 2 {
		up := e.open(t, e.Oper)
		if pooled(up) {
			t.Fatal("unreadable BMC pooled")
		}
		up.Close("")
	}
	if e.BMC.Detects() != 1 || len(e.drv.Seen()) != 0 {
		t.Fatalf("detects %d, credentials used %d", e.BMC.Detects(), len(e.drv.Seen()))
	}
	if r := e.reasons(t); len(r) != 1 || r[0] != "detect_failed" {
		t.Fatalf("failure reasons %v", r)
	}
	e.BMC.SetModel(drivertest.Model, false)
	e.clock.add(backoffMin)
	up := e.open(t, e.Oper)
	defer up.Close("")
	if !pooled(up) || e.BMC.Detects() != 2 {
		t.Fatalf("pooled %v, detects %d", pooled(up), e.BMC.Detects())
	}
}

// TestDetectBehindPin: a BMC behind a changed certificate is never asked:
// the handshake fails before any request, and no credential is read (G7).
func TestDetectBehindPin(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	e.SwapCertificate()
	if _, err := e.pool.Open(context.Background(), e.session(t, e.Oper)); err == nil {
		t.Fatal("open behind a changed certificate")
	}
	if e.BMC.Detects() != 0 || len(e.drv.Seen()) != 0 {
		t.Fatalf("detects %d, credentials used %d", e.BMC.Detects(), len(e.drv.Seen()))
	}
}

// TestDropped: an answer the driver reads as a dropped session ends the
// shared session, with one try to log out; a drop right after the login backs off
// (T4.4 item 4, T46).
func TestDropped(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	up := e.open(t, e.Oper)
	wantOK(t, up)
	e.BMC.Drop()
	if _, err := get(t, up, "/panel"); !errors.Is(err, proxy.ErrUpstreamEnded) {
		t.Fatalf("dropped session: %v", err)
	}
	up.Close("")
	if ends := e.ends(t); len(ends) != 1 || ends[0]["reason"] != "dropped_after_login" || ends[0]["logout"] == "skipped" {
		t.Fatalf("end events %v", ends)
	}
	// The loop guard: the next attach waits.
	if _, err := e.pool.open(context.Background(), e.session(t, e.Oper)); !errors.Is(err, proxy.ErrBMCLogin) {
		t.Fatalf("attach during the guard's backoff: %v", err)
	}
	if logins, _, logouts, _ := e.counts(); logins != 1 || logouts != 1 {
		t.Fatalf("logins %d logouts %d", logins, logouts)
	}

	// Later in a session's life, a drop ends it and the next attach logs
	// in again at once.
	e.clock.add(backoffMax)
	up = e.open(t, e.Oper)
	e.clock.add(dropGuard)
	e.BMC.Drop()
	if _, err := get(t, up, "/panel"); !errors.Is(err, proxy.ErrUpstreamEnded) {
		t.Fatalf("dropped session: %v", err)
	}
	up.Close("")
	if ends := e.ends(t); len(ends) != 2 || ends[1]["reason"] != "bmc_dropped" {
		t.Fatalf("end events %v", ends)
	}
	up = e.open(t, e.Oper)
	defer up.Close("")
	wantOK(t, up)
	if logins, _, _, _ := e.counts(); logins != 3 {
		t.Fatalf("logins %d", logins)
	}
}

// postLogin posts the panel's own login form through the proxy.
func (e *proxyEnv) postLogin(t *testing.T, cookie string, body io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, drivertest.PathLogin, body)
	r.Host = e.host()
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Origin", "https://"+e.host())
	r.AddCookie(&http.Cookie{Name: proxy.CookieName, Value: cookie}) // #nosec G124 -- request side
	rec := httptest.NewRecorder()
	e.svc.ServeHTTP(rec, r)
	return rec
}

// countingReader counts reads of a request body.
type countingReader struct{ reads atomic.Int32 }

func (c *countingReader) Read([]byte) (int, error) {
	c.reads.Add(1)
	return 0, io.EOF
}

// sessionToken returns the token of the BMC session the pool holds.
func (e *poolEnv) sessionToken(t *testing.T) string {
	t.Helper()
	for _, r := range e.BMC.Requests() {
		if r.Authenticated {
			return r.Token
		}
	}
	t.Fatal("no authenticated request")
	return ""
}

// TestProxyPanelLogin: the panel's own login is answered by the proxy
// with the driver's constant answer; it never reaches the BMC, its body is
// not read, and an answer holding a session secret or a forbidden header
// is refused (T4.4 item 5, T47, G5).
func TestProxyPanelLogin(t *testing.T) {
	t.Parallel()
	e := newProxy(t)
	c := e.redeem(t, e.Oper)
	if rec := e.get(t, c, "/panel"); rec.Code != http.StatusOK {
		t.Fatalf("panel: %d", rec.Code)
	}
	body := &countingReader{}
	rec := e.postLogin(t, c, body)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"ok":true}` ||
		rec.Header().Get(drivertest.TokenHeader) != drivertest.AnswerToken ||
		rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("panel login: %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	if body.reads.Load() != 0 {
		t.Fatal("the panel login's body was read")
	}
	if logins, _, _, open := e.counts(); logins != 1 || open != 1 {
		t.Fatalf("logins %d open %d", logins, open)
	}
	tok := e.sessionToken(t)
	for name, a := range map[string]drivers.Answer{
		"token in a header": {Status: 200, ContentType: "application/json", Header: http.Header{"X-Token": {tok}}},
		"token in the body": {Status: 200, ContentType: "application/json", Body: []byte(`{"t":"` + tok + `"}`)},
		"cookie":            {Status: 200, ContentType: "text/plain", Header: http.Header{"Set-Cookie": {"a=b"}}},
		"redirect":          {Status: 302, ContentType: "text/plain", Header: http.Header{"Location": {"/"}}},
		"cors":              {Status: 200, ContentType: "text/plain", Header: http.Header{"Access-Control-Allow-Origin": {"*"}}},
		"policy":            {Status: 200, ContentType: "text/plain", Header: http.Header{"Content-Security-Policy": {"default-src *"}}},
		"too large":         {Status: 200, ContentType: "text/plain", Body: make([]byte, drivers.MaxAnswerBody+1)},
		"no type":           {Status: 200},
		"other type":        {Status: 200, ContentType: "image/svg+xml"},
		"not allowlisted":   {Status: 200, ContentType: "text/plain", Header: http.Header{"Permissions-Policy": {"camera=*"}}},
		"reporting":         {Status: 200, ContentType: "text/plain", Header: http.Header{"Report-To": {"{}"}}},
	} {
		e.drv.Answer = func(*http.Request) drivers.Answer { return a }
		if rec := e.postLogin(t, c, strings.NewReader("x")); rec.Code != http.StatusBadGateway ||
			strings.Contains(rec.Body.String(), tok) || rec.Header().Get("Set-Cookie") != "" {
			t.Fatalf("%s: %d %v", name, rec.Code, rec.Header())
		}
	}
	e.drv.Answer = nil
	for _, r := range e.BMC.Requests() {
		if r.Path == drivertest.PathLogin && r.Cookie != "" {
			t.Fatalf("a panel login reached the BMC: %+v", r)
		}
	}
}

// TestProxyRewrite: an answer the driver chose is buffered and rewritten
// within its bounds, with the proxy's headers; anything outside them is
// refused, never passed unrewritten (T4.4 item 6, G5, G6, T30).
func TestProxyRewrite(t *testing.T) {
	t.Parallel()
	e := newProxy(t)
	c := e.redeem(t, e.Oper)
	rec := e.get(t, c, drivertest.PathLaunch)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), drivertest.Addr) ||
		!strings.Contains(rec.Body.String(), e.host()) {
		t.Fatalf("launch: %d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Content-Length") != strconv.Itoa(rec.Body.Len()) ||
		rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("launch headers: %v", rec.Header())
	}
	tok := e.sessionToken(t)
	for name, tc := range map[string]struct {
		ctype, enc, body string
		rewrite          func(*http.Request, drivers.Rewrite) ([]byte, error)
	}{
		"encoded":    {ctype: "application/json", enc: "gzip", body: "{}"},
		"other type": {ctype: "application/octet-stream", body: "{}"},
		"svg":        {ctype: "image/svg+xml", body: "{}"},
		"xml":        {ctype: "image/x+xml", body: "{}"},
		"too large":  {ctype: "application/json", body: strings.Repeat("a", drivers.MaxRewriteIn+1)},
		"error":      {ctype: "application/json", body: "{}", rewrite: func(*http.Request, drivers.Rewrite) ([]byte, error) { return nil, errors.New("no") }},
		"result size": {ctype: "application/json", body: "{}", rewrite: func(*http.Request, drivers.Rewrite) ([]byte, error) {
			return make([]byte, drivers.MaxRewriteOut+1), nil
		}},
		"echo": {ctype: "application/json", body: "{}", rewrite: func(*http.Request, drivers.Rewrite) ([]byte, error) { return []byte(tok), nil }},
	} {
		e.BMC.SetLaunch(tc.ctype, tc.enc, tc.body)
		e.drv.Rewrite = tc.rewrite
		if rec := e.get(t, c, drivertest.PathLaunch); rec.Code != http.StatusBadGateway ||
			strings.Contains(rec.Body.String(), tok) || strings.Contains(rec.Body.String(), "aaaa") {
			t.Fatalf("%s: %d", name, rec.Code)
		}
	}
	// A picture passes as it is, but searched: one that holds the token is cut.
	e.drv.Rewrite = nil
	for body, want := range map[string]string{"a picture": "a picture", "x " + tok + " after": "x "} {
		e.BMC.SetLaunch("image/bmp", "", body)
		if got := e.ask(t, c, "GET", drivertest.PathLaunch, "").Body.String(); !strings.HasPrefix(want, got) || body == want && got != want {
			t.Fatalf("picture %q: %q", body, got)
		}
	}
	// Only the driver's own paths are buffered: the panel passes as is.
	if rec := e.get(t, c, "/panel"); rec.Code != http.StatusOK || rec.Body.String() != "panel" {
		t.Fatalf("panel: %d %s", rec.Code, rec.Body)
	}
}

// TestProxyDropped: a dropped session answers the constant page, keeps
// the proxy session, and the reload logs in again.
func TestProxyDropped(t *testing.T) {
	t.Parallel()
	e := newProxy(t)
	c := e.redeem(t, e.Oper)
	if rec := e.get(t, c, "/panel"); rec.Code != http.StatusOK {
		t.Fatalf("panel: %d", rec.Code)
	}
	e.clock.add(dropGuard)
	e.BMC.Drop()
	if rec := e.get(t, c, "/panel"); rec.Code != http.StatusServiceUnavailable ||
		!strings.Contains(rec.Body.String(), "The BMC session ended") {
		t.Fatalf("dropped: %d %s", rec.Code, rec.Body)
	}
	if rec := e.get(t, c, "/panel"); rec.Code != http.StatusOK {
		t.Fatalf("reload: %d", rec.Code)
	}
	if logins, _, _, _ := e.counts(); logins != 2 {
		t.Fatalf("logins %d", logins)
	}
}

// TestDroppedEscalates: when the BMC drops each new session right after
// its login, the wait doubles across logins instead of starting again.
func TestDroppedEscalates(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	wait := backoffMin
	for i := range 3 {
		up := e.open(t, e.Oper)
		e.BMC.Drop()
		if _, err := get(t, up, "/panel"); !errors.Is(err, proxy.ErrUpstreamEnded) {
			t.Fatalf("drop %d: %v", i, err)
		}
		up.Close("")
		e.clock.add(wait - time.Second)
		if _, err := e.pool.open(context.Background(), e.session(t, e.Oper)); !errors.Is(err, proxy.ErrBMCLogin) {
			t.Fatalf("drop %d: attach before %v: %v", i, wait, err)
		}
		e.clock.add(time.Second)
		wait *= 2
	}
	if logins, _, _, _ := e.counts(); logins != 3 {
		t.Fatalf("logins %d", logins)
	}
}

// TestDroppedMisread: an answer that looks like a drop on a session the
// BMC still knows, such as a user's request the BMC refuses, passes as it
// is and ends nothing (T47).
func TestDroppedMisread(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	e.BMC.Serve(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(drivertest.GoneHeader, "1")
		w.WriteHeader(http.StatusUnauthorized)
	})
	up := e.open(t, e.Oper)
	defer up.Close("")
	if code, err := get(t, up, "/misread"); err != nil || code != http.StatusUnauthorized {
		t.Fatalf("misread drop: %d %v", code, err)
	}
	if ends := e.ends(t); len(ends) != 0 {
		t.Fatalf("end events %v", ends)
	}
	if _, ka, _, open := e.counts(); ka != 1 || open != 1 {
		t.Fatalf("keepalives %d open %d", ka, open)
	}
}

// TestDriverPanic: a driver that panics in Detect or Login, as on a
// hostile BMC's answer, fails that step and leaks nothing: the pool's
// counters return to zero and the next attach proceeds (T48).
func TestDriverPanic(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	e.drv.SetPanic("detect")
	up := e.open(t, e.Oper)
	if pooled(up) {
		t.Fatal("panicking detection pooled")
	}
	up.Close("")
	if r := e.reasons(t); len(r) != 1 || r[0] != "detect_failed" {
		t.Fatalf("failure reasons %v", r)
	}
	e.drv.SetPanic("login")
	e.clock.add(backoffMin)
	if _, err := e.pool.open(context.Background(), e.session(t, e.Oper)); !errors.Is(err, proxy.ErrBMCLogin) {
		t.Fatalf("panicking login: %v", err)
	}
	e.pool.mu.Lock()
	logins := e.pool.logins
	e.pool.mu.Unlock()
	if logins != 0 {
		t.Fatalf("logins in flight %d", logins)
	}
	if strings.Contains(e.logs.String(), drivertest.Password) {
		t.Fatal("password in logs")
	}
	e.drv.SetPanic("")
	e.clock.add(backoffMax)
	up = e.open(t, e.Oper)
	defer up.Close("")
	wantOK(t, up)
}

// TestDetectShared: concurrent first attaches share one detection.
func TestDetectShared(t *testing.T) {
	t.Parallel()
	e := newPool(t)
	ups := make(chan proxy.Upstream, 4)
	for range 4 {
		go func() {
			up, err := e.pool.Open(context.Background(), e.session(t, e.Oper))
			if err != nil {
				t.Error(err)
			}
			ups <- up
		}()
	}
	for range 4 {
		if up := <-ups; up != nil {
			up.Close("")
		}
	}
	if e.BMC.Detects() != 1 {
		t.Fatalf("detects %d", e.BMC.Detects())
	}
}
