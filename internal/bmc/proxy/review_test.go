package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
)

// redeemAs redeems a new ticket of app from ip, with an optional proxy
// cookie, and returns the answer.
func (e env) redeemAs(t *testing.T, app *fakeApp, appRef, ip, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := e.svc.Issue(t.Context(), TicketRequest{UserID: app.user, AppRef: appRef, WorkspaceID: "ws",
		HostID: "h", EndpointID: epID, Check: app.check})
	if err != nil {
		t.Fatal(err)
	}
	return e.redeemURL(raw, ip, cookie)
}

func (e env) redeemURL(raw, ip, cookie string) *httptest.ResponseRecorder {
	u, _ := url.Parse(raw)
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, raw, nil)
	r.Host = u.Host
	r.RemoteAddr = ip + ":1234"
	r.Header.Set("Sec-Fetch-Site", "same-site")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Dest", "document")
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: CookieName, Value: cookie}) // #nosec G124 -- request side
	}
	rec := httptest.NewRecorder()
	e.svc.ServeHTTP(rec, r)
	return rec
}

func cookieOf(rec *httptest.ResponseRecorder) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == CookieName {
			return c.Value
		}
	}
	return ""
}

// TestReplace: a new panel of the same user replaces the browser's old
// one; another user's ticket neither replaces nor ends it (T27).
func TestReplace(t *testing.T) {
	t.Parallel()
	e := newEnv()
	u1, u2 := &fakeApp{user: "u1"}, &fakeApp{user: "u2"}
	first, c1 := e.openCookie(t, u1, "app-1")

	rec := e.redeemAs(t, u2, "app-2", "192.0.2.1", c1)
	if rec.Code != http.StatusConflict || cookieOf(rec) != "" || !e.alive(first) {
		t.Fatalf("other user: %d", rec.Code)
	}
	if ev := e.audit.last(); ev.Details["reason"] != reasonOtherUser || ev.UserID != "u2" {
		t.Fatalf("event %+v", ev)
	}
	rec = e.redeemAs(t, u1, "app-1", "192.0.2.1", c1)
	if rec.Code != http.StatusOK || cookieOf(rec) == "" || e.alive(first) || e.audit.count("end", endReplaced) != 1 {
		t.Fatalf("same user: %d", rec.Code)
	}
}

// TestRedeemRaces: a logout or shutdown while the start event is written
// ends the new session before the browser gets its cookie, with its end
// event after its start (G4).
func TestRedeemRaces(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		reason string
		hook   func(e env)
	}{
		{endLogout, func(e env) { e.svc.EndAppSession(context.Background(), "app-1") }},
		{endShutdown, func(e env) { e.svc.Close(context.Background()) }},
	} {
		e := newEnv()
		e.audit.onStart = func() { tc.hook(e) }
		rec := e.redeemAs(t, &fakeApp{user: "u1"}, "app-1", "192.0.2.1", "")
		if rec.Code != http.StatusForbidden || cookieOf(rec) != "" || len(e.svc.sessions.all()) != 0 {
			t.Fatalf("%s: %d", tc.reason, rec.Code)
		}
		if e.audit.count("start", "") != 1 || e.audit.count("end", tc.reason) != 1 ||
			e.audit.events[0].Details["phase"] != "start" {
			t.Fatalf("%s: events %+v", tc.reason, e.audit.events)
		}
	}
}

// TestRedeemRefusalsUnit: a wrong purpose, a deleted endpoint and a server
// error are refused and audited, and each uses up the ticket.
func TestRedeemRefusalsUnit(t *testing.T) {
	t.Parallel()
	e := newEnv()
	app := &fakeApp{user: "u1"}

	v, err := e.svc.tickets.add(&ticket{userID: "u1", endpoint: epID, purpose: "bmc.console", check: app.check,
		expires: e.clock.now().Add(TicketTTL)}, e.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	raw := e.svc.origin(epID) + redeemPath + "?ticket=" + v
	if rec := e.redeemURL(raw, "192.0.2.1", ""); rec.Code != http.StatusForbidden || e.audit.last().Details["reason"] != reasonPurpose {
		t.Fatalf("purpose: %d %+v", rec.Code, e.audit.last())
	}

	if raw, err = e.svc.Issue(t.Context(), TicketRequest{UserID: "u1", EndpointID: epID, Check: app.check}); err != nil {
		t.Fatal(err)
	}
	e.pins.set(tlslegacy.ErrNotFound, "")
	if rec := e.redeemURL(raw, "192.0.2.2", ""); rec.Code != http.StatusForbidden || e.audit.last().Details["reason"] != endEndpoint {
		t.Fatalf("endpoint: %d %+v", rec.Code, e.audit.last())
	}
	e.pins.set(nil, "")

	if raw, err = e.svc.Issue(t.Context(), TicketRequest{UserID: "u1", EndpointID: epID, Check: app.check}); err != nil {
		t.Fatal(err)
	}
	app.set("u1", errors.New("db down"))
	if rec := e.redeemURL(raw, "192.0.2.3", ""); rec.Code != http.StatusInternalServerError ||
		e.audit.last().Details["reason"] != endError || e.audit.last().UserID != "u1" {
		t.Fatalf("error: %d %+v", rec.Code, e.audit.last())
	}
	app.set("u1", nil)
	if rec := e.redeemURL(raw, "192.0.2.3", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("the ticket survived a server error: %d", rec.Code)
	}
}

// TestRedeemFlood: redemption needs no login, so it is limited per client
// address, and refusals without a ticket are gated by address, not by the
// host label the client picks (G4).
func TestRedeemFlood(t *testing.T) {
	t.Parallel()
	e := newEnv()
	for i := 0; i < redeemsPerAddr; i++ {
		label := fmt.Sprintf("01900000-0000-7000-8000-%012d", i)
		raw := "https://" + label + ".bmc.example.com" + redeemPath + "?ticket=" + strings.Repeat("A", 43)
		if rec := e.redeemURL(raw, "203.0.113.9", ""); rec.Code != http.StatusForbidden {
			t.Fatalf("attempt %d: %d", i, rec.Code)
		}
	}
	if n := e.audit.count("redeem", reasonUnknown); n != 1 {
		t.Fatalf("%d refusal events from one address", n)
	}
	raw := e.svc.origin(epID) + redeemPath + "?ticket=x"
	if rec := e.redeemURL(raw, "203.0.113.9", ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over the limit: %d", rec.Code)
	}
	if rec := e.redeemAs(t, &fakeApp{user: "u1"}, "app-1", "203.0.113.10", ""); rec.Code != http.StatusOK {
		t.Fatalf("other address: %d", rec.Code)
	}
	e.clock.add(time.Minute)
	if rec := e.redeemURL(raw, "203.0.113.9", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("next minute: %d", rec.Code)
	}
}

func TestAddrLimiterBounded(t *testing.T) {
	t.Parallel()
	c := &testClock{t: time.Now()}
	l := newAddrLimiter(2, time.Minute, 3, c.now)
	for _, k := range []string{"a", "a", "b", "b", "c", "c"} {
		if !l.take(k) {
			t.Fatalf("%s refused", k)
		}
	}
	if l.take("d") || l.take("a") {
		t.Fatal("a full table took a new key, or a throttled key passed")
	}
	c.add(time.Minute)
	if !l.take("d") || len(l.entries) > 3 {
		t.Fatalf("after the window: %d entries", len(l.entries))
	}
}
