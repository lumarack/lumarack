package vmedia

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	rf "github.com/lumarack/lumarack/internal/core/redfish"
)

// TestRedfishTokens: the Redfish service's view of the store issues
// tokens whose URL stays redacted, matches a BMC's Image only for a live
// token of that workspace's endpoint and that image, revokes with the
// service's reason, and maps refusals to the Redfish service's errors
// (T9.9b, M6).
func TestRedfishTokens(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.image(t, "a.iso", []byte("image a"))
	e.image(t, "b.iso", []byte("image b"))
	a := e.svc.RedfishTokens()
	ctx := t.Context()

	if a.Scheme() != "https" {
		t.Fatal(a.Scheme())
	}
	imgs, err := a.Images(ctx)
	if err != nil || len(imgs) != 2 || imgs[0].Name != "a.iso" || imgs[0].Size != 7 || !imgs[0].ModTime.Equal(imageTime) {
		t.Fatalf("%+v %v", imgs, err)
	}

	tok, err := a.Issue(ctx, testUser, testWS, testEP, "S/1", "a.iso", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	u := tok.URL.Reveal()
	if tok.ID == "" || tok.Scheme != "https" || tok.Image.Name != "a.iso" || !strings.Contains(u, "/vm/") {
		t.Fatalf("%+v", tok)
	}
	js, _ := json.Marshal(tok)
	if strings.Contains(string(js)+fmt.Sprintf("%v %+v %#v", tok, tok, tok), "/vm/") {
		t.Fatalf("token URL printed: %s", js)
	}

	for _, tc := range []struct {
		name, ws, ep, url string
		ok                bool
	}{
		{"own", testWS, testEP, u, true},
		{"another workspace", "ws-b", testEP, u, false},
		{"another endpoint", testWS, "ep-2", u, false},
		{"another image name", testWS, testEP, strings.Replace(u, "a.iso", "b.iso", 1), false},
		{"another token", testWS, testEP, strings.Replace(u, "/vm/", "/vm/x", 1)[:len(u)], false},
		{"escaped", testWS, testEP, strings.Replace(u, "a.iso", "a%2eiso", 1), false},
		{"not a URL", testWS, testEP, "%zz", false},
		{"too long", testWS, testEP, u + "?" + strings.Repeat("a", maxMatchURL), false},
	} {
		id, name, ok := a.Match(tc.ws, tc.ep, tc.url)
		if ok != tc.ok || (ok && (id != tok.ID || name != "a.iso")) || (!ok && (id != "" || name != "")) {
			t.Errorf("%s: %q %q %v", tc.name, id, name, ok)
		}
	}

	// Revoke: another workspace's revoke is a no-op; the reason is kept.
	if err := a.Revoke(ctx, testUser, "ws-b", tok.ID, rf.RevokeEject); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := a.Match(testWS, testEP, u); !ok {
		t.Fatal("another workspace revoked the token")
	}
	if err := a.Revoke(ctx, testUser, testWS, tok.ID, rf.RevokeInsertFailed); err != nil {
		t.Fatal(err)
	}
	if err := a.Revoke(ctx, testUser, testWS, tok.ID, rf.RevokeEject); err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	if _, _, ok := a.Match(testWS, testEP, u); ok {
		t.Fatal("a revoked token matched")
	}
	path := u[strings.Index(u, "/vm/"):]
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusNotFound {
		t.Fatalf("revoked token served: %d", w.Code)
	}
	evs := e.events(t, ActionToken)
	if len(evs) != 2 || !strings.Contains(evs[1], `"reason":"insert_failed"`) {
		t.Fatalf("events %v", evs)
	}
	if strings.Contains(e.allAudit(t)+e.logs.String(), path[4:47]) {
		t.Fatal("the token reached the audit or the log")
	}

	for _, tc := range []struct {
		ws, ep, image string
		ttl           time.Duration
		want          error
	}{
		{testWS, testEP, "nope.iso", 0, rf.ErrNoImage},
		{testWS, testEP, "a.iso", 25 * time.Hour, rf.ErrInvalidMedia},
		{testWS, "ep-9", "a.iso", 0, rf.ErrNotFound},
		{"ws-b", testEP, "a.iso", 0, rf.ErrNotFound},
	} {
		if _, err := a.Issue(ctx, testUser, tc.ws, tc.ep, "S/1", tc.image, tc.ttl); !errors.Is(err, tc.want) {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	e.eps.set(testWS, "ep-loop", "127.0.0.1")
	if _, err := a.Issue(ctx, testUser, testWS, "ep-loop", "S/1", "a.iso", 0); !errors.Is(err, rf.ErrMediaAddress) {
		t.Errorf("loopback: %v", err)
	}
}

// TestRevokeSlot: tokens are bound to their slot, which survives a
// restart; RevokeSlot revokes only that slot's tokens of that workspace's
// endpoint; one endpoint holds at most 8 live tokens (T9.9b review M1,
// L2).
func TestRevokeSlot(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.image(t, "a.iso", []byte("image a"))
	a := e.svc.RedfishTokens()
	ctx := t.Context()
	cd, err := a.Issue(ctx, testUser, testWS, testEP, "S/CD", "a.iso", 0)
	if err != nil {
		t.Fatal(err)
	}
	usb, err := a.Issue(ctx, testUser, testWS, testEP, "S/USB", "a.iso", 0)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = e.open(t) // a restart keeps the slot
	a = e.svc.RedfishTokens()
	for _, tc := range []struct{ ws, ep, slot string }{{"ws-b", testEP, "S/CD"}, {testWS, "ep-2", "S/CD"}, {testWS, testEP, ""}} {
		if ids, err := a.RevokeSlot(ctx, testUser, tc.ws, tc.ep, tc.slot, rf.RevokeEject); err != nil || len(ids) != 0 {
			t.Fatalf("%+v: %v %v", tc, ids, err)
		}
	}
	ids, err := a.RevokeSlot(ctx, testUser, testWS, testEP, "S/CD", rf.RevokeEject)
	if err != nil || len(ids) != 1 || ids[0] != cd.ID {
		t.Fatalf("%v %v", ids, err)
	}
	if _, _, ok := a.Match(testWS, testEP, usb.URL.Reveal()); !ok {
		t.Fatal("another slot's token was revoked")
	}
	if evs := e.events(t, ActionToken); !strings.Contains(evs[0], `"slot":"S/CD"`) {
		t.Fatalf("issue event %s", evs[0])
	}
	for i := range maxEndpointTokens - 1 {
		if _, err := a.Issue(ctx, testUser, testWS, testEP, fmt.Sprintf("S/%d", i), "a.iso", 0); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}
	if _, err := a.Issue(ctx, testUser, testWS, testEP, "S/x", "a.iso", 0); !errors.Is(err, rf.ErrMediaTooMany) {
		t.Fatalf("over the endpoint cap: %v", err)
	}
}
