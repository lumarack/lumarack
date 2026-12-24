package api

import (
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
)

// TestAbout: the version is for signed-in users only (T183).
func TestAbout(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{}
	cfg := testConfig(fstest.MapFS{})
	cfg.Auth, cfg.Version = fa, "9.8.7-rc.1"
	h := harness{h: NewServer(cfg).Handler(), auth: fa}
	rec := h.do(t, req{method: "GET", path: "/api/about"})
	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "9.8.7") {
		t.Fatalf("anonymous: %d %s", rec.Code, rec.Body)
	}
	fa.mu.Lock()
	token, _ := fa.newSession("viewer", false)
	fa.mu.Unlock()
	rec = h.do(t, req{method: "GET", path: "/api/about", cookie: token})
	if rec.Code != http.StatusOK || rec.Body.String() != `{"version":"9.8.7-rc.1"}`+"\n" {
		t.Fatalf("signed in: %d %s", rec.Code, rec.Body)
	}
}
