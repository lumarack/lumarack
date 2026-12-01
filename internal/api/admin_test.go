package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
)

type adminHarness struct {
	harness
	admin, user string // session tokens
	log         *bytes.Buffer
}

func newAdminHarness(t *testing.T) adminHarness {
	t.Helper()
	fa := &fakeAuth{}
	admin, _ := fa.newSession("root", true)
	user, _ := fa.newSession("op", false)
	var log bytes.Buffer
	cfg := testConfig(fstest.MapFS{})
	cfg.Auth = fa
	cfg.Logger = slog.New(slog.NewJSONHandler(&log, nil))
	cfg.RBAC = &fakeRBAC{grants: map[string]map[string]bool{"u-root": {"manage_settings": true}}}
	return adminHarness{harness: harness{h: NewServer(cfg).Handler(), auth: fa}, admin: admin, user: user, log: &log}
}

func decodePolicy(t *testing.T, body string) sessionPolicyJSON {
	t.Helper()
	var p sessionPolicyJSON
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		t.Fatalf("decode %q: %v", body, err)
	}
	return p
}

func TestSessionPolicyEndpoint(t *testing.T) {
	t.Parallel()
	h := newAdminHarness(t)
	const path = "/api/admin/session-policy"

	if rec := h.do(t, req{method: "GET", path: path}); rec.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d", rec.Code)
	}
	if rec := h.do(t, req{method: "GET", path: path, cookie: h.user}); rec.Code != http.StatusForbidden {
		t.Errorf("non-admin GET: %d", rec.Code)
	}
	if rec := h.do(t, req{method: "PUT", path: path, cookie: h.user, body: `{"idleSeconds":1800,"maxSeconds":28800}`}); rec.Code != http.StatusForbidden {
		t.Errorf("non-admin PUT: %d", rec.Code)
	}
	if p, _ := h.auth.SessionPolicy(t.Context()); p != auth.DefaultSessionPolicy {
		t.Fatalf("non-admin changed the policy to %+v", p)
	}

	rec := h.do(t, req{method: "GET", path: path, cookie: h.admin})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin GET: %d %s", rec.Code, rec.Body)
	}
	got := decodePolicy(t, rec.Body.String())
	if got.Policy != (policyBody{IdleSeconds: 3600, MaxSeconds: 43200}) || len(got.Presets) != len(auth.SessionPolicyPresets) {
		t.Errorf("GET = %+v", got)
	}

	rec = h.do(t, req{method: "PUT", path: path, cookie: h.admin, body: `{"idleSeconds":1800,"maxSeconds":28800}`})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin PUT: %d %s", rec.Code, rec.Body)
	}
	if got := decodePolicy(t, rec.Body.String()); got.Policy != (policyBody{IdleSeconds: 1800, MaxSeconds: 28800}) {
		t.Errorf("PUT = %+v", got)
	}
	want := auth.SessionPolicy{Idle: 30 * time.Minute, Max: 8 * time.Hour}
	if p, _ := h.auth.SessionPolicy(t.Context()); p != want {
		t.Errorf("stored %+v, want %+v", p, want)
	}
	// The service audits the change on behalf of the session's user.
	if h.auth.actor != "u-root" {
		t.Errorf("policy set for actor %q, want u-root", h.auth.actor)
	}
}

func TestSessionPolicyEndpointRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, body, ctype string
		want              int
	}{
		{name: "idle too short", body: `{"idleSeconds":60,"maxSeconds":28800}`, want: 400},
		{name: "idle above max", body: `{"idleSeconds":36000,"maxSeconds":7200}`, want: 400},
		{name: "max too long", body: `{"idleSeconds":3600,"maxSeconds":31536000}`, want: 400},
		{name: "zero", body: `{"idleSeconds":0,"maxSeconds":0}`, want: 400},
		{name: "negative", body: `{"idleSeconds":-1,"maxSeconds":3600}`, want: 400},
		// 2^63/1e9 seconds wraps a Duration; the bound check runs first.
		{name: "overflow", body: `{"idleSeconds":9223372037,"maxSeconds":9223372037}`, want: 400},
		{name: "unknown field", body: `{"idleSeconds":3600,"maxSeconds":43200,"x":1}`, want: 400},
		{name: "not json", body: `nope`, want: 400},
		{name: "wrong type", body: `{"idleSeconds":3600,"maxSeconds":43200}`, ctype: "text/plain", want: 415},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newAdminHarness(t)
			rec := h.do(t, req{method: "PUT", path: "/api/admin/session-policy", cookie: h.admin, body: tc.body, ctype: tc.ctype})
			if rec.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
			if p, _ := h.auth.SessionPolicy(t.Context()); p != auth.DefaultSessionPolicy {
				t.Fatalf("policy changed to %+v", p)
			}
		})
	}
}

func TestSessionPolicyEndpointStoreError(t *testing.T) {
	t.Parallel()
	h := newAdminHarness(t)
	h.auth.policyErr = errors.New("disk full")
	for _, r := range []req{
		{method: "GET", path: "/api/admin/session-policy", cookie: h.admin},
		{method: "PUT", path: "/api/admin/session-policy", cookie: h.admin, body: `{"idleSeconds":1800,"maxSeconds":28800}`},
	} {
		rec := h.do(t, r)
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "disk full") {
			t.Errorf("%s: %d %s", r.method, rec.Code, rec.Body)
		}
	}
}
