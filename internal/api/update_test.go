package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lumarack/lumarack/internal/update"
)

type fakeUpdates struct {
	mu      sync.Mutex
	st      update.Status
	sets    []update.Settings
	actors  []string
	openErr error
	opened  int
}

func (f *fakeUpdates) Status(context.Context) (update.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st, nil
}

func (f *fakeUpdates) Set(_ context.Context, actor string, s update.Settings) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sets = append(f.sets, s)
	f.actors = append(f.actors, actor)
	f.st.Asked, f.st.Settings = true, s
	return nil
}

func (f *fakeUpdates) OpenRelease(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.openErr != nil {
		return f.openErr
	}
	f.opened++
	return nil
}

func newUpdateHarness(t *testing.T, u *fakeUpdates) adminHarness {
	t.Helper()
	fa := &fakeAuth{}
	admin, _ := fa.newSession("root", true)
	user, _ := fa.newSession("op", false)
	cfg := testConfig(fstest.MapFS{})
	cfg.Auth = fa
	cfg.Logger = slog.New(slog.DiscardHandler)
	cfg.RBAC = &fakeRBAC{grants: map[string]map[string]bool{"u-root": {"manage_settings": true}}}
	cfg.Updates = u
	return adminHarness{harness: harness{h: NewServer(cfg).Handler(), auth: fa}, admin: admin, user: user}
}

func TestUpdateRoutesOnlyWithAChecker(t *testing.T) {
	t.Parallel()
	for _, rt := range NewServer(testConfig(fstest.MapFS{})).apiRoutes {
		if strings.HasPrefix(rt.pattern, "GET /api/update") || strings.Contains(rt.pattern, " /api/update") {
			t.Errorf("%s exists without a checker", rt.pattern)
		}
	}
	h := newHarness(&fakeAuth{})
	if rec := h.do(t, req{method: http.MethodGet, path: "/api/update"}); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/update on the server: %d", rec.Code)
	}
}

func TestUpdateRoutesNeedManageSettings(t *testing.T) {
	t.Parallel()
	u := &fakeUpdates{}
	h := newUpdateHarness(t, u)
	routes := []req{
		{method: http.MethodGet, path: "/api/update"},
		{method: http.MethodPut, path: "/api/update", body: `{"enabled":true,"prereleases":false}`},
		{method: http.MethodPost, path: "/api/update/open", body: `{}`},
	}
	for _, r := range routes {
		if rec := h.do(t, r); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without a session: %d", r.method, r.path, rec.Code)
		}
		r.cookie = h.user
		if rec := h.do(t, r); rec.Code != http.StatusForbidden {
			t.Errorf("%s %s as a non-admin: %d", r.method, r.path, rec.Code)
		}
	}
	if len(u.sets) != 0 || u.opened != 0 {
		t.Fatalf("a refused request acted: %v, %d", u.sets, u.opened)
	}
}

func TestUpdateStatusAndSet(t *testing.T) {
	t.Parallel()
	latest, err := update.ParseVersion("1.2.0")
	if err != nil {
		t.Fatal(err)
	}
	u := &fakeUpdates{st: update.Status{Supported: true, Current: "1.1.0"}}
	h := newUpdateHarness(t, u)

	rec := h.do(t, req{method: http.MethodGet, path: "/api/update", cookie: h.admin})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET: %d %s", rec.Code, rec.Body)
	}
	want := `{"supported":true,"asked":false,"enabled":false,"prereleases":false,"current":"1.1.0","latest":null,"checkedAt":null}`
	if got := strings.TrimSpace(rec.Body.String()); got != want {
		t.Fatalf("GET body %s", got)
	}

	for _, body := range []string{`{"enabled":true}`, `{}`, `{"enabled":true,"prereleases":false,"url":"https://evil.example"}`, `[]`} {
		if rec := h.do(t, req{method: http.MethodPut, path: "/api/update", cookie: h.admin, body: body}); rec.Code != http.StatusBadRequest {
			t.Errorf("PUT %s: %d", body, rec.Code)
		}
	}
	rec = h.do(t, req{method: http.MethodPut, path: "/api/update", cookie: h.admin, body: `{"enabled":true,"prereleases":true}`})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT: %d %s", rec.Code, rec.Body)
	}
	if len(u.sets) != 1 || u.sets[0] != (update.Settings{Enabled: true, Prereleases: true}) || u.actors[0] != "u-root" {
		t.Fatalf("sets %v by %v", u.sets, u.actors)
	}

	u.mu.Lock()
	u.st.Latest = &latest
	u.st.CheckedAt = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	u.mu.Unlock()
	rec = h.do(t, req{method: http.MethodGet, path: "/api/update", cookie: h.admin})
	var got updateJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Asked || !got.Enabled || got.Latest == nil || *got.Latest != "1.2.0" || got.CheckedAt == nil ||
		*got.CheckedAt != "2026-12-06T10:00:00Z" {
		t.Fatalf("GET after a check: %+v", got)
	}
}

func TestUpdateOpen(t *testing.T) {
	t.Parallel()
	u := &fakeUpdates{}
	h := newUpdateHarness(t, u)
	open := req{method: http.MethodPost, path: "/api/update/open", cookie: h.admin, body: `{}`}
	if rec := h.do(t, open); rec.Code != http.StatusNoContent || u.opened != 1 {
		t.Fatalf("open: %d, opened %d", rec.Code, u.opened)
	}
	for err, code := range map[error]int{
		update.ErrNoUpdate:          http.StatusConflict,
		update.ErrNoOpener:          http.StatusServiceUnavailable,
		errors.New("shell said no"): http.StatusInternalServerError,
	} {
		u.mu.Lock()
		u.openErr = err
		u.mu.Unlock()
		if rec := h.do(t, open); rec.Code != code {
			t.Errorf("%v: %d, want %d", err, rec.Code, code)
		}
	}
	// A write without the CSRF token is refused before it opens anything.
	u.openErr = nil
	before := u.opened
	open.csrf = "-"
	if rec := h.do(t, open); rec.Code != http.StatusForbidden || u.opened != before {
		t.Fatalf("open without CSRF: %d", rec.Code)
	}
}
