package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/fleet"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/runbook"
	"github.com/lumarack/lumarack/internal/store"
)

// fakeRunbookRuns records what the handlers pass and answers err or a canned
// preview.
type fakeRunbookRuns struct {
	mu      sync.Mutex
	err     error
	preview fleet.RunbookPreviewRequest
	caller  fleet.Caller
	started string
	confirm fleet.Confirm
}

func (f *fakeRunbookRuns) PreviewRunbook(_ context.Context, c fleet.Caller, _ string, q fleet.RunbookPreviewRequest) (fleet.RunbookPreviewResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.preview, f.caller = q, c
	if f.err != nil {
		return fleet.RunbookPreviewResult{}, f.err
	}
	return fleet.RunbookPreviewResult{ID: "pv1", ExpiresAt: time.Unix(1700000000, 0), RunbookID: q.RunbookID, Name: "demo",
		Revision: q.Revision, ManifestSHA256: strings.Repeat("a", 64), Prod: true, Destructive: true, Concurrency: 2,
		Hosts:   []fleet.Target{{HostID: "h1", HostName: "web-01", Environment: "prod"}},
		Batches: [][]string{{"h1"}}, Strategy: runbook.Strategy{BatchSize: 2, MaxFailPercent: 10, Timeout: time.Hour},
		Steps: []fleet.StepView{{Index: 0, Name: "a", Kind: "run", Command: "echo hi", Timeout: time.Minute},
			{Index: 1, Name: "b", Kind: "copy", File: "f", Dest: "/etc/f", Mode: "0644", FileSHA256: strings.Repeat("b", 64), FileSize: 3}}}, nil
}

func (f *fakeRunbookRuns) StartRunbook(_ context.Context, c fleet.Caller, _, previewID string, cf fleet.Confirm) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.caller, f.started, f.confirm = c, previewID, cf
	if f.err != nil {
		return "", f.err
	}
	return "run-1", nil
}

// TestRunbookRunRoutes: the preview and the start pass the caller, the
// parameters, the targets and the confirmations to the service and map its
// refusals to constant answers; the user must be a member.
func TestRunbookRunRoutes(t *testing.T) {
	t.Parallel()
	fake := &fakeRunbookRuns{}
	oh := newOrgHarnessWith(t, func(cfg *Config, _ *store.DB, _ *audit.Log, _ *rbac.Service) {
		cfg.RunbookRuns = fake
	})
	prev := "/api/workspaces/" + oh.a.ID + "/runbooks/rb-1/preview"
	start := "/api/workspaces/" + oh.a.ID + "/runbook-runs"
	rec := oh.do(t, req{method: "POST", path: prev, cookie: oh.ops, body: `{"revision":4,"params":{"v":"1.2"},
		"targets":{"hostIds":["h1"]},"concurrency":2}`})
	if rec.Code != http.StatusOK {
		t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	got := decodeInto[map[string]any](t, rec.Body.Bytes())
	steps := got["steps"].([]any)
	if got["previewId"] != "pv1" || len(steps) != 2 || steps[0].(map[string]any)["command"] != "echo hi" ||
		steps[1].(map[string]any)["dest"] != "/etc/f" || got["warnings"].([]any)[1] != "destructive" ||
		got["runbook"].(map[string]any)["revision"] != float64(4) || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("preview answer %v", got)
	}
	fake.mu.Lock()
	q, user := fake.preview, fake.caller.UserID
	fake.mu.Unlock()
	if q.RunbookID != "rb-1" || q.Revision != 4 || q.Params["v"] != "1.2" || q.Targets == nil ||
		len(q.Targets.HostIDs) != 1 || q.Concurrency != 2 || user == "" {
		t.Fatalf("service got %+v as %q", q, user)
	}
	// Without targets the runbook's own are used.
	if rec := oh.do(t, req{method: "POST", path: prev, cookie: oh.ops, body: `{"revision":4}`}); rec.Code != http.StatusOK {
		t.Fatalf("preview without targets: %d", rec.Code)
	}
	fake.mu.Lock()
	if fake.preview.Targets != nil {
		t.Error("targets were invented")
	}
	fake.mu.Unlock()
	// A bad filter is refused before the service.
	if rec := oh.do(t, req{method: "POST", path: prev, cookie: oh.ops, body: `{"revision":4,"targets":{"filter":{"x":1}}}`}); rec.Code != http.StatusBadRequest {
		t.Errorf("bad filter: %d", rec.Code)
	}
	rec = oh.do(t, req{method: "POST", path: start, cookie: oh.ops, body: `{"previewId":"pv1","confirmEnvironment":"prod","confirmDestructive":true}`})
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), "run-1") {
		t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
	fake.mu.Lock()
	if fake.started != "pv1" || fake.confirm != (fleet.Confirm{Environment: "prod", Destructive: true}) {
		t.Errorf("start got %q %+v", fake.started, fake.confirm)
	}
	fake.mu.Unlock()

	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{fleet.ErrRunbookChanged, http.StatusConflict, "runbook_changed"},
		{fleet.ErrRunbookFiles, http.StatusConflict, "files_missing"},
		{runbook.ErrNotFound, http.StatusNotFound, ""},
		{errors.Join(runbook.ErrParam, errors.New("secret-value")), http.StatusBadRequest, "invalid_params"},
		{fleet.ErrTargetsChanged, http.StatusConflict, "targets_changed"},
		{fleet.ErrConfirmProd, http.StatusPreconditionRequired, "confirm_environment"},
		{fleet.ErrConfirmDestruct, http.StatusPreconditionRequired, "confirm_destructive"},
		{fleet.ErrPreviewNotFound, http.StatusGone, "preview_gone"},
		{fleet.ErrNoRunnableHosts, http.StatusUnprocessableEntity, "no_runnable_hosts"},
		{rbac.ErrForbidden, http.StatusForbidden, ""},
		{errors.New("database says secret-value"), http.StatusInternalServerError, ""},
	} {
		fake.mu.Lock()
		fake.err = tc.err
		fake.mu.Unlock()
		for _, r := range []req{{method: "POST", path: prev, body: `{"revision":1}`}, {method: "POST", path: start, body: `{"previewId":"x"}`}} {
			r.cookie = oh.ops
			rec := oh.do(t, r)
			if rec.Code != tc.status || (tc.code != "" && !strings.Contains(rec.Body.String(), `"`+tc.code+`"`)) ||
				strings.Contains(rec.Body.String(), "secret-value") {
				t.Errorf("%v on %s: %d %s", tc.err, r.path, rec.Code, rec.Body)
			}
		}
	}
	// Not a member of the workspace: the router refuses before the service.
	fake.mu.Lock()
	fake.err, fake.started = nil, ""
	fake.mu.Unlock()
	if rec := oh.do(t, req{method: "POST", path: start, cookie: oh.otherTeam, body: `{"previewId":"pv1"}`}); rec.Code == http.StatusAccepted {
		t.Errorf("a non-member started a runbook: %d", rec.Code)
	}
	if rec := oh.do(t, req{method: "POST", path: start, body: `{"previewId":"pv1"}`}); rec.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d", rec.Code)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.started != "" {
		t.Errorf("started %q for a refused caller", fake.started)
	}
}
