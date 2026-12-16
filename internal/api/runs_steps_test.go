package api

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/fleet"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
)

// fakeStepRuns answers the run readers with a canned runbook run (run-rb) or
// Run Command run (run-cmd), records the step a route passes, and answers
// err when set. Other Runs methods are not used.
type fakeStepRuns struct {
	Runs
	mu   sync.Mutex
	err  error
	step int
}

func (f *fakeStepRuns) Get(_ context.Context, _, _, runID string) (fleet.Run, error) {
	exit := 0
	now := time.Unix(1700000000, 0)
	h := fleet.HostInfo{Seq: 0, HostID: "h1", HostName: "web-01", Status: "done", ExitCode: &exit}
	run := fleet.Run{RunInfo: fleet.RunInfo{ID: runID, StartedAt: now, Status: "complete"}, Command: "uptime",
		Hosts: []fleet.HostInfo{h}}
	if runID == "run-rb" {
		run.Command = "runbook demo revision 3"
		run.Runbook = &fleet.RunbookInfo{RunbookID: "rb-1", Name: "demo", Revision: 3, BatchSize: 2, MaxFailPercent: 10,
			Steps: []fleet.RunbookStep{{Index: 0, Name: "install", Kind: "run"}, {Index: 1, Name: "push", Kind: "copy"}}}
		run.Hosts[0].Steps = []fleet.StepInfo{{Index: 0, Status: "done", ExitCode: &exit, StartedAt: &now, EndedAt: &now,
			Duration: 1500 * time.Millisecond, OutputBytes: 6, OutputSHA256: strings.Repeat("c", 64)},
			{Index: 1, Status: "done", FileSHA256: strings.Repeat("d", 64)}}
	}
	return run, nil
}

func (f *fakeStepRuns) HostSteps(_ context.Context, _, _, runID, hostID string) (fleet.HostInfo, error) {
	f.mu.Lock()
	err := f.err
	f.mu.Unlock()
	if err != nil {
		return fleet.HostInfo{}, err
	}
	if runID != "run-rb" || hostID != "h1" {
		return fleet.HostInfo{}, fleet.ErrNotFound
	}
	return fleet.HostInfo{Seq: 0, HostID: "h1", HostName: "web-01", Status: "done",
		Steps: []fleet.StepInfo{{Index: 0, Status: "done", Head: []byte("<b>hi</b>\n")}, {Index: 1, Status: "done"}}}, nil
}

func (f *fakeStepRuns) StepOutput(_ context.Context, _, _, runID, hostID string, step int) (fleet.StepInfo, []byte, error) {
	f.mu.Lock()
	f.step = step
	err := f.err
	f.mu.Unlock()
	if err != nil {
		return fleet.StepInfo{}, nil, err
	}
	if runID != "run-rb" || hostID != "h1" || step < 0 {
		return fleet.StepInfo{}, nil, fleet.ErrNotFound
	}
	return fleet.StepInfo{Index: step}, []byte("<script>step</script>\n"), nil
}

// TestRunStepRoutes: Get carries a runbook run's step names and every host's
// step results without heads, and nothing extra for a Run Command run; the
// host steps route adds the heads; a step's output is a sandboxed text
// attachment; the step in the path is plain decimal 0 to 49, anything else
// reaches the service as -1; refusals map to constant answers.
func TestRunStepRoutes(t *testing.T) {
	t.Parallel()
	fake := &fakeStepRuns{}
	oh := newOrgHarnessWith(t, func(cfg *Config, _ *store.DB, _ *audit.Log, _ *rbac.Service) {
		cfg.Runs = fake
	})
	base := "/api/workspaces/" + oh.a.ID + "/runs/"

	rec := oh.do(t, req{method: "GET", path: base + "run-rb", cookie: oh.ops})
	if rec.Code != http.StatusOK {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	got := decodeInto[map[string]any](t, rec.Body.Bytes())
	rb, _ := got["runbook"].(map[string]any)
	if rb == nil || rb["name"] != "demo" || rb["revision"] != float64(3) || rb["batchSize"] != float64(2) ||
		len(rb["steps"].([]any)) != 2 || rb["steps"].([]any)[1].(map[string]any)["kind"] != "copy" {
		t.Fatalf("runbook %v", got["runbook"])
	}
	steps := got["hosts"].([]any)[0].(map[string]any)["steps"].([]any)
	s0 := steps[0].(map[string]any)
	if len(steps) != 2 || s0["durationMs"] != float64(1500) || s0["outputSha256"] != strings.Repeat("c", 64) ||
		s0["startedAt"] == nil || steps[1].(map[string]any)["fileSha256"] != strings.Repeat("d", 64) {
		t.Fatalf("steps %v", steps)
	}
	if _, ok := s0["head"]; ok {
		t.Fatal("Get carries step heads")
	}

	rec = oh.do(t, req{method: "GET", path: base + "run-cmd", cookie: oh.ops})
	got = decodeInto[map[string]any](t, rec.Body.Bytes())
	if _, ok := got["runbook"]; ok {
		t.Fatalf("a command run has a runbook: %s", rec.Body)
	}
	if _, ok := got["hosts"].([]any)[0].(map[string]any)["steps"]; ok {
		t.Fatalf("a command run has steps: %s", rec.Body)
	}

	rec = oh.do(t, req{method: "GET", path: base + "run-rb/hosts/h1/steps", cookie: oh.ops})
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("host steps: %d %s", rec.Code, rec.Body)
	}
	got = decodeInto[map[string]any](t, rec.Body.Bytes())
	steps = got["steps"].([]any)
	if got["host"].(map[string]any)["hostId"] != "h1" || len(steps) != 2 ||
		steps[0].(map[string]any)["head"] != "<b>hi</b>\n" || steps[1].(map[string]any)["head"] != "" {
		t.Fatalf("host steps %v", got)
	}

	out := oh.do(t, req{method: "GET", path: base + "run-rb/hosts/h1/steps/1/output", cookie: oh.ops, header: sameOrigin()})
	hd := out.Header()
	if out.Code != http.StatusOK || out.Body.String() != "<script>step</script>\n" ||
		hd.Get("Content-Type") != "text/plain; charset=utf-8" || hd.Get("X-Content-Type-Options") != "nosniff" ||
		hd.Get("Cache-Control") != "no-store" || hd.Get("Content-Security-Policy") != "default-src 'none'; sandbox" ||
		!strings.HasPrefix(hd.Get("Content-Disposition"), "attachment;") ||
		!strings.Contains(hd.Get("Content-Disposition"), "step-1") {
		t.Fatalf("step output %d %v %q", out.Code, hd, out.Body)
	}

	for _, c := range []struct {
		step string
		want int
	}{{"0", 0}, {"49", 49}, {"50", -1}, {"07", -1}, {"-1", -1}, {"x", -1}, {"1e1", -1}, {"100", -1}} {
		rec := oh.do(t, req{method: "GET", path: base + "run-rb/hosts/h1/steps/" + c.step + "/output", cookie: oh.ops,
			header: sameOrigin()})
		fake.mu.Lock()
		step := fake.step
		fake.mu.Unlock()
		if step != c.want || (c.want < 0) != (rec.Code == http.StatusNotFound) {
			t.Errorf("step %q: service got %d, answer %d", c.step, step, rec.Code)
		}
	}

	for err, code := range map[error]int{fleet.ErrNotFound: http.StatusNotFound, fleet.ErrInProgress: http.StatusConflict,
		fleet.ErrTampered: http.StatusUnprocessableEntity, fleet.ErrBusy: http.StatusServiceUnavailable,
		rbac.ErrForbidden: http.StatusForbidden} {
		fake.mu.Lock()
		fake.err = err
		fake.mu.Unlock()
		for _, p := range []string{"run-rb/hosts/h1/steps", "run-rb/hosts/h1/steps/0/output"} {
			rec := oh.do(t, req{method: "GET", path: base + p, cookie: oh.ops, header: sameOrigin()})
			if rec.Code != code {
				t.Errorf("%s with %v: %d %s", p, err, rec.Code, rec.Body)
			}
		}
	}
	fake.mu.Lock()
	fake.err = nil
	fake.mu.Unlock()

	// Members only.
	rec = oh.do(t, req{method: "GET", path: base + "run-rb/hosts/h1/steps", cookie: oh.otherTeam})
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden {
		t.Fatalf("other team: %d %s", rec.Code, rec.Body)
	}
}
