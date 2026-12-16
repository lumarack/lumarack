package fleet

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// TestRunbookStepResults: Get names a runbook run's steps and lists every
// host's step results without heads; HostSteps adds the heads; StepOutput
// returns a step's whole output, checked and audited; a copy step has none.
// A Run Command run has no steps and refuses both readers.
func TestRunbookStepResults(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h1, _ := re.mkHost(t, "web-01", "")
	h2, _ := re.mkHost(t, "web-02", "")
	rb := re.demo(t)
	p := re.preview(t, "u-ops", rb, map[string]string{"version": "1.2"}, h1, h2)
	id, err := re.start(t, "u-ops", p.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	if s := re.wait(t, id); s != StatusComplete {
		t.Fatalf("status %s", s)
	}
	ctx := t.Context()

	run, err := re.svc.Get(ctx, "u-ops", re.ws, id)
	if err != nil {
		t.Fatal(err)
	}
	if run.Runbook == nil || run.Runbook.RunbookID != rb.ID || run.Runbook.Name != "demo" ||
		run.Runbook.Revision != rb.Revision || run.Runbook.BatchSize != 2 || len(run.Runbook.Steps) != 3 {
		t.Fatalf("runbook %+v", run.Runbook)
	}
	for k, want := range [][2]string{{"install", "run"}, {"push", "copy"}, {"reload", "run"}} {
		if st := run.Runbook.Steps[k]; st.Index != k || st.Name != want[0] || st.Kind != want[1] {
			t.Fatalf("step %d is %+v", k, st)
		}
	}
	for _, h := range run.Hosts {
		if len(h.Steps) != 3 {
			t.Fatalf("host %s has %d steps", h.HostName, len(h.Steps))
		}
		for k, st := range h.Steps {
			if st.Index != k || st.Status != StepDone || st.Head != nil || st.keySecret != "" || st.headSecret != "" ||
				st.StartedAt == nil || st.EndedAt == nil {
				t.Fatalf("host %s step %d: %+v", h.HostName, k, st)
			}
		}
		if h.Steps[1].FileSHA256 == "" || h.Steps[1].OutputSHA256 != "" || h.Steps[0].OutputSHA256 == "" {
			t.Fatalf("hashes %+v", h.Steps)
		}
	}

	hs, err := re.svc.HostSteps(ctx, "u-ops", re.ws, id, h2)
	if err != nil {
		t.Fatal(err)
	}
	want0 := "out of " + h2 + ": " + p.Steps[0].Command + "\n"
	if hs.HostID != h2 || len(hs.Steps) != 3 || string(hs.Steps[0].Head) != want0 || hs.Steps[1].Head != nil ||
		!strings.Contains(string(hs.Steps[2].Head), "systemctl reload nginx") {
		t.Fatalf("host steps %+v", hs)
	}

	before := len(re.events(t, ActionOutput))
	st, data, err := re.svc.StepOutput(ctx, "u-ops", re.ws, id, h2, 0)
	if err != nil || string(data) != want0 || st.Index != 0 || st.keySecret != "" {
		t.Fatalf("step output %q, %+v, %v", data, st, err)
	}
	evs := re.events(t, ActionOutput)
	if len(evs) != before+1 || evs[len(evs)-1].result != "success" || evs[len(evs)-1].details["step"] != float64(0) ||
		evs[len(evs)-1].details["host"] != h2 || strings.Contains(evs[len(evs)-1].raw, "out of") {
		t.Fatalf("events %+v", evs[before:])
	}
	if _, data, err := re.svc.StepOutput(ctx, "u-ops", re.ws, id, h2, 1); err != nil || len(data) != 0 {
		t.Fatalf("copy step output %q, %v", data, err)
	}
	// The admin reads every run (view_recordings).
	if _, _, err := re.svc.StepOutput(ctx, "u-admin", re.ws, id, h1, 2); err != nil {
		t.Fatal(err)
	}

	// A Run Command run has no steps, and the step readers refuse it.
	cmdRun := re.env.run(t, "u-ops", "uptime", Confirm{}, h1)
	got, err := re.svc.Get(ctx, "u-ops", re.ws, cmdRun)
	if err != nil || got.Runbook != nil || got.Hosts[0].Steps != nil {
		t.Fatalf("command run %+v, %v", got, err)
	}
	if _, err := re.svc.HostSteps(ctx, "u-ops", re.ws, cmdRun, h1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("host steps of a command run: %v", err)
	}
	if _, _, err := re.svc.StepOutput(ctx, "u-ops", re.ws, cmdRun, h1, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("step output of a command run: %v", err)
	}
}

// TestRunbookStepReaders: only the run's own user and view_recordings holders
// read a run's steps; an unknown host or step, or one out of range, is not
// found; every refusal of a step output is audited.
func TestRunbookStepReaders(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h, _ := re.mkHost(t, "web-01", "")
	rb := re.mk(t, twoStepBody("two", 5, 0))
	id := re.runIt(t, "u-ops", rb, nil, Confirm{}, h)
	ctx := t.Context()
	for name, c := range map[string]struct {
		user, ws, run, host string
		step                int
	}{
		"viewer":          {"u-viewer", re.ws, id, h, 0},
		"other operator":  {"u-ops2", re.ws, id, h, 0},
		"other workspace": {"u-other", re.ws2, id, h, 0},
		"unknown run":     {"u-ops", re.ws, "nope", h, 0},
		"unknown host":    {"u-ops", re.ws, id, "nope", 0},
		"step too high":   {"u-ops", re.ws, id, h, 50},
		"negative step":   {"u-ops", re.ws, id, h, -1},
		"no such step":    {"u-ops", re.ws, id, h, 7},
	} {
		if _, _, err := re.svc.StepOutput(ctx, c.user, c.ws, c.run, c.host, c.step); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: step output %v", name, err)
		}
		if c.step == 0 {
			if _, err := re.svc.HostSteps(ctx, c.user, c.ws, c.run, c.host); !errors.Is(err, ErrNotFound) {
				t.Errorf("%s: host steps %v", name, err)
			}
		}
	}
	n := 0
	for _, ev := range re.events(t, ActionOutput) {
		if ev.result == "failure" {
			n++
		}
	}
	if n == 0 {
		t.Fatal("no refusal was audited")
	}
}

// TestRunbookStepTampered: a step's row hash changed, step files swapped (the
// AAD names the step) and a changed spec hash are each refused as tampered.
func TestRunbookStepTampered(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h, _ := re.mkHost(t, "web-01", "")
	rb := re.mk(t, twoStepBody("two", 5, 0))
	id := re.runIt(t, "u-ops", rb, nil, Confirm{}, h)
	ctx := t.Context()
	if _, _, err := re.svc.StepOutput(ctx, "u-ops", re.ws, id, h, 1); err != nil {
		t.Fatal(err)
	}

	a, b := re.svc.stepPath(id, 0, 0), re.svc.stepPath(id, 0, 1)
	da, err := os.ReadFile(a) // #nosec G304 -- the test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	db, err := os.ReadFile(b) // #nosec G304 -- the test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a, db, 0o600); err != nil { // #nosec G703 -- the test's own temporary file
		t.Fatal(err)
	}
	if _, _, err := re.svc.StepOutput(ctx, "u-ops", re.ws, id, h, 0); !errors.Is(err, ErrTampered) {
		t.Fatalf("swapped file: %v", err)
	}
	if err := os.WriteFile(a, da, 0o600); err != nil { // #nosec G703 -- the test's own temporary file
		t.Fatal(err)
	}

	if _, err := re.db.ExecContext(ctx, `UPDATE fleet_runbook_steps SET output_sha256 = ? WHERE run_id = ? AND step = 1`,
		strings.Repeat("0", 64), id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := re.svc.StepOutput(ctx, "u-ops", re.ws, id, h, 1); !errors.Is(err, ErrTampered) {
		t.Fatalf("changed hash: %v", err)
	}

	if _, err := re.db.ExecContext(ctx, `UPDATE fleet_runbook_runs SET spec_sha256 = ? WHERE run_id = ?`,
		strings.Repeat("0", 64), id); err != nil {
		t.Fatal(err)
	}
	if _, err := re.svc.Get(ctx, "u-ops", re.ws, id); !errors.Is(err, ErrTampered) {
		t.Fatalf("changed spec hash: %v", err)
	}
}

// TestRunbookStepInProgress: while a host runs, Get lists the steps that
// started as running and every step's output is refused as in progress; once
// the host finishes they read.
func TestRunbookStepInProgress(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h, _ := re.mkHost(t, "web-01", "")
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	re.run = func(ctx context.Context, _, cmd string, out io.Writer) (int, error) {
		_, _ = io.WriteString(out, "ran "+cmd+"\n")
		if strings.Contains(cmd, "two-b") {
			started <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return 0, nil
	}
	rb := re.mk(t, `name: slow
steps:
  - name: a
    run: echo two-a
  - name: b
    run: echo two-b
`)
	p := re.preview(t, "u-ops", rb, nil, h)
	id, err := re.start(t, "u-ops", p.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(30 * time.Second):
		t.Fatal("step b never started")
	}
	ctx := t.Context()
	run, err := re.svc.Get(ctx, "u-ops", re.ws, id)
	if err != nil || len(run.Hosts[0].Steps) != 2 || run.Hosts[0].Steps[1].Status != "running" {
		t.Fatalf("get %+v, %v", run.Hosts, err)
	}
	if _, _, err := re.svc.StepOutput(ctx, "u-ops", re.ws, id, h, 1); !errors.Is(err, ErrInProgress) {
		t.Fatalf("running step: %v", err)
	}
	if _, _, err := re.svc.StepOutput(ctx, "u-ops", re.ws, id, h, 0); !errors.Is(err, ErrInProgress) {
		t.Fatalf("earlier step of a running host: %v", err)
	}
	close(release)
	re.wait(t, id)
	if _, data, err := re.svc.StepOutput(ctx, "u-ops", re.ws, id, h, 0); err != nil || !strings.Contains(string(data), "two-a") {
		t.Fatalf("finished step: %q, %v", data, err)
	}
}

// TestRunbookStepTamperedMore: a run row relabelled to another revision, a
// step's file deleted with its row blanked, and step heads swapped between
// steps are each refused as tampered; a sealed vault refuses every reader,
// and the step output refusal is audited.
func TestRunbookStepTamperedMore(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h, _ := re.mkHost(t, "web-01", "")
	rb := re.mk(t, twoStepBody("two", 5, 0))
	id := re.runIt(t, "u-ops", rb, nil, Confirm{}, h)
	ctx := t.Context()

	if err := os.Remove(re.svc.stepPath(id, 0, 2)); err != nil {
		t.Fatal(err)
	}
	if _, err := re.db.ExecContext(ctx, `UPDATE fleet_runbook_steps SET output_sha256 = '', output_bytes = 0
		WHERE run_id = ? AND step = 2`, id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := re.svc.StepOutput(ctx, "u-ops", re.ws, id, h, 2); !errors.Is(err, ErrTampered) {
		t.Fatalf("deleted file: %v", err)
	}

	if _, err := re.db.ExecContext(ctx, `UPDATE fleet_runbook_steps SET head_secret =
		(SELECT head_secret FROM fleet_runbook_steps WHERE run_id = ?1 AND step = 1) WHERE run_id = ?1 AND step = 0`,
		id); err != nil {
		t.Fatal(err)
	}
	if _, err := re.svc.HostSteps(ctx, "u-ops", re.ws, id, h); !errors.Is(err, ErrTampered) {
		t.Fatalf("swapped head: %v", err)
	}

	if _, err := re.db.ExecContext(ctx, `UPDATE fleet_runbook_runs SET revision = revision + 1 WHERE run_id = ?`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := re.svc.Get(ctx, "u-ops", re.ws, id); !errors.Is(err, ErrTampered) {
		t.Fatalf("relabelled revision: %v", err)
	}
	if _, err := re.db.ExecContext(ctx, `UPDATE fleet_runbook_runs SET revision = revision - 1 WHERE run_id = ?`, id); err != nil {
		t.Fatal(err)
	}

	re.vlt.Seal()
	if _, err := re.svc.Get(ctx, "u-ops", re.ws, id); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("get while sealed: %v", err)
	}
	if _, _, err := re.svc.StepOutput(ctx, "u-ops", re.ws, id, h, 0); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("step output while sealed: %v", err)
	}
	sealed := false
	for _, ev := range re.events(t, ActionOutput) {
		sealed = sealed || ev.result == "failure" && ev.details["reason"] == "sealed"
	}
	if !sealed {
		t.Fatal("the sealed refusal was not audited")
	}
}
