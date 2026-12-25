package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault/vaulttest"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/runbook"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// rbCall is one step as a fake host received it.
type rbCall struct {
	host, kind, cmd, dest, mode string
	sudo                        bool
	data                        []byte
}

// rbEnv is env with the runbook service and a fake host connection: every
// step is recorded and answered by run and copyFn.
type rbEnv struct {
	*env
	rb *runbook.Service

	mu    sync.Mutex
	calls []rbCall
	// run answers a run step; copyFn a copy step; connectErr a connect.
	run        func(ctx context.Context, host, cmd string, out io.Writer) (int, error)
	copyFn     func(host, dest, mode string, sudo bool, data []byte) error
	connectErr func(host string) error
}

type fakeConn struct {
	e    *rbEnv
	host string
}

func (c *fakeConn) Run(ctx context.Context, command string, _ time.Duration, out io.Writer) (int, error) {
	c.e.mu.Lock()
	c.e.calls = append(c.e.calls, rbCall{host: c.host, kind: "run", cmd: command})
	fn := c.e.run
	c.e.mu.Unlock()
	return fn(ctx, c.host, command, out)
}

func (c *fakeConn) Copy(_ context.Context, dest, mode string, sudo bool, data []byte, _ time.Duration) error {
	c.e.mu.Lock()
	c.e.calls = append(c.e.calls, rbCall{host: c.host, kind: "copy", dest: dest, mode: mode, sudo: sudo,
		data: bytes.Clone(data)})
	fn := c.e.copyFn
	c.e.mu.Unlock()
	return fn(c.host, dest, mode, sudo, data)
}

func (c *fakeConn) Close() {}

func newRB(t *testing.T, tune ...func(*Config)) *rbEnv {
	t.Helper()
	re := &rbEnv{
		run: func(_ context.Context, host, cmd string, out io.Writer) (int, error) {
			_, _ = io.WriteString(out, "out of "+host+": "+cmd+"\n")
			return 0, nil
		},
		copyFn: func(string, string, string, bool, []byte) error { return nil },
	}
	re.env = newEnv(t, func(c *Config) {
		re.rb = runbook.New(c.DB, c.Audit)
		c.Runbooks = re.rb
		c.Folders = org.New(c.DB, c.Audit, c.Authz.(*rbac.Service))
		c.connect = func(_ context.Context, _, _, hostID, _ string) (hostConn, string, error) {
			re.mu.Lock()
			fn := re.connectErr
			re.mu.Unlock()
			if fn != nil {
				if err := fn(hostID); err != nil {
					return nil, "", err
				}
			}
			return &fakeConn{e: re, host: hostID}, "conn-" + hostID, nil
		}
		for _, f := range tune {
			f(c)
		}
	})
	return re
}

func (re *rbEnv) callsOf(host string) []rbCall {
	re.mu.Lock()
	defer re.mu.Unlock()
	var out []rbCall
	for _, c := range re.calls {
		if host == "" || c.host == host {
			out = append(out, c)
		}
	}
	return out
}

func (re *rbEnv) mk(t *testing.T, body string) runbook.Runbook {
	t.Helper()
	rb, err := re.rb.Create(t.Context(), "u-admin", re.ws, body)
	if err != nil {
		t.Fatalf("create runbook: %v", err)
	}
	return rb
}

func (re *rbEnv) preview(t *testing.T, user string, rb runbook.Runbook, params map[string]string, hosts ...string) RunbookPreviewResult {
	t.Helper()
	p, err := re.svc.PreviewRunbook(t.Context(), re.caller(user), re.ws, RunbookPreviewRequest{RunbookID: rb.ID,
		Revision: rb.Revision, Params: params, Targets: &Targets{HostIDs: hosts}})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	return p
}

func (re *rbEnv) start(t *testing.T, user, previewID string, cf Confirm) (string, error) {
	t.Helper()
	return re.svc.StartRunbook(t.Context(), re.caller(user), re.ws, previewID, cf)
}

// runIt previews and starts the runbook and waits for the run to its end and returns the run's ID.
func (re *rbEnv) runIt(t *testing.T, user string, rb runbook.Runbook, params map[string]string, cf Confirm, hosts ...string) string {
	t.Helper()
	p := re.preview(t, user, rb, params, hosts...)
	id, err := re.start(t, user, p.ID, cf)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	re.wait(t, id)
	return id
}

// jsonLen is the length of v as the audit log stores details.
func jsonLen(v any) (int, error) {
	b, err := json.Marshal(v)
	return len(b), err
}

type stepRow struct {
	host                         int
	step                         int
	status, reason, outSHA, file string
	exit                         *int
	bytes                        int64
}

func (re *rbEnv) steps(t *testing.T, runID string) []stepRow {
	t.Helper()
	rows, err := re.db.QueryContext(t.Context(), `SELECT host_seq, step, status, reason, exit_code, output_sha256,
		file_sha256, output_bytes FROM fleet_runbook_steps WHERE run_id = ? ORDER BY host_seq, step`, runID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []stepRow
	for rows.Next() {
		var r stepRow
		if err := rows.Scan(&r.host, &r.step, &r.status, &r.reason, &r.exit, &r.outSHA, &r.file, &r.bytes); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func (re *rbEnv) hostRows(t *testing.T, runID string) map[int][2]string {
	t.Helper()
	rows, err := re.db.QueryContext(t.Context(), `SELECT seq, status, reason FROM fleet_run_hosts WHERE run_id = ?`, runID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[int][2]string{}
	for rows.Next() {
		var seq int
		var st, rs string
		if err := rows.Scan(&seq, &st, &rs); err != nil {
			t.Fatal(err)
		}
		out[seq] = [2]string{st, rs}
	}
	return out
}

const demoBody = `name: demo
params:
  - name: version
strategy: { batch_size: 2 }
steps:
  - name: install
    run: apt-get install -y nginx={{version}}
    sudo: true
  - name: push
    copy: { file: nginx.conf, dest: /etc/nginx/nginx.conf, mode: "0644" }
    sudo: true
  - name: reload
    run: systemctl reload nginx
`

// demo creates the demo runbook with its file attached.
func (re *rbEnv) demo(t *testing.T) runbook.Runbook {
	t.Helper()
	rb := re.mk(t, demoBody)
	rb, err := re.rb.PutFile(t.Context(), "u-admin", re.ws, rb.ID, rb.Revision, "nginx.conf", []byte("worker_processes 2;\n"))
	if err != nil {
		t.Fatal(err)
	}
	return rb
}

// TestRunbookPreviewIsWhatRuns: the steps a preview shows, wrapper and
// quoting included, are byte for byte what each host receives, in order, and
// a copy sends the attached file's bytes; the events carry hashes, never the
// parameter values or the text.
func TestRunbookPreviewIsWhatRuns(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h1, _ := re.mkHost(t, "web-01", "")
	h2, _ := re.mkHost(t, "web-02", "")
	rb := re.demo(t)
	hostile := "1.0'; touch /tmp/pwned; echo '"
	p := re.preview(t, "u-ops", rb, map[string]string{"version": hostile}, h1, h2)
	if len(p.Steps) != 3 || p.Steps[0].Kind != "run" || p.Steps[1].Kind != "copy" || p.Steps[1].File != "nginx.conf" ||
		p.Steps[1].Dest != "/etc/nginx/nginx.conf" || p.Steps[1].Mode != "0644" || !p.Steps[1].Sudo {
		t.Fatalf("steps %+v", p.Steps)
	}
	if !strings.HasPrefix(p.Steps[0].Command, "sudo -n -- sh -c '") || !strings.Contains(p.Steps[0].Command, `nginx='\''1.0`) {
		t.Fatalf("step 0 is %q", p.Steps[0].Command)
	}
	if p.Revision != rb.Revision || p.ManifestSHA256 != rb.ManifestSHA256 || len(p.Batches) != 1 || len(p.Batches[0]) != 2 {
		t.Fatalf("preview %+v", p)
	}
	id, err := re.start(t, "u-ops", p.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	if s := re.wait(t, id); s != StatusComplete {
		t.Fatalf("status %s", s)
	}
	for _, h := range []string{h1, h2} {
		calls := re.callsOf(h)
		if len(calls) != 3 || calls[0].cmd != p.Steps[0].Command || calls[2].cmd != p.Steps[2].Command ||
			calls[1].kind != "copy" || calls[1].dest != "/etc/nginx/nginx.conf" || calls[1].mode != "0644" ||
			!calls[1].sudo || string(calls[1].data) != "worker_processes 2;\n" {
			t.Fatalf("host %s received %+v", h, calls)
		}
	}
	// Events: hashes only.
	for _, action := range []string{ActionRun, ActionRunHost} {
		for _, ev := range re.events(t, action) {
			if strings.Contains(ev.raw, "touch") || strings.Contains(ev.raw, "pwned") || strings.Contains(ev.raw, "apt-get") ||
				strings.Contains(ev.raw, "worker_processes") {
				t.Fatalf("an event holds text: %s", ev.raw)
			}
		}
	}
	starts := re.events(t, ActionRun)
	var start map[string]any
	for _, ev := range starts {
		if ev.details["phase"] == "start" {
			start = ev.details
		}
	}
	if start["kind"] != "runbook" || start["runbook"] != rb.ID || start["runbook_revision"] != float64(rb.Revision) ||
		start["manifest_sha256"] != rb.ManifestSHA256 || start["params_sha256"] == nil || start["batch_size"] != float64(2) ||
		start["max_fail_percent"] != float64(0) || start["target_count"] != float64(2) {
		t.Fatalf("start event %v", start)
	}
	// Both steps of the host, per host: a row each, the copy's file hash set.
	rows := re.steps(t, id)
	if len(rows) != 6 {
		t.Fatalf("%d step rows", len(rows))
	}
	for _, r := range rows {
		if r.status != StepDone || (r.step == 1) != (r.file != "") {
			t.Fatalf("row %+v", r)
		}
	}
	hostEvs := re.events(t, ActionRunHost)
	if len(hostEvs) != 2 {
		t.Fatalf("%d host events", len(hostEvs))
	}
	steps, _ := hostEvs[0].details["steps"].([]any)
	if len(steps) != 3 || fmt.Sprint(steps[1].([]any)[1]) != "ok" {
		t.Fatalf("host event steps %v", steps)
	}
	// The run's secrets: the description reads back through Get, the spec
	// is a vault secret that holds the parameter.
	run, err := re.svc.Get(t.Context(), "u-ops", re.ws, id)
	if err != nil || run.Command != "runbook demo revision "+fmt.Sprint(rb.Revision) {
		t.Fatalf("get: %+v, %v", run.Command, err)
	}
	var specID string
	if err := re.db.QueryRowContext(t.Context(), `SELECT spec_secret FROM fleet_runbook_runs WHERE run_id = ?`, id).Scan(&specID); err != nil {
		t.Fatal(err)
	}
	spec, err := re.vlt.BoundSecret(t.Context(), re.db.DB, specID, runbookBinding(re.ws, id))
	if err != nil || !strings.Contains(string(spec), "touch") {
		t.Fatalf("spec secret: %v", err)
	}
	if _, err := re.vlt.BoundSecret(t.Context(), re.db.DB, specID, runbookBinding(re.ws2, id)); err == nil {
		t.Fatal("the spec opens under another workspace's binding")
	}
}

// TestRunbookChanged: an edit, a new file or a deletion between the preview
// and the start is refused as runbook_changed, and the preview is used up.
func TestRunbookChanged(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h, _ := re.mkHost(t, "web-01", "")
	ctx := t.Context()
	params := map[string]string{"version": "1.0"}
	edits := map[string]func(rb runbook.Runbook) error{
		"body": func(rb runbook.Runbook) error {
			_, err := re.rb.Update(ctx, "u-admin", re.ws, rb.ID, rb.Revision, strings.Replace(demoBody, "reload nginx", "restart nginx", 1))
			return err
		},
		"file": func(rb runbook.Runbook) error {
			_, err := re.rb.PutFile(ctx, "u-admin", re.ws, rb.ID, rb.Revision, "nginx.conf", []byte("evil\n"))
			return err
		},
		"delete": func(rb runbook.Runbook) error { return re.rb.Delete(ctx, "u-admin", re.ws, rb.ID) },
	}
	for name, edit := range edits {
		rb := re.mk(t, strings.Replace(demoBody, "name: demo", "name: demo-"+name, 1))
		rb, err := re.rb.PutFile(ctx, "u-admin", re.ws, rb.ID, rb.Revision, "nginx.conf", []byte("ok\n"))
		if err != nil {
			t.Fatal(err)
		}
		p := re.preview(t, "u-ops", rb, params, h)
		if err := edit(rb); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		before := len(re.callsOf(""))
		if _, err := re.start(t, "u-ops", p.ID, Confirm{}); !errors.Is(err, ErrRunbookChanged) {
			t.Fatalf("%s: start: %v", name, err)
		}
		if _, err := re.start(t, "u-ops", p.ID, Confirm{}); !errors.Is(err, ErrPreviewNotFound) {
			t.Fatalf("%s: a refused preview was used twice: %v", name, err)
		}
		if len(re.callsOf("")) != before {
			t.Fatalf("%s: a host was reached", name)
		}
	}
	// The refusal gate writes one event a minute per reason, with the count held back.
	if re.refusals(t, "runbook_changed") < 1 {
		t.Fatal("runbook_changed refusal not audited")
	}
	// A preview of a revision that is no longer the current one.
	rb := re.demo2(t)
	if _, err := re.svc.PreviewRunbook(ctx, re.caller("u-ops"), re.ws, RunbookPreviewRequest{RunbookID: rb.ID,
		Revision: rb.Revision - 1, Params: params, Targets: &Targets{HostIDs: []string{h}}}); !errors.Is(err, ErrRunbookChanged) {
		t.Fatalf("old revision: %v", err)
	}
}

// demo2 is a second runbook with a file, then updated once.
func (re *rbEnv) demo2(t *testing.T) runbook.Runbook {
	t.Helper()
	rb := re.mk(t, strings.Replace(demoBody, "name: demo", "name: demo-two", 1))
	rb, err := re.rb.PutFile(t.Context(), "u-admin", re.ws, rb.ID, rb.Revision, "nginx.conf", []byte("ok\n"))
	if err != nil {
		t.Fatal(err)
	}
	return rb
}

// TestRunbookMissingFiles: a runbook whose copy step names a file that is not
// attached cannot be previewed (T10.2a review).
func TestRunbookMissingFiles(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h, _ := re.mkHost(t, "web-01", "")
	rb := re.mk(t, demoBody)
	if len(rb.Missing) != 1 {
		t.Fatalf("missing %v", rb.Missing)
	}
	_, err := re.svc.PreviewRunbook(t.Context(), re.caller("u-ops"), re.ws, RunbookPreviewRequest{RunbookID: rb.ID,
		Revision: rb.Revision, Params: map[string]string{"version": "1"}, Targets: &Targets{HostIDs: []string{h}}})
	if !errors.Is(err, ErrRunbookFiles) {
		t.Fatalf("preview: %v", err)
	}
	if re.refusals(t, "files_missing") != 1 {
		t.Fatal("refusal not audited")
	}
}

const twoStep = `name: %s
strategy: { batch_size: %d, max_fail_percent: %d }
steps:
  - name: first
    run: echo one
  - name: second
    run: echo two
  - name: third
    run: echo three
`

func twoStepBody(name string, batch, pct int) string { return fmt.Sprintf(twoStep, name, batch, pct) }

// TestRunbookThreshold: hosts run in batches in the previewed order; above
// max_fail_percent over the hosts finished the remaining batches are skipped
// and the run ends stopped_threshold at the failing batch; at the threshold
// it goes on.
func TestRunbookThreshold(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		pct          int
		fail         []int // hosts (by index) whose second step fails
		wantStopped  bool
		wantBatch    int
		wantReached  int // hosts that ran
		wantFailed   int
		wantSkipRest int
	}{
		{"zero stops after the first failed batch", 0, []int{2}, true, 2, 4, 1, 2},
		{"at the threshold it goes on", 50, []int{1}, false, 0, 6, 1, 0},
		{"above the threshold it stops", 30, []int{0, 1}, true, 1, 2, 2, 4},
		{"no failure", 0, nil, false, 0, 6, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			re := newRB(t)
			var hosts []string
			for i := 0; i < 6; i++ {
				h, _ := re.mkHost(t, fmt.Sprintf("web-%02d", i), "")
				hosts = append(hosts, h)
			}
			failing := map[string]bool{}
			for _, i := range tc.fail {
				failing[hosts[i]] = true
			}
			re.run = func(_ context.Context, host, cmd string, _ io.Writer) (int, error) {
				if failing[host] && cmd == "echo two" {
					return 7, nil
				}
				return 0, nil
			}
			rb := re.mk(t, twoStepBody("thr", 2, tc.pct))
			p := re.preview(t, "u-ops", rb, nil, hosts...)
			if len(p.Batches) != 3 || !slices.Equal(p.Batches[0], []string{hosts[0], hosts[1]}) {
				t.Fatalf("batches %v", p.Batches)
			}
			id, err := re.start(t, "u-ops", p.ID, Confirm{})
			if err != nil {
				t.Fatal(err)
			}
			status := re.wait(t, id)
			reached := 0
			for _, h := range hosts {
				if len(re.callsOf(h)) > 0 {
					reached++
				}
			}
			rows := re.hostRows(t, id)
			failed, skipped := 0, 0
			for _, r := range rows {
				if r[0] == HostFailed {
					failed++
				}
				if r[0] == StatusCancelled && r[1] == "stopped_threshold" {
					skipped++
				}
			}
			if status != StatusComplete || reached != tc.wantReached || failed != tc.wantFailed || skipped != tc.wantSkipRest {
				t.Fatalf("status %s, reached %d, failed %d, skipped %d: %v", status, reached, failed, skipped, rows)
			}
			var stopped int
			var batch *int
			if err := re.db.QueryRowContext(t.Context(), `SELECT stopped_threshold, failing_batch FROM fleet_runbook_runs
				WHERE run_id = ?`, id).Scan(&stopped, &batch); err != nil {
				t.Fatal(err)
			}
			if (stopped == 1) != tc.wantStopped || (tc.wantStopped && (batch == nil || *batch != tc.wantBatch)) {
				t.Fatalf("stopped %d batch %v", stopped, batch)
			}
			var end map[string]any
			for _, ev := range re.events(t, ActionRun) {
				if ev.details["phase"] == "end" {
					end = ev.details
				}
			}
			wantStatus := "complete"
			if tc.wantStopped {
				wantStatus = "stopped_threshold"
			}
			if end["status"] != wantStatus || (tc.wantStopped && end["failing_batch"] != float64(tc.wantBatch)) {
				t.Fatalf("end event %v", end)
			}
		})
	}
}

// TestRunbookStepFailureSkipsTheRest: the first failing step ends the host,
// the later steps are skipped, and the other hosts are not affected.
func TestRunbookStepFailureSkipsTheRest(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h1, _ := re.mkHost(t, "web-01", "")
	h2, _ := re.mkHost(t, "web-02", "")
	re.run = func(_ context.Context, host, cmd string, out io.Writer) (int, error) {
		_, _ = io.WriteString(out, "line from "+cmd+"\n")
		if host == h1 && cmd == "echo two" {
			return 3, nil
		}
		return 0, nil
	}
	rb := re.mk(t, twoStepBody("fail", 5, 100))
	id := re.runIt(t, "u-ops", rb, nil, Confirm{}, h1, h2)
	if n := len(re.callsOf(h1)); n != 2 {
		t.Fatalf("host 1 ran %d steps", n)
	}
	if n := len(re.callsOf(h2)); n != 3 {
		t.Fatalf("host 2 ran %d steps", n)
	}
	rows := re.steps(t, id)
	var got []string
	for _, r := range rows {
		got = append(got, fmt.Sprintf("%d/%d:%s", r.host, r.step, r.status))
	}
	want := []string{"0/0:done", "0/1:failed", "0/2:skipped", "1/0:done", "1/1:done", "1/2:done"}
	if !slices.Equal(got, want) {
		t.Fatalf("steps %v, want %v", got, want)
	}
	if rows[1].exit == nil || *rows[1].exit != 3 || rows[1].reason != "exit_code" || rows[2].reason != "previous_step_failed" {
		t.Fatalf("rows %+v", rows[:3])
	}
	hr := re.hostRows(t, id)
	if hr[0] != [2]string{HostFailed, "step_failed"} || hr[1][0] != HostDone {
		t.Fatalf("hosts %v", hr)
	}
	// The hosts run side by side, so their events come in either order.
	var ev *event
	evs := re.events(t, ActionRunHost)
	for i := range evs {
		if evs[i].details["host"] == h1 {
			ev = &evs[i]
		}
	}
	if ev == nil {
		t.Fatalf("no event for host 1: %v", evs)
	}
	steps := ev.details["steps"].([]any)
	if ev.result != "failure" || len(steps) != 3 ||
		steps[1].([]any)[1] != "exit" || steps[1].([]any)[2] != float64(3) || steps[2].([]any)[1] != "skipped" {
		t.Fatalf("host event %v", ev.details)
	}
}

// TestRunbookSudoPasswordFailsFast: a step whose sudo asks for a password
// (sudo -n exits 1 at once) fails the host without waiting.
func TestRunbookSudoPasswordFailsFast(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h, _ := re.mkHost(t, "web-01", "")
	re.run = func(_ context.Context, _, cmd string, out io.Writer) (int, error) {
		if strings.HasPrefix(cmd, "sudo -n -- sh -c ") {
			_, _ = io.WriteString(out, "sudo: a password is required\n")
			return 1, nil
		}
		return 0, nil
	}
	rb := re.mk(t, "name: sd\nsteps:\n  - name: a\n    run: id\n    sudo: true\n  - name: b\n    run: id\n")
	start := time.Now()
	id := re.runIt(t, "u-ops", rb, nil, Confirm{}, h)
	if time.Since(start) > 10*time.Second || len(re.callsOf(h)) != 1 {
		t.Fatalf("took %v, %d calls", time.Since(start), len(re.callsOf(h)))
	}
	if re.hostRows(t, id)[0][0] != HostFailed {
		t.Fatalf("hosts %v", re.hostRows(t, id))
	}
}

// TestRunbookCopyFailures: a refused copy fails the host with a constant
// reason, whatever the device said.
func TestRunbookCopyFailures(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h, _ := re.mkHost(t, "web-01", "")
	re.copyFn = func(string, string, string, bool, []byte) error {
		return fmt.Errorf("device said: secret-text: %w", sshx.ErrCopyFailed)
	}
	rb := re.demo(t)
	id := re.runIt(t, "u-ops", rb, map[string]string{"version": "1"}, Confirm{}, h)
	rows := re.steps(t, id)
	if len(rows) != 3 || rows[1].status != StepFailed || rows[1].reason != "copy_failed" || rows[2].status != StepSkipped {
		t.Fatalf("rows %+v", rows)
	}
	for _, ev := range re.events(t, ActionRunHost) {
		if strings.Contains(ev.raw, "secret-text") {
			t.Fatalf("device text in an event: %s", ev.raw)
		}
	}
	if strings.Contains(re.logs.String(), "secret-text") {
		t.Fatal("device text in the log")
	}
}

// TestRunbookRevokedMidStep: a lost grant while a step runs closes it and
// ends the run as revoked, with the later steps skipped (T14, G9).
func TestRunbookRevokedMidStep(t *testing.T) {
	t.Parallel()
	re := newRB(t, func(c *Config) { c.RecheckInterval = 20 * time.Millisecond })
	h, _ := re.mkHost(t, "web-01", "")
	running := make(chan struct{}, 1)
	re.run = func(ctx context.Context, _, cmd string, _ io.Writer) (int, error) {
		if cmd == "echo two" {
			running <- struct{}{}
			<-ctx.Done()
			return 0, sshx.ErrExecTimeout
		}
		return 0, nil
	}
	rb := re.mk(t, twoStepBody("rev", 5, 0))
	p := re.preview(t, "u-ops", rb, nil, h)
	id, err := re.start(t, "u-ops", p.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	<-running
	no := false
	if err := re.authz.SetMembershipFleet(t.Context(), "u-root", "u-ops", re.ws, rbac.RoleOperator, &no); err != nil {
		t.Fatal(err)
	}
	if s := re.wait(t, id); s != StatusRevoked {
		t.Fatalf("status %s", s)
	}
	rows := re.steps(t, id)
	if len(rows) != 3 || rows[0].status != StepDone || rows[1].status != StatusRevoked || rows[2].status != StepSkipped {
		t.Fatalf("rows %+v", rows)
	}
	if hr := re.hostRows(t, id)[0]; hr[0] != StatusRevoked {
		t.Fatalf("host %v", hr)
	}
}

// TestRunbookSealedMidRun: a vault sealed between steps ends the host and the
// run as revoked and skips the steps left (G9).
func TestRunbookSealedMidRun(t *testing.T) {
	t.Parallel()
	re := newRB(t, func(*Config) {})
	h, _ := re.mkHost(t, "web-01", "")
	re.run = func(_ context.Context, _, cmd string, _ io.Writer) (int, error) {
		if cmd == "echo one" {
			re.vlt.Seal()
		}
		return 0, nil
	}
	rb := re.mk(t, twoStepBody("seal", 5, 0))
	id := re.runIt(t, "u-ops", rb, nil, Confirm{}, h)
	rows := re.steps(t, id)
	if len(rows) != 3 || rows[0].status != StepDone || rows[1].status == StepDone || rows[2].status != StepSkipped {
		t.Fatalf("rows %+v", rows)
	}
	if hr := re.hostRows(t, id)[0]; hr[0] != StatusRevoked {
		t.Fatalf("host %v", hr)
	}
	// A runbook row cannot name another workspace than its run.
	if _, err := re.db.ExecContext(t.Context(), `UPDATE fleet_runbook_runs SET workspace_id = ? WHERE run_id = ?`, re.ws2, id); err == nil {
		t.Fatal("a mismatched workspace was accepted")
	}
}

// TestRunbookRunTimeout: the run's own time bound ends it, hosts and steps as
// cancelled with the reason run_timeout.
func TestRunbookRunTimeout(t *testing.T) {
	t.Parallel()
	re := newRB(t, func(c *Config) { c.runTimeout = 100 * time.Millisecond })
	h1, _ := re.mkHost(t, "web-01", "")
	h2, _ := re.mkHost(t, "web-02", "")
	re.run = func(ctx context.Context, _, _ string, _ io.Writer) (int, error) {
		<-ctx.Done()
		return 0, sshx.ErrExecTimeout
	}
	rb := re.mk(t, twoStepBody("slow", 1, 100))
	id := re.runIt(t, "u-ops", rb, nil, Confirm{}, h1, h2)
	var status string
	_ = re.db.QueryRowContext(t.Context(), `SELECT status FROM fleet_runs WHERE id = ?`, id).Scan(&status)
	hr := re.hostRows(t, id)
	if status != StatusCancelled || hr[0] != [2]string{StatusCancelled, "run_timeout"} || hr[1] != [2]string{StatusCancelled, "run_timeout"} {
		t.Fatalf("status %s, hosts %v", status, hr)
	}
	var end map[string]any
	for _, ev := range re.events(t, ActionRun) {
		if ev.details["phase"] == "end" {
			end = ev.details
		}
	}
	if end["reason"] != "run_timeout" {
		t.Fatalf("end %v", end)
	}
}

// TestRunbookConfirmations: prod needs the typed confirmation, a destructive
// step (a command or a copy into sudoers) the second one, exactly as for Run
// Command.
func TestRunbookConfirmations(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	prod, _ := re.mkHost(t, "web-01", "prod")
	lab, _ := re.mkHost(t, "web-02", "lab")
	ok := re.mk(t, twoStepBody("plain", 5, 0))
	p := re.preview(t, "u-ops", ok, nil, lab, prod)
	if !p.Prod || p.Destructive {
		t.Fatalf("flags prod=%v destructive=%v", p.Prod, p.Destructive)
	}
	if _, err := re.start(t, "u-ops", p.ID, Confirm{}); !errors.Is(err, ErrConfirmProd) {
		t.Fatalf("no confirmation: %v", err)
	}
	p = re.preview(t, "u-ops", ok, nil, lab, prod)
	if _, err := re.start(t, "u-ops", p.ID, Confirm{Environment: "PROD"}); !errors.Is(err, ErrConfirmProd) {
		t.Fatalf("wrong confirmation: %v", err)
	}
	p = re.preview(t, "u-ops", ok, nil, lab, prod)
	id, err := re.start(t, "u-ops", p.ID, Confirm{Environment: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	re.wait(t, id)
	for name, body := range map[string]string{
		"rm":      "name: d1\nsteps:\n  - name: a\n    run: rm -rf /var/lib/app\n",
		"sudoers": "name: d2\nsteps:\n  - name: a\n    copy: { file: s, dest: /etc/sudoers.d/ops, mode: \"0440\" }\n",
		"sshdir":  "name: d4\nsteps:\n  - name: a\n    copy: { file: s, dest: /root/.ssh, mode: \"0600\" }\n",
		"sshd":    "name: d5\nsteps:\n  - name: a\n    copy: { file: s, dest: /etc/ssh/sshd_config, mode: \"0644\" }\n",
		"keys":    "name: d3\nsteps:\n  - name: a\n    copy: { file: s, dest: /home/ops/.ssh/authorized_keys, mode: \"0600\" }\n",
	} {
		rb := re.mk(t, body)
		if strings.Contains(body, "copy") {
			var err error
			if rb, err = re.rb.PutFile(t.Context(), "u-admin", re.ws, rb.ID, rb.Revision, "s", []byte("x\n")); err != nil {
				t.Fatal(err)
			}
		}
		p := re.preview(t, "u-ops", rb, nil, lab)
		if !p.Destructive || !p.Steps[0].Destructive {
			t.Fatalf("%s: not flagged destructive", name)
		}
		if _, err := re.start(t, "u-ops", p.ID, Confirm{}); !errors.Is(err, ErrConfirmDestruct) {
			t.Fatalf("%s: %v", name, err)
		}
		p = re.preview(t, "u-ops", rb, nil, lab)
		id, err := re.start(t, "u-ops", p.ID, Confirm{Destructive: true})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		re.wait(t, id)
	}
}

// TestRunbookBecameProd: a host that turned prod after a run that was not
// confirmed for prod started fails before its next step.
func TestRunbookBecameProd(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h1, _ := re.mkHost(t, "web-01", "")
	re.run = func(ctx context.Context, _, cmd string, _ io.Writer) (int, error) {
		if cmd == "echo one" {
			prod := "prod"
			if err := re.inv.SetHostSettings(ctx, "u-admin", re.ws, h1, org.Settings{Environment: &prod,
				SSHCredentialProfile: &re.profile}); err != nil {
				t.Error(err)
			}
		}
		return 0, nil
	}
	rb := re.mk(t, twoStepBody("prodturn", 5, 0))
	id := re.runIt(t, "u-ops", rb, nil, Confirm{}, h1)
	if n := len(re.callsOf(h1)); n != 1 {
		t.Fatalf("%d steps ran after the host turned prod", n)
	}
	if hr := re.hostRows(t, id)[0]; hr != [2]string{HostFailed, "environment_changed"} {
		t.Fatalf("host %v", hr)
	}
}

// TestRunbookPermissionsAndKinds: only run_fleet previews, the workspace
// bounds the runbook, and a command preview is not a runbook's.
func TestRunbookPermissionsAndKinds(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h, _ := re.mkHost(t, "web-01", "")
	rb := re.mk(t, twoStepBody("perm", 5, 0))
	ctx := t.Context()
	req := RunbookPreviewRequest{RunbookID: rb.ID, Revision: rb.Revision, Targets: &Targets{HostIDs: []string{h}}}
	for _, user := range []string{"u-ops2", "u-viewer", "u-other"} {
		if _, err := re.svc.PreviewRunbook(ctx, re.caller(user), re.ws, req); !errors.Is(err, rbac.ErrForbidden) &&
			!errors.Is(err, rbac.ErrNotMember) {
			t.Errorf("%s: %v", user, err)
		}
	}
	// Another workspace's runbook ID does not exist here.
	if _, err := re.svc.PreviewRunbook(ctx, re.caller("u-other"), re.ws2, req); !errors.Is(err, runbook.ErrNotFound) {
		t.Errorf("another workspace's runbook: %v", err)
	}
	for _, bad := range []string{"", "../x", strings.Repeat("a", 65), missingHost} {
		r := req
		r.RunbookID = bad
		if _, err := re.svc.PreviewRunbook(ctx, re.caller("u-ops"), re.ws, r); !errors.Is(err, runbook.ErrNotFound) {
			t.Errorf("id %q: %v", bad, err)
		}
	}
	// No runbook service configured.
	e2 := newEnv(t)
	if _, err := e2.svc.PreviewRunbook(ctx, e2.caller("u-ops"), e2.ws, req); !errors.Is(err, ErrRunbooksOff) {
		t.Errorf("no service: %v", err)
	}
	// Kinds.
	cmd := re.preview(t, "u-ops", rb, nil, h)
	if _, err := re.svc.Start(ctx, re.caller("u-ops"), re.ws, cmd.ID, Confirm{}); !errors.Is(err, ErrPreviewNotFound) {
		t.Errorf("a runbook preview started as a command: %v", err)
	}
	cp := re.env.preview(t, "u-ops", "uptime", h)
	if _, err := re.svc.StartRunbook(ctx, re.caller("u-ops"), re.ws, cp.ID, Confirm{}); !errors.Is(err, ErrPreviewNotFound) {
		t.Errorf("a command preview started as a runbook: %v", err)
	}
	// Another user, another session, another workspace.
	p := re.preview(t, "u-ops", rb, nil, h)
	if _, err := re.start(t, "u-admin", p.ID, Confirm{}); !errors.Is(err, ErrPreviewNotFound) {
		t.Errorf("another user: %v", err)
	}
	if n := len(re.callsOf("")); n != 0 {
		t.Errorf("%d steps ran", n)
	}
}

// TestRunbookParamsRefused: values that fail their rules never reach a host.
func TestRunbookParamsRefused(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h, _ := re.mkHost(t, "web-01", "")
	rb := re.mk(t, "name: pp\nparams:\n  - name: v\nsteps:\n  - name: a\n    run: echo {{v}}\n")
	for name, params := range map[string]map[string]string{"missing": nil, "unknown": {"v": "1", "w": "2"},
		"newline": {"v": "a\nb"}, "backslash": {"v": `a\b`}, "dash": {"v": "-rf"}, "long": {"v": strings.Repeat("a", 257)}} {
		_, err := re.svc.PreviewRunbook(t.Context(), re.caller("u-ops"), re.ws, RunbookPreviewRequest{RunbookID: rb.ID,
			Revision: rb.Revision, Params: params, Targets: &Targets{HostIDs: []string{h}}})
		if !errors.Is(err, runbook.ErrParam) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if re.refusals(t, "invalid_params") < 1 {
		t.Error("invalid_params refusal not audited")
	}
}

// TestRunbookDefaultTargets: the runbook's targets block selects the hosts, a
// hidden or unknown folder selects nothing, and a scoped member's runs reach
// only the hosts they may run on (T10.1, review M1).
func TestRunbookDefaultTargets(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	fx := re.scopedFixture(t)
	other := re.mkHostTagged(t)
	_ = other
	ctx := t.Context()
	run := func(user string, rb runbook.Runbook) (RunbookPreviewResult, error) {
		return re.svc.PreviewRunbook(ctx, re.caller(user), re.ws, RunbookPreviewRequest{RunbookID: rb.ID, Revision: rb.Revision})
	}
	mk := func(name, targets string) runbook.Runbook {
		return re.mk(t, "name: "+name+"\n"+targets+"steps:\n  - name: a\n    run: uptime\n")
	}
	byFolder := mk("fa", "targets:\n  folder: FA\n")
	p, err := run("u-ops", byFolder)
	if err != nil || len(p.Hosts) != 1 || p.Hosts[0].HostID != fx.a {
		t.Fatalf("folder FA: %+v, %v", p.Hosts, err)
	}
	// The scoped member runs on FA; FB is hidden: it resolves to nothing.
	if p, err := run(fx.user, byFolder); err != nil || len(p.Hosts) != 1 {
		t.Fatalf("scoped FA: %+v, %v", p.Hosts, err)
	}
	hidden := mk("fb", "targets:\n  folder: FB\n")
	if p, err := run("u-ops", hidden); err != nil || len(p.Hosts) != 1 || p.Hosts[0].HostID != fx.b {
		t.Fatalf("workspace operator FB: %+v, %v", p.Hosts, err)
	}
	_, errHidden := run(fx.user, hidden)
	_, errMissing := run(fx.user, mk("nofolder", "targets:\n  folder: Nowhere\n"))
	if !errors.Is(errHidden, ErrNoRunnableHosts) || !errors.Is(errMissing, ErrNoRunnableHosts) {
		t.Fatalf("hidden: %v, missing: %v", errHidden, errMissing)
	}
	byTag := mk("bytag", "targets:\n  tags: [role:web]\n  environment: [lab]\n")
	if _, err := run("u-ops", byTag); !errors.Is(err, ErrNoRunnableHosts) {
		t.Fatalf("tag without hosts: %v", err)
	}
	if _, err := run("u-ops", mk("notargets", "")); !errors.Is(err, ErrInvalidTargets) {
		t.Fatalf("no targets at all: %v", err)
	}
}

// mkHostTagged adds a host outside every folder.
func (re *rbEnv) mkHostTagged(t *testing.T) string {
	t.Helper()
	h, _ := re.mkHost(t, "loose", "lab")
	return h
}

// TestRunbookHostOrder: hosts run in folder path order, then name, whatever
// order the targets were given in.
func TestRunbookHostOrder(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	fa, fb := re.folder(t, "Alpha"), re.folder(t, "Beta")
	b2 := re.hostIn(t, fb, "b-2")
	a2 := re.hostIn(t, fa, "a-2")
	a1 := re.hostIn(t, fa, "a-1")
	loose, _ := re.mkHost(t, "zz-loose", "")
	rb := re.mk(t, twoStepBody("order", 2, 0))
	p := re.preview(t, "u-ops", rb, nil, b2, loose, a2, a1)
	var got []string
	for _, h := range p.Hosts {
		got = append(got, h.HostID)
	}
	if want := []string{loose, a1, a2, b2}; !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
	if len(p.Batches) != 2 || !slices.Equal(p.Batches[1], []string{a2, b2}) {
		t.Fatalf("batches %v", p.Batches)
	}
}

// TestRunbookStepOutputEncrypted: each step's output is its own file under
// its own key; no two share a key; nothing readable is on disk; and the
// per-host bound holds across steps.
func TestRunbookStepOutputEncrypted(t *testing.T) {
	t.Parallel()
	re := newRB(t, func(c *Config) { c.MaxHostOutput = 100 })
	h, _ := re.mkHost(t, "web-01", "")
	re.run = func(_ context.Context, _, cmd string, out io.Writer) (int, error) {
		_, _ = io.WriteString(out, "PLAINTEXT-MARKER "+strings.Repeat("x", 60)+" "+cmd+"\n")
		return 0, nil
	}
	rb := re.mk(t, twoStepBody("enc", 5, 0))
	id := re.runIt(t, "u-ops", rb, nil, Confirm{}, h)
	entries, err := os.ReadDir(re.svc.runDir(id))
	if err != nil || len(entries) != 3 {
		t.Fatalf("%d output files, %v", len(entries), err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(re.svc.runDir(id), e.Name()))
		if err != nil || bytes.Contains(b, []byte("PLAINTEXT")) {
			t.Fatalf("%s: plaintext on disk (%v)", e.Name(), err)
		}
	}
	rows, err := re.db.QueryContext(t.Context(), `SELECT key_secret FROM fleet_runbook_steps WHERE run_id = ?`, id)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for rows.Next() {
		var k *string
		if err := rows.Scan(&k); err != nil || k == nil {
			t.Fatalf("a step without a key: %v", err)
		}
		keys[*k] = true
	}
	_ = rows.Close()
	if len(keys) != 3 {
		t.Fatalf("%d distinct keys for 3 steps", len(keys))
	}
	vaulttest.Owns(t, re.db.DB, re.vlt, StoredSecrets, 2+3+3) // command, parameters, and a key and head for each step
	// 100 bytes per host: step 0 keeps its 90, step 1 gets the rest and the
	// cut marker, step 2 only the marker.
	st := re.steps(t, id)
	if st[0].bytes > 100 || st[1].bytes <= st[0].bytes-90 || st[2].bytes != int64(len(cutMarker)) {
		t.Fatalf("output bytes %d %d %d", st[0].bytes, st[1].bytes, st[2].bytes)
	}
	// The reader of Run Command's outputs refuses a runbook run (the step
	// reader is StepOutput), without opening any file.
	if _, _, err := re.svc.Output(t.Context(), "u-ops", re.ws, id, h); !errors.Is(err, ErrNotFound) {
		t.Fatalf("output of a runbook run: %v", err)
	}
}

// TestRunbookEventSizes: the largest events stay under the audit bound at 50
// steps with the longest result codes.
func TestRunbookEventSizes(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h1, _ := re.mkHost(t, "web-01", "")
	h2, _ := re.mkHost(t, "web-02", "")
	var b strings.Builder
	b.WriteString("name: big\nstrategy: { batch_size: 1, max_fail_percent: 100 }\nsteps:\n")
	for i := 0; i < 50; i++ {
		fmt.Fprintf(&b, "  - name: step number %02d with a rather long name to test the bound\n    run: echo %s\n", i,
			strings.Repeat("x", 900))
	}
	rb := re.mk(t, b.String())
	// Host 1 is cancelled in its first step, host 2 never starts: codes
	// cancelled and skipped, 50 entries each.
	started := make(chan struct{}, 1)
	re.run = func(ctx context.Context, _, _ string, _ io.Writer) (int, error) {
		started <- struct{}{}
		<-ctx.Done()
		return 0, sshx.ErrExecTimeout
	}
	p := re.preview(t, "u-ops", rb, nil, h1, h2)
	id, err := re.start(t, "u-ops", p.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	<-started
	if err := re.svc.Cancel(t.Context(), "u-ops", re.ws, id); err != nil {
		t.Fatal(err)
	}
	if s := re.wait(t, id); s != StatusCancelled {
		t.Fatalf("status %s", s)
	}
	evs := re.events(t, ActionRunHost)
	if len(evs) != 2 {
		t.Fatalf("%d host events (a failed write leaves none)", len(evs))
	}
	for _, ev := range evs {
		steps := ev.details["steps"].([]any)
		if len(steps) != 50 {
			t.Fatalf("%d steps in an event", len(steps))
		}
		if len(ev.raw) > 4096 {
			t.Fatalf("event of %d bytes", len(ev.raw))
		}
		t.Logf("host event %d bytes", len(ev.raw))
	}
	// A full 50-step host with the longest codes: interrupted, 11 bytes each.
	worst := make([]stepResult, 50)
	for k := range worst {
		exit := 255
		worst[k] = stepResult{code: StatusInterrupted, exit: &exit, duration: 1800000 * time.Millisecond,
			out: sinkResult{sha256: strings.Repeat("f", 64)}}
	}
	line, err := jsonLen(map[string]any{"run": strings.Repeat("a", 36), "seq": 499, "status": "interrupted",
		"host": strings.Repeat("a", 36), "endpoint": strings.Repeat("a", 36), "connection": strings.Repeat("a", 36),
		"reason": "interrupted", "duration_ms": 14400000, "output_bytes": 1 << 20, "output_sha256": strings.Repeat("f", 64),
		"output_truncated": true, "steps": compactSteps(worst), "steps_sha256": stepsDigest(worst)})
	if err != nil || line > 4096 {
		t.Fatalf("worst case event %d bytes, %v", line, err)
	}
	t.Logf("worst case host event %d bytes", line)
}

// TestRunbookRevisionKeptWhileReferenced: a revision that a run names is
// kept past the newest 20 as long as the run is (T10.2a review).
func TestRunbookRevisionKeptWhileReferenced(t *testing.T) {
	t.Parallel()
	re := newRB(t)
	h, _ := re.mkHost(t, "web-01", "")
	ctx := t.Context()
	rb := re.mk(t, twoStepBody("keep", 5, 0))
	first := rb.Revision
	id := re.runIt(t, "u-ops", rb, nil, Confirm{}, h)
	for i := 0; i < runbook.KeepRevisions+5; i++ {
		var err error
		if rb, err = re.rb.Update(ctx, "u-admin", re.ws, rb.ID, rb.Revision, twoStepBody("keep", 5, 0)+fmt.Sprintf("# %d\n", i)); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int {
		var n int
		if err := re.db.QueryRowContext(ctx, `SELECT count(*) FROM runbook_revisions WHERE runbook_id = ? AND revision = ?`,
			rb.ID, first).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count() != 1 {
		t.Fatal("the revision a run names was dropped")
	}
	// Once the run is purged the next change drops it.
	if _, err := re.svc.SetPolicy(ctx, "u-admin", re.ws, Policy{RetentionDays: 1}); err != nil {
		t.Fatal(err)
	}
	re.offset.Add(int64(3 * 24 * time.Hour))
	if n, err := re.svc.Purge(ctx); err != nil || n != 1 {
		t.Fatalf("purge %d, %v", n, err)
	}
	var secrets int
	if err := re.db.QueryRowContext(ctx, `SELECT count(*) FROM secrets WHERE id IN (SELECT key_secret FROM fleet_runbook_steps)`).Scan(&secrets); err != nil || secrets != 0 {
		t.Fatalf("%d step secrets left, %v", secrets, err)
	}
	if _, err := os.Stat(re.svc.runDir(id)); !os.IsNotExist(err) {
		t.Fatalf("run directory left: %v", err)
	}
	if _, err := re.rb.Update(ctx, "u-admin", re.ws, rb.ID, rb.Revision, twoStepBody("keep", 5, 0)+"# last\n"); err != nil {
		t.Fatal(err)
	}
	if count() != 0 {
		t.Fatal("the revision outlived its run")
	}
}

// TestRunbookStartCallers: nothing starts a runbook but the HTTP handler of
// the start request (T10.2 design review, auto-execution): no other
// non-test file names StartRunbook, and only internal/core/schedule names
// StartFrozen, which repeats what a user confirmed (R0.17).
func TestRunbookStartCallers(t *testing.T) {
	t.Parallel()
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"internal/core/fleet/run.go": true, "internal/api/runbook_runs.go": true}
	found := false
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			switch rel {
			case ".git", ".claude", "bin", "docs", "design", "web":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path) // #nosec G304 G122 -- the repository's own files, as TestSessionCallers reads them
		if err != nil {
			return err
		}
		if !allowed[rel] && (bytes.Contains(b, []byte("engineRunbook(")) || bytes.Contains(b, []byte(".start("))) &&
			strings.HasPrefix(rel, "internal/core/fleet/") && rel != "internal/core/fleet/runbook_run.go" && rel != "internal/core/fleet/frozen.go" {
			t.Errorf("%s calls the run starter or the runbook engine directly", rel)
		}
		// What runs without its user is what the user confirmed (T207): only
		// schedules start it.
		if bytes.Contains(b, []byte("StartFrozen(")) && rel != "internal/core/fleet/frozen.go" && !strings.HasPrefix(rel, "internal/core/schedule/") {
			t.Errorf("%s names StartFrozen; only a schedule may start a run without its user", rel)
		}
		if rel == "internal/core/fleet/run.go" {
			if n := strings.Count(string(b), ", true)\n"); n != 1 || strings.Count(string(b), "s.start(") != 2 ||
				strings.Count(string(b), "go s.engineRunbook(") != 1 {
				t.Errorf("run.go: start/engineRunbook call sites changed (%d true-calls)", n)
			}
		}
		if bytes.Contains(b, []byte("StartRunbook")) {
			if !allowed[rel] {
				t.Errorf("%s names StartRunbook; only the start handler may start a runbook", rel)
			}
			if rel == "internal/api/runbook_runs.go" {
				found = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("the API handler no longer calls StartRunbook; the allowlist test checks nothing")
	}
}
