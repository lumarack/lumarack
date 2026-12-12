package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

func (th terminalHarness) runsPath(ws string) string { return "/api/workspaces/" + ws + "/runs" }

// grantFleet gives the operator the run_fleet grant in workspace A.
func (th terminalHarness) grantFleet(t *testing.T) {
	t.Helper()
	yes := true
	if err := th.rbac.SetMembershipFleet(t.Context(), "u-root", "u-ops", th.a.ID, rbac.RoleOperator, &yes); err != nil {
		t.Fatal(err)
	}
}

type runPreviewJSON struct {
	PreviewID string       `json:"previewId"`
	Hosts     []targetJSON `json:"hosts"`
	Skipped   []targetJSON `json:"skipped"`
	Warnings  []string     `json:"warnings"`
}

func (th terminalHarness) previewRun(t *testing.T, cookie, command string) runPreviewJSON {
	t.Helper()
	r := th.do(t, req{method: "POST", path: th.runsPath(th.a.ID) + "/preview", cookie: cookie,
		body: fmt.Sprintf(`{"command":%q,"targets":{"hostIds":[%q]}}`, command, th.host.ID)})
	if r.Code != http.StatusOK {
		t.Fatalf("preview %d %s", r.Code, r.Body)
	}
	return decodeInto[runPreviewJSON](t, r.Body.Bytes())
}

type runView struct {
	Run     fleetRunJSON  `json:"run"`
	Command string        `json:"command"`
	Hosts   []runHostJSON `json:"hosts"`
}

// waitRunDone polls the run until it ended, as the results grid does.
func (th terminalHarness) waitRunDone(t *testing.T, cookie, id string) runView {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		r := th.do(t, req{method: "GET", path: th.runsPath(th.a.ID) + "/" + id, cookie: cookie})
		if r.Code != http.StatusOK {
			t.Fatalf("get %d %s", r.Code, r.Body)
		}
		v := decodeInto[runView](t, r.Body.Bytes())
		if v.Run.Status != "running" {
			return v
		}
		if time.Now().After(deadline) {
			t.Fatal("run still running")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRunsAcceptance: an operator with the grant previews and runs a
// command through the real sshx service; the result, the output download
// and its headers are right, and the preview works once.
func TestRunsAcceptance(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	th.grantFleet(t)
	p := th.previewRun(t, th.ops, "uptime")
	if p.PreviewID == "" || len(p.Hosts) != 1 || p.Hosts[0].HostID != th.host.ID || len(p.Skipped) != 0 {
		t.Fatalf("preview %+v", p)
	}
	r := th.do(t, req{method: "POST", path: th.runsPath(th.a.ID), cookie: th.ops,
		body: `{"previewId":"` + p.PreviewID + `"}`})
	if r.Code != http.StatusAccepted {
		t.Fatalf("start %d %s", r.Code, r.Body)
	}
	id := decodeInto[map[string]string](t, r.Body.Bytes())["id"]
	v := th.waitRunDone(t, th.ops, id)
	h := v.Hosts[0]
	if v.Run.Status != "complete" || v.Command != "uptime" || h.Status != "done" || h.ExitCode == nil ||
		*h.ExitCode != 0 || h.Head != statsOutput[:min(len(statsOutput), 4096)] || h.ConnectionID == "" {
		t.Fatalf("run %+v", v)
	}
	if !slices.Contains(th.shell.ran(), "uptime") {
		t.Fatalf("ran %v", th.shell.ran())
	}
	again := th.do(t, req{method: "POST", path: th.runsPath(th.a.ID), cookie: th.ops,
		body: `{"previewId":"` + p.PreviewID + `"}`})
	if again.Code != http.StatusGone {
		t.Fatalf("reused preview %d %s", again.Code, again.Body)
	}
	out := th.do(t, req{method: "GET", path: th.runsPath(th.a.ID) + "/" + id + "/hosts/" + th.host.ID + "/output",
		cookie: th.ops, header: sameOrigin()})
	hd := out.Header()
	if out.Code != http.StatusOK || out.Body.String() != statsOutput ||
		hd.Get("Content-Type") != "text/plain; charset=utf-8" || hd.Get("X-Content-Type-Options") != "nosniff" ||
		hd.Get("Cache-Control") != "no-store" || hd.Get("Content-Security-Policy") != "default-src 'none'; sandbox" ||
		!strings.HasPrefix(hd.Get("Content-Disposition"), "attachment;") {
		t.Fatalf("output %d %v %q", out.Code, hd, out.Body)
	}
	list := th.do(t, req{method: "GET", path: th.runsPath(th.a.ID), cookie: th.ops})
	if runs := decodeInto[[]fleetRunJSON](t, list.Body.Bytes()); list.Code != http.StatusOK || len(runs) != 1 || runs[0].ID != id {
		t.Fatalf("list %d %s", list.Code, list.Body)
	}
	// A failing command: its exit status, and stderr as output.
	p = th.previewRun(t, th.ops, failCommand)
	r = th.do(t, req{method: "POST", path: th.runsPath(th.a.ID), cookie: th.ops, body: `{"previewId":"` + p.PreviewID + `"}`})
	v = th.waitRunDone(t, th.ops, decodeInto[map[string]string](t, r.Body.Bytes())["id"])
	if h := v.Hosts[0]; h.ExitCode == nil || *h.ExitCode != 2 || h.Head != "oops\n" {
		t.Fatalf("failing host %+v", h)
	}
	if strings.Contains(th.logs.String(), "oops") || strings.Contains(th.logs.String(), "LRS:") {
		t.Fatal("output in the log")
	}
	for _, e := range th.events(t, "fleet.run", "fleet.run.host") {
		if strings.Contains(e.details, "oops") || strings.Contains(e.details, "LRS:") {
			t.Fatalf("output in an event: %s", e.details)
		}
	}
}

// TestRunsPermission: viewers and operators without the grant cannot
// preview; the refusal is audited (T73).
func TestRunsPermission(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	for name, cookie := range map[string]string{"viewer": th.viewer, "operator": th.ops} {
		r := th.do(t, req{method: "POST", path: th.runsPath(th.a.ID) + "/preview", cookie: cookie,
			body: `{"command":"true","targets":{"hostIds":["` + th.host.ID + `"]}}`})
		if r.Code != http.StatusForbidden {
			t.Fatalf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	if n := len(th.events(t, "fleet.run")); n != 2 {
		t.Fatalf("%d refusals audited", n)
	}
	th.grantFleet(t)
	th.previewRun(t, th.ops, "true")
	th.previewRun(t, th.root, "true")
}

// TestRunsWorkspaceScope: every route answers only in the run's own
// workspace (T12), and hosts of another workspace never resolve.
func TestRunsWorkspaceScope(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	th.grantFleet(t)
	p := th.previewRun(t, th.ops, "true")
	r := th.do(t, req{method: "POST", path: th.runsPath(th.a.ID), cookie: th.ops, body: `{"previewId":"` + p.PreviewID + `"}`})
	id := decodeInto[map[string]string](t, r.Body.Bytes())["id"]
	th.waitRunDone(t, th.ops, id)
	a, b := th.runsPath(th.a.ID), th.runsPath(th.b.ID)
	for _, c := range []struct {
		name string
		r    req
		want int
	}{
		{"preview in A", req{method: "POST", path: a + "/preview", body: `{"command":"true","targets":{"hostIds":["x"]}}`}, 404},
		{"start in A", req{method: "POST", path: a, body: `{"previewId":"x"}`}, 404},
		{"list in A", req{method: "GET", path: a}, 404},
		{"get in A", req{method: "GET", path: a + "/" + id}, 404},
		{"cancel in A", req{method: "POST", path: a + "/" + id + "/cancel"}, 404},
		{"output in A", req{method: "GET", path: a + "/" + id + "/hosts/" + th.host.ID + "/output", header: sameOrigin()}, 404},
		{"policy in A", req{method: "GET", path: "/api/workspaces/" + th.a.ID + "/fleet-policy"}, 404},
		{"set policy in A", req{method: "PUT", path: "/api/workspaces/" + th.a.ID + "/fleet-policy", body: `{"retentionDays":5}`}, 404},
		{"get via B", req{method: "GET", path: b + "/" + id}, 404},
		{"cancel via B", req{method: "POST", path: b + "/" + id + "/cancel"}, 404},
		{"output via B", req{method: "GET", path: b + "/" + id + "/hosts/" + th.host.ID + "/output", header: sameOrigin()}, 404},
		{"A's host via B", req{method: "POST", path: b + "/preview",
			body: `{"command":"true","targets":{"hostIds":["` + th.host.ID + `"]}}`}, 422},
	} {
		c.r.cookie = th.otherTeam
		if got := th.do(t, c.r); got.Code != c.want {
			t.Errorf("%s: %d %s", c.name, got.Code, got.Body)
		}
	}
	if l := th.do(t, req{method: "GET", path: b, cookie: th.otherTeam}); l.Body.String() != "[]\n" {
		t.Fatalf("B lists %s", l.Body)
	}
	// Another operator of A, without the run being theirs or admin rights.
	if r := th.do(t, req{method: "GET", path: a + "/" + id, cookie: th.viewer}); r.Code != http.StatusNotFound {
		t.Fatalf("viewer read %d", r.Code)
	}
}

// TestRunsRefusals: a key reset since the preview answers 409 and no
// credential is sent; prod needs the typed confirmation; the fleet policy
// is for workspace admins.
func TestRunsRefusals(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	th.grantFleet(t)
	p := th.previewRun(t, th.ops, "true")
	if err := th.ssh.ResetHostKey(t.Context(), "u-root", th.a.ID, th.host.ID, th.ep.ID); err != nil {
		t.Fatal(err)
	}
	conns, _ := th.shell.state()
	r := th.do(t, req{method: "POST", path: th.runsPath(th.a.ID), cookie: th.ops, body: `{"previewId":"` + p.PreviewID + `"}`})
	if r.Code != http.StatusConflict || !strings.Contains(r.Body.String(), `"targets_changed"`) {
		t.Fatalf("key reset: %d %s", r.Code, r.Body)
	}
	if after, _ := th.shell.state(); after != conns {
		t.Fatal("connected after the key reset")
	}
	r = th.do(t, req{method: "POST", path: th.runsPath(th.a.ID) + "/preview", cookie: th.ops,
		body: `{"command":"true","targets":{"hostIds":["` + th.host.ID + `"]}}`})
	if r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unconfirmed key preview %d %s", r.Code, r.Body)
	}

	th2 := newTerminalHarness(t)
	th2.grantFleet(t)
	prod := "prod"
	if err := th2.inv.SetHostSettings(t.Context(), "u-root", th2.a.ID, th2.host.ID,
		org.Settings{Environment: &prod, SSHCredentialProfile: th2.profileOf(t)}); err != nil {
		t.Fatal(err)
	}
	p = th2.previewRun(t, th2.ops, "reboot")
	if !slices.Equal(p.Warnings, []string{"prod", "destructive"}) {
		t.Fatalf("warnings %v", p.Warnings)
	}
	r = th2.do(t, req{method: "POST", path: th2.runsPath(th2.a.ID), cookie: th2.ops,
		body: `{"previewId":"` + p.PreviewID + `","confirmDestructive":true}`})
	if r.Code != http.StatusPreconditionRequired || !strings.Contains(r.Body.String(), `"confirm_environment"`) {
		t.Fatalf("prod: %d %s", r.Code, r.Body)
	}
	p = th2.previewRun(t, th2.ops, "reboot")
	r = th2.do(t, req{method: "POST", path: th2.runsPath(th2.a.ID), cookie: th2.ops,
		body: `{"previewId":"` + p.PreviewID + `","confirmEnvironment":"prod"}`})
	if r.Code != http.StatusPreconditionRequired || !strings.Contains(r.Body.String(), `"confirm_destructive"`) {
		t.Fatalf("destructive: %d %s", r.Code, r.Body)
	}
	if n := len(th2.shell.ran()); n != 0 {
		t.Fatalf("%d commands ran", n)
	}

	pol := "/api/workspaces/" + th.a.ID + "/fleet-policy"
	if g := th.do(t, req{method: "GET", path: pol, cookie: th.ops}); g.Body.String() != `{"retentionDays":30}`+"\n" {
		t.Fatalf("policy %s", g.Body)
	}
	if s := th.do(t, req{method: "PUT", path: pol, cookie: th.ops, body: `{"retentionDays":5}`}); s.Code != http.StatusForbidden {
		t.Fatalf("operator set the policy: %d", s.Code)
	}
	if s := th.do(t, req{method: "PUT", path: pol, cookie: th.root, body: `{"retentionDays":400}`}); s.Code != http.StatusBadRequest {
		t.Fatalf("400 days: %d", s.Code)
	}
	if s := th.do(t, req{method: "PUT", path: pol, cookie: th.root, body: `{"retentionDays":5}`}); s.Code != http.StatusOK {
		t.Fatalf("admin set the policy: %d %s", s.Code, s.Body)
	}
}
