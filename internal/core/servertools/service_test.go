package servertools

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/servertools/cron"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

const (
	idA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	idB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

var now = time.Date(2026, 12, 24, 11, 0, 0, 0, time.UTC)

const probeText = "os=Linux\nuid=1000\nuser=ops\nroot=sudo\nnow=%d +0100 CET\nzone=/usr/share/zoneinfo/Europe/Berlin\nzonefile=\n" +
	"docker=sudo\ndockerversion=Docker version 29.0.0\npodman=no\nrootless=no\nsystemd=yes\nsystemdversion=systemd 255\n" +
	"journal=all\nsudo=yes\nosname=Ubuntu 24.04 LTS\nkernel=6.8\npackages=apt-get\ncrontab=yes\ncron=/usr/sbin/cron\ncrontz=no\n"

// fakeSSH answers the scripts and plays a host with one crontab.
type fakeSSH struct {
	mu       sync.Mutex
	probe    string
	answers  map[sshx.ToolOp]sshx.ToolResult
	errs     map[sshx.ToolOp]error
	calls    []call
	connects int
	hold     map[sshx.ToolOp]bool
	gate     map[sshx.ToolOp]chan struct{}
	tab, old string
	oldKept  bool
	password string
}

type call struct {
	op   sshx.ToolOp
	sudo bool
	args []string
	body string
	pw   string
}

// CheckTools answers what the test says about the login behind a connection.
func (f *fakeSSH) CheckTools(context.Context, string, string, *sshx.Client) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.errs["check"]
}

func (f *fakeSSH) Connect(_ context.Context, _, _, _, _ string) (*sshx.Client, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.errs["connect"]; err != nil {
		return nil, err
	}
	f.connects++
	return sshx.NewTestClient("conn-" + strconv.Itoa(f.connects)), nil
}

func framed(s string) string { return fmt.Sprintf("%d\n%s\n", len(s), s) }

func (f *fakeSSH) RunTool(_ context.Context, _, _ string, _ *sshx.Client, op sshx.ToolOp, root sshx.Root, args []string,
	body []byte, done chan<- struct{}) (sshx.ToolResult, error) {
	f.mu.Lock()
	hold, gate := f.hold[op], f.gate[op]
	f.mu.Unlock()
	if !hold { // a host that never ends the script keeps done open
		defer close(done)
	}
	if gate != nil {
		<-gate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call{op, root.Sudo, slices.Clone(args), string(body), string(root.Password)})
	if err := f.errs[op]; err != nil {
		return sshx.ToolResult{}, err
	}
	if len(root.Password) > 0 && string(root.Password) != f.password {
		return sshx.ToolResult{}, sshx.ErrSudoPassword
	}
	if r, ok := f.answers[op]; ok {
		return r, nil
	}
	switch op {
	case sshx.ToolProbe:
		return sshx.ToolResult{Output: []byte(f.probe)}, nil
	case sshx.ToolCrontabRead:
		kept := "no"
		if f.oldKept {
			kept = "yes"
		}
		out := "0\n" + framed("") + framed(f.tab) + kept + "\n" + framed(f.old)
		return sshx.ToolResult{Output: []byte(strings.TrimSuffix(out, "\n"))}, nil
	case sshx.ToolCrontabWrite:
		if args[0] != sum(f.tab) {
			return sshx.ToolResult{Status: 46}, nil
		}
		if args[1] != sum(string(body)) {
			return sshx.ToolResult{Status: 45}, nil
		}
		f.tab, f.old, f.oldKept = string(body), f.tab, true
	}
	return sshx.ToolResult{}, nil
}

func (f *fakeSSH) called(op sshx.ToolOp) []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []call
	for _, c := range f.calls {
		if c.op == op {
			out = append(out, c)
		}
	}
	return out
}

type fakeAuthz struct {
	mu   sync.Mutex
	deny map[rbac.Permission]bool
}

func (a *fakeAuthz) Authorize(_ context.Context, _ string, p rbac.Permission, _ string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deny[p] {
		return rbac.ErrForbidden
	}
	return nil
}

type fakeInventory struct{ env string }

func (i *fakeInventory) Host(context.Context, string, string) (inventory.HostView, []inventory.Endpoint, error) {
	return inventory.HostView{Host: inventory.Host{ID: "h1", Name: "web-01"}}, nil, nil
}

func (i *fakeInventory) HostSettings(context.Context, string, string) (org.Settings, org.ResolvedSettings, error) {
	var r org.ResolvedSettings
	if i.env != "" {
		r.Environment.Value = &i.env
	}
	return org.Settings{}, r, nil
}

type env struct {
	t     *testing.T
	s     *Service
	ssh   *fakeSSH
	authz *fakeAuthz
	inv   *fakeInventory
	db    *store.DB
	who   Caller
}

func newEnv(t *testing.T, mode Mode) env {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO workspaces (id, name) VALUES ('ws', 'A')`); err != nil {
		t.Fatal(err)
	}
	e := env{t: t, ssh: &fakeSSH{probe: fmt.Sprintf(probeText, now.Unix()), answers: map[sshx.ToolOp]sshx.ToolResult{},
		errs: map[sshx.ToolOp]error{}, hold: map[sshx.ToolOp]bool{}, gate: map[sshx.ToolOp]chan struct{}{}}, authz: &fakeAuthz{deny: map[rbac.Permission]bool{}}, inv: &fakeInventory{}, db: db,
		who: Caller{Session: "s1", UserID: "u1", WorkspaceID: "ws", HostID: "h1", EndpointID: "e1"}}
	e.s = New(Config{DB: db.DB, Audit: audit.New(db.DB), Authz: e.authz, SSH: e.ssh, Inventory: e.inv,
		Now: func() time.Time { return now }, Idle: time.Hour, SudoWatch: 5 * time.Millisecond, SudoGrace: 5 * time.Millisecond})
	t.Cleanup(e.s.Close)
	if mode != ModeOff {
		if err := e.s.SetPolicy(t.Context(), "u1", "ws", mode); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e env) events(action string) []string {
	e.t.Helper()
	rows, err := e.db.QueryContext(e.t.Context(), `SELECT result || ' ' || details FROM audit_events WHERE action = ? ORDER BY seq`, action)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		e.t.Fatal(err)
	}
	return out
}

func TestPolicyAndRights(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeOff)
	ctx := t.Context()
	if _, err := e.s.Overview(ctx, e.who); !errors.Is(err, ErrDisabled) || e.ssh.connects != 0 {
		t.Fatalf("off: %v, %d connections", err, e.ssh.connects)
	}
	if err := e.s.SetPolicy(ctx, "u1", "ws", "all"); !errors.Is(err, ErrInvalidPolicy) {
		t.Errorf("unknown policy: %v", err)
	}
	if err := e.s.SetPolicy(ctx, "u1", "ws", ModeView); err != nil {
		t.Fatal(err)
	}
	o, err := e.s.Overview(ctx, e.who)
	if err != nil || o.MayChange || o.Root != RootSudo || o.Docker != DockerSudo || o.Zone != "Europe/Berlin" || o.User != "ops" {
		t.Fatalf("view: %+v, %v", o, err)
	}
	if err := e.s.ChangeContainer(ctx, e.who, idA, "web", "stop", Confirm{}); !errors.Is(err, ErrViewOnly) {
		t.Errorf("change with view: %v", err)
	}
	if err := e.s.SetPolicy(ctx, "u1", "ws", ModeChange); err != nil {
		t.Fatal(err)
	}
	e.authz.mu.Lock()
	e.authz.deny[rbac.PermChangeServerTools] = true
	e.authz.mu.Unlock()
	if o, err := e.s.Overview(ctx, e.who); err != nil || o.MayChange {
		t.Errorf("without the right: %+v, %v", o, err)
	}
	if err := e.s.ChangeUnit(ctx, e.who, "web.service", "stop", Confirm{}); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("change without the right: %v", err)
	}
	if len(e.ssh.called(sshx.ToolContainerChange))+len(e.ssh.called(sshx.ToolUnitChange)) != 0 {
		t.Error("a refused change ran")
	}
	e.authz.mu.Lock()
	e.authz.deny[rbac.PermViewServerTools], e.authz.deny[rbac.PermManageWorkspace] = true, true
	e.authz.mu.Unlock()
	if _, _, err := e.s.Containers(ctx, e.who); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("view without the right: %v", err)
	}
	if err := e.s.SetPolicy(ctx, "u1", "ws", ModeOff); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("policy without the right: %v", err)
	}
	// Changes that are refused are recorded, and the connection ends with
	// the right to use it.
	if ev := e.events(ActionChange); len(ev) != 2 || !strings.Contains(ev[0], `"error":"view_only"`) || !strings.Contains(ev[1], `"error":"permission_denied"`) {
		t.Errorf("refused changes %v", ev)
	}
	if n := len(e.s.conns); n != 0 {
		t.Errorf("%d connections without the right", n)
	}
	if ev := e.events(ActionPolicy); len(ev) != 4 || !strings.Contains(ev[2], `"old_mode":"view"`) || !strings.HasPrefix(ev[3], "failure") {
		t.Errorf("policy events %v", ev)
	}
}

func TestContainers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeChange)
	ctx := t.Context()
	e.ssh.answers[sshx.ToolContainers] = sshx.ToolResult{Output: []byte(`["` + idA + `","web\u001b[31m","nginx:1","Up 3 hours (Paused)","0.0.0.0:80->80/tcp","2026","shop"]` +
		"\n" + `["` + idB + `","db","pg","Exited (0) 2 days ago","","2026",""]` + "\n")}
	list, more, err := e.s.Containers(ctx, e.who)
	if err != nil || more || len(list) != 2 || list[0].State != "paused" || list[0].Name != "web" || list[1].State != "exited" {
		t.Fatalf("%+v, %v, %v", list, more, err)
	}
	if c := e.ssh.called(sshx.ToolContainers); !c[0].sudo {
		t.Error("Docker was not asked through sudo")
	}
	for _, bad := range []string{`["x"]`, `["` + idA[1:] + `","a","b","c","d","e","f"]`, "not json"} {
		e.ssh.answers[sshx.ToolContainers] = sshx.ToolResult{Output: []byte(bad)}
		if _, _, err := e.s.Containers(ctx, e.who); !errors.Is(err, sshx.ErrToolOutput) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	for _, tc := range [][2]string{{"web", "stop"}, {idA, "rm"}, {idA + ";id", "stop"}, {strings.ToUpper(idA), "stop"}, {"", "start"}} {
		if err := e.s.ChangeContainer(ctx, e.who, tc[0], "", tc[1], Confirm{}); !errors.Is(err, ErrInput) {
			t.Errorf("%v: %v", tc, err)
		}
	}
	if err := e.s.ChangeContainer(ctx, e.who, idA, "web\x1b[1m", "stop", Confirm{}); err != nil {
		t.Fatal(err)
	}
	ev := e.events(ActionChange)
	if len(ev) != 2 || !strings.Contains(ev[0], `"phase":"start"`) || !strings.Contains(ev[1], `"phase":"end"`) ||
		!strings.Contains(ev[1], `"name":"web"`) || !strings.Contains(ev[1], idA) {
		t.Fatalf("events %v", ev)
	}
	// What happened after the time ran out is not known, and says so.
	e.ssh.errs[sshx.ToolContainerChange] = sshx.ErrExecTimeout
	if err := e.s.ChangeContainer(ctx, e.who, idA, "web", "stop", Confirm{}); !errors.Is(err, ErrUnknownOutcome) {
		t.Errorf("timeout: %v", err)
	}
	delete(e.ssh.errs, sshx.ToolContainerChange)
	e.ssh.answers[sshx.ToolContainerChange] = sshx.ToolResult{Status: 44}
	if err := e.s.ChangeContainer(ctx, e.who, idA, "web", "stop", Confirm{}); !errors.Is(err, ErrGone) {
		t.Errorf("gone: %v", err)
	}
	if ev := e.events(ActionChange); !strings.Contains(ev[3], `"error":"unknown"`) || !strings.Contains(ev[5], `"error":"gone"`) {
		t.Errorf("failure events %v", ev)
	}
}

// TestJournalBounds: one entry can hold many lines, and the lines are what is
// bounded.
func TestJournalBounds(t *testing.T) {
	t.Parallel()
	msg := `"` + strings.Repeat(`x\n`, 200) + `end"`
	one := `{"__CURSOR":"s=1;i=1","__REALTIME_TIMESTAMP":"1","SYSLOG_IDENTIFIER":"` + strings.Repeat("i", 200) + `","MESSAGE":` + msg + "}\n"
	l := parseJournal(strings.Repeat(one, 2000), JournalQuery{Lines: 2000})
	if len(l.Lines) != 2000 || !l.Cut || l.Lines[1999].Text != "end" {
		t.Errorf("%d lines, cut %v", len(l.Lines), l.Cut)
	}
	big := `{"__CURSOR":"s=1;i=1","__REALTIME_TIMESTAMP":"1","MESSAGE":"` + strings.Repeat("y", 8000) + `"}` + "\n"
	l = parseJournal(strings.Repeat(big, 2000), JournalQuery{Lines: 2000})
	size := 0
	for _, x := range l.Lines {
		size += len(x.Text)
	}
	if size > maxLogBytes || !l.Cut {
		t.Errorf("%d bytes, cut %v", size, l.Cut)
	}
}

// TestCronBounds: a hostile set of cron files costs a bounded effort.
func TestCronBounds(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeView)
	var b strings.Builder
	for i := range 20 {
		var f strings.Builder
		for j := range 2000 {
			fmt.Fprintf(&f, "* * 29 2 %d r c%d\n", j%7, i)
		}
		b.WriteString(framed("/etc/cron.d/"+strconv.Itoa(i)) + "yes\n" + framed(f.String()))
	}
	e.ssh.answers[sshx.ToolSystemCron] = sshx.ToolResult{Output: []byte(b.String() + "@@LRT:dirs@@\n")}
	start := time.Now()
	c, err := e.s.SystemCron(t.Context(), e.who)
	lines := 0
	for _, f := range c.Files {
		lines += len(f.Lines)
	}
	if err != nil || lines != cron.MaxLines || !c.Files[1].Cut || time.Since(start) > 10*time.Second {
		t.Errorf("%d lines in %v, %v", lines, time.Since(start), err)
	}
	var many strings.Builder
	for i := range 400 {
		fmt.Fprintf(&many, "%d %d * * * /bin/x\n", i%60, i/60)
	}
	e.ssh.tab = many.String()
	tab, err := e.s.Crontab(t.Context(), e.who)
	if err != nil || len(tab.Lines) != 400 || len(tab.Lines[299].Runs) == 0 || len(tab.Lines[399].Runs) != 0 ||
		tab.Lines[399].Warnings[0].Code != "runs_skipped" || tab.Lines[399].Words == "" {
		t.Errorf("many jobs: %v", err)
	}
}

// TestCloseWaitsForChange: a change under way ends and is recorded before
// Close returns, and nothing starts after.
func TestCloseWaitsForChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeChange)
	gate := make(chan struct{})
	e.ssh.gate[sshx.ToolContainerChange] = gate
	result := make(chan error, 1)
	go func() { result <- e.s.ChangeContainer(context.Background(), e.who, idA, "web", "stop", Confirm{}) }()
	for len(e.events(ActionChange)) == 0 {
		time.Sleep(time.Millisecond)
	}
	closed := make(chan struct{})
	go func() { e.s.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close did not wait")
	case <-time.After(50 * time.Millisecond):
	}
	if _, err := e.s.Overview(t.Context(), Caller{Session: "s2", UserID: "u2", WorkspaceID: "ws", HostID: "h", EndpointID: "e"}); !errors.Is(err, ErrClosing) {
		t.Errorf("a new connection while closing: %v", err)
	}
	close(gate)
	<-closed
	if err := <-result; err != nil {
		t.Errorf("the change: %v", err)
	}
	if ev := e.events(ActionChange); len(ev) != 2 || !strings.HasPrefix(ev[1], "success") || !strings.Contains(ev[1], `"claimed_name":"web"`) {
		t.Errorf("events %v", ev)
	}
}

// TestDropWhileOpening: a sign-out during the opening leaves nothing behind.
// TestReadDoesNotCutAChange: a host that refuses another channel, or whose
// scripts are stuck, ends the connection only after the change on it.
func TestReadDoesNotCutAChange(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeChange)
	gate := make(chan struct{})
	e.ssh.gate[sshx.ToolContainerChange] = gate
	e.ssh.errs[sshx.ToolUnits] = sshx.ErrExecRefused
	result := make(chan error, 1)
	go func() { result <- e.s.ChangeContainer(context.Background(), e.who, idA, "", "stop", Confirm{}) }()
	for len(e.events(ActionChange)) == 0 {
		time.Sleep(time.Millisecond)
	}
	if _, err := e.s.Units(t.Context(), e.who); !errors.Is(err, sshx.ErrExecRefused) {
		t.Fatal(err)
	}
	ends := func(conn string) (n int) {
		for _, ev := range e.events(ActionSession) {
			if strings.Contains(ev, `"phase":"end"`) && strings.Contains(ev, conn) {
				n++
			}
		}
		return n
	}
	if ends("conn-1") != 0 {
		t.Error("the connection ended under the change")
	}
	close(gate)
	if err := <-result; err != nil {
		t.Errorf("the change: %v", err)
	}
	if ends("conn-1") != 1 {
		t.Errorf("the retired connection ended %d times", ends("conn-1"))
	}
}

func TestSignedOutSessionOpensNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeView)
	e.s.EndSession("s1")
	if _, err := e.s.Overview(t.Context(), e.who); !errors.Is(err, rbac.ErrForbidden) || e.ssh.connects != 0 {
		t.Errorf("after sign-out: %v, %d connections", err, e.ssh.connects)
	}
	// Lock ends connections, but the same session goes on after it.
	w := e.who
	w.Session = "s2"
	e.s.CloseSession("s2")
	if _, err := e.s.Overview(t.Context(), w); err != nil {
		t.Errorf("after Lock: %v", err)
	}
}

func TestDropWhileOpening(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeView)
	gate := make(chan struct{})
	e.ssh.gate[sshx.ToolProbe] = gate
	result := make(chan error, 1)
	go func() { _, err := e.s.Overview(context.Background(), e.who); result <- err }()
	for len(e.events(ActionSession)) == 0 {
		time.Sleep(time.Millisecond)
	}
	e.s.CloseSession("s1")
	close(gate)
	if err := <-result; err == nil {
		t.Error("the panel opened after sign-out")
	}
	if ev := e.events(ActionSession); len(ev) != 2 || !strings.Contains(ev[1], `"phase":"end"`) || len(e.s.conns) != 0 {
		t.Errorf("events %v", ev)
	}
}

// TestStuckScripts: scripts a host never ends keep their places, so they stay
// few.
func TestStuckScripts(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeView)
	e.ssh.hold[sshx.ToolUnits] = true
	e.ssh.errs[sshx.ToolUnits] = sshx.ErrExecTimeout
	for range maxParallel {
		if _, err := e.s.Units(t.Context(), e.who); !errors.Is(err, sshx.ErrExecTimeout) {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := e.s.Units(ctx, e.who); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("one more: %v", err)
	}
	if n := len(e.ssh.called(sshx.ToolUnits)); n != maxParallel {
		t.Errorf("%d scripts ran, want %d", n, maxParallel)
	}
}

func TestProdNeedsConfirmation(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeChange)
	e.inv.env = "prod"
	ctx := t.Context()
	edit := cron.Edit{Op: cron.Add, New: "0 1 * * * /bin/x"}
	for name, do := range map[string]func(Confirm) error{
		"container": func(c Confirm) error { return e.s.ChangeContainer(ctx, e.who, idA, "", "restart", c) },
		"cron":      func(c Confirm) error { _, err := e.s.EditCrontab(ctx, e.who, sum(e.ssh.tab), edit, c); return err },
	} {
		for _, typed := range []string{"", "prod", "WEB-01", "web-0"} {
			if err := do(Confirm{Host: typed}); !errors.Is(err, ErrProdUnconfirmed) {
				t.Errorf("%s with %q: %v", name, typed, err)
			}
		}
		if err := do(Confirm{Host: "web-01"}); err != nil {
			t.Errorf("%s confirmed: %v", name, err)
		}
	}
	if n := len(e.ssh.called(sshx.ToolContainerChange)) + len(e.ssh.called(sshx.ToolCrontabWrite)); n != 2 {
		t.Errorf("%d changes ran, want 2", n)
	}
}

const unitText = "Id=ssh.service\nNames=ssh.service sshd.service\nDescription=OpenBSD Secure Shell server\nLoadState=loaded\n" +
	"ActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=812\nNRestarts=0\nMemoryCurrent=[not set]\n" +
	"TasksCurrent=18446744073709551615\nEnvironment=SECRET=1\n"

func TestUnits(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeChange)
	ctx := t.Context()
	e.ssh.answers[sshx.ToolUnits] = sshx.ToolResult{Output: []byte("  ssh.service loaded active running OpenBSD Secure Shell\n" +
		"● web.service loaded failed failed  The web\x1b[31m shop\nevil;id.service loaded active running x\n" +
		"@@LRT:files@@\nssh.service enabled enabled\nold.service disabled enabled\ngetty@.service enabled enabled\nsshd.service alias -\n")}
	list, err := e.s.Units(ctx, e.who)
	if err != nil || len(list) != 3 || list[0].Name != "old.service" || list[0].Enabled != "disabled" || list[1].Enabled != "enabled" ||
		list[2].Active != "failed" || list[2].Description != "The web shop" {
		t.Fatalf("%+v, %v", list, err)
	}
	e.ssh.answers[sshx.ToolUnit] = sshx.ToolResult{Output: []byte(unitText)}
	u, err := e.s.Unit(ctx, e.who, "ssh.service")
	if err != nil || u.PID != 812 || u.Memory != -1 || u.Tasks != -1 || u.Critical != "ssh" || len(u.Names) != 2 {
		t.Fatalf("%+v, %v", u, err)
	}
	for _, name := range []string{"", "web", "-H.service", "*.service", "a b.service", "web.service\n", "$(id).service", "../x.service",
		"web.socket", strings.Repeat("a", 300) + ".service"} {
		if _, err := e.s.Unit(ctx, e.who, name); !errors.Is(err, ErrInput) {
			t.Errorf("%q: %v", name, err)
		}
		if err := e.s.ChangeUnit(ctx, e.who, name, "stop", Confirm{}); !errors.Is(err, ErrInput) {
			t.Errorf("change %q: %v", name, err)
		}
	}
	// Under a harmless name it is still ssh.
	if err := e.s.ChangeUnit(ctx, e.who, "alias.service", "restart", Confirm{}); !errors.Is(err, ErrCritical) {
		t.Fatalf("critical: %v", err)
	}
	if err := e.s.ChangeUnit(ctx, e.who, "alias.service", "mask", Confirm{Critical: true}); !errors.Is(err, ErrInput) {
		t.Fatalf("mask: %v", err)
	}
	if err := e.s.ChangeUnit(ctx, e.who, "alias.service", "restart", Confirm{Critical: true}); err != nil {
		t.Fatal(err)
	}
	// A firewall can cut the connection when it starts, ssh cannot.
	if err := e.s.ChangeUnit(ctx, e.who, "ufw.service", "start", Confirm{}); err != nil {
		t.Errorf("start ssh: %v", err)
	}
	e.ssh.answers[sshx.ToolUnit] = sshx.ToolResult{Output: []byte("Id=ufw.service\nLoadState=loaded\n")}
	if err := e.s.ChangeUnit(ctx, e.who, "ufw.service", "start", Confirm{}); !errors.Is(err, ErrCritical) {
		t.Errorf("start a firewall: %v", err)
	}
	if c := e.ssh.called(sshx.ToolUnitChange); len(c) != 2 || !c[0].sudo || c[0].args[1] != "restart" {
		t.Errorf("calls %+v", c)
	}
}

func TestNeedsRoot(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeChange)
	e.ssh.probe = strings.NewReplacer("root=sudo", "root=none", "docker=sudo", "docker=denied").Replace(e.ssh.probe)
	ctx := t.Context()
	if err := e.s.ChangeUnit(ctx, e.who, "web.service", "stop", Confirm{}); !errors.Is(err, ErrNeedsRoot) {
		t.Errorf("service: %v", err)
	}
	if err := e.s.ChangeContainer(ctx, e.who, idA, "", "stop", Confirm{}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("container: %v", err)
	}
	// Their own crontab needs no root.
	if _, err := e.s.EditCrontab(ctx, e.who, sum(""), cron.Edit{Op: cron.Add, New: "0 1 * * * /bin/x"}, Confirm{}); err != nil {
		t.Errorf("crontab: %v", err)
	}
	for _, c := range e.ssh.calls {
		if c.sudo {
			t.Errorf("%s ran through sudo", c.op)
		}
	}
}

func TestJournal(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeView)
	ctx := t.Context()
	line := func(us int64, cursor, msg string) string {
		return fmt.Sprintf(`{"__CURSOR":"s=%s;i=1","__REALTIME_TIMESTAMP":"%d","PRIORITY":"3","SYSLOG_IDENTIFIER":"app","MESSAGE":%s}`+"\n", cursor, us, msg)
	}
	e.ssh.answers[sshx.ToolJournal] = sshx.ToolResult{Output: []byte(line(3, "c", `"third\nmore"`) + line(2, "b", `[27,91,51,49,109,114,101,100]`) +
		line(1, "a", `"first \u001b]0;title\u0007 done"`) + `{"cut`)}
	l, err := e.s.Journal(ctx, e.who, JournalQuery{Unit: "web.service", Priority: 7, Lines: 100})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range l.Lines {
		got = append(got, x.Text)
	}
	if strings.Join(got, "|") != "first  done|red|third|more" || l.Next != "s=c;i=1" || l.Lines[0].Priority != 3 || l.Lines[0].Source != "app" {
		t.Fatalf("%q, %+v", got, l)
	}
	// Following asks for what came after, and keeps its place without news.
	e.ssh.answers[sshx.ToolJournal] = sshx.ToolResult{}
	if l, err := e.s.Journal(ctx, e.who, JournalQuery{Unit: "web.service", Priority: 7, Lines: 100, After: l.Next}); err != nil || l.Next != "s=c;i=1" || len(l.Lines) != 0 {
		t.Fatalf("%+v, %v", l, err)
	}
	// What came after a cursor is oldest first.
	e.ssh.answers[sshx.ToolJournal] = sshx.ToolResult{Output: []byte(line(4, "d", `"fourth"`) + line(5, "e", `"fifth"`))}
	if l, err := e.s.Journal(ctx, e.who, JournalQuery{Unit: "web.service", Priority: 7, Lines: 100, After: l.Next}); err != nil ||
		len(l.Lines) != 2 || l.Lines[1].Text != "fifth" || l.Next != "s=e;i=1" {
		t.Fatalf("follow: %+v, %v", l, err)
	}
	// A coloured message is a list of bytes, which only we can search.
	e.ssh.answers[sshx.ToolJournal] = sshx.ToolResult{Output: []byte(line(7, "g", `[27,91,51,49,109,114,101,100]`) + line(6, "f", `[27,91,51,49,109,111,107]`))}
	if l, err := e.s.Journal(ctx, e.who, JournalQuery{Unit: "web.service", Priority: 7, Lines: 100, Search: "RED"}); err != nil || len(l.Lines) != 1 || l.Cut {
		t.Fatalf("search: %+v, %v", l, err)
	}
	if ev := e.events(ActionLogs); len(ev) != 1 || !strings.Contains(ev[0], "web.service") {
		t.Errorf("events %v", ev)
	}
	if _, err := e.s.Journal(ctx, e.who, JournalQuery{Priority: 4, Lines: 10, Search: `a"b\`, Since: time.Unix(50, 0)}); err != nil {
		t.Fatal(err)
	}
	c := e.ssh.called(sshx.ToolJournal)
	if a := c[len(c)-1].args; a[0] != "" || a[1] != "" || a[2] != "50" || a[3] != "" || a[4] != "4" || a[7] != `a\"b\\` {
		t.Errorf("arguments %q", a)
	}
	for name, q := range map[string]JournalQuery{
		"unit": {Unit: "-x", Lines: 1}, "priority": {Priority: 8, Lines: 1}, "lines": {Lines: 5000}, "no lines": {},
		"cursor": {Lines: 1, After: "s=1 --file=/etc/shadow"}, "search": {Lines: 1, Search: "a\nb"}, "long search": {Lines: 1, Search: strings.Repeat("x", 201)},
		"time": {Lines: 1, Since: time.Unix(-5, 0)},
	} {
		if _, err := e.s.Journal(ctx, e.who, q); !errors.Is(err, ErrInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestContainerLogs(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeView)
	ctx := t.Context()
	set := func(s string) { e.ssh.answers[sshx.ToolContainerLogs] = sshx.ToolResult{Output: []byte(s)} }
	set("2026-01-01T00:00:02.5Z b\n2026-01-01T00:00:01Z a\x1b[2J\n2026-01-01T00:00:02.5Z c\n")
	l, err := e.s.ContainerLogs(ctx, e.who, ContainerLogQuery{ID: idA, Lines: 10})
	if err != nil || len(l.Lines) != 3 || l.Lines[0].Text != "a" || l.Next != "2026-01-01T00:00:02.5Z 2" {
		t.Fatalf("%+v, %v", l, err)
	}
	// The next answer begins with the last moment again; both lines were seen.
	set("2026-01-01T00:00:02.5Z b\n2026-01-01T00:00:02.5Z c\n2026-01-01T00:00:02.5Z d\n")
	l, err = e.s.ContainerLogs(ctx, e.who, ContainerLogQuery{ID: idA, Lines: 10, After: l.Next})
	if err != nil || len(l.Lines) != 1 || l.Lines[0].Text != "d" || l.Next != "2026-01-01T00:00:02.5Z 3" {
		t.Fatalf("follow: %+v, %v", l, err)
	}
	if c := e.ssh.called(sshx.ToolContainerLogs); c[1].args[2] != "2026-01-01T00:00:02.5Z" {
		t.Errorf("since %q", c[1].args)
	}
	for _, q := range []ContainerLogQuery{{ID: "x", Lines: 1}, {ID: idA}, {ID: idA, Lines: 1, After: "yesterday 1"}, {ID: idA, Lines: 1, Search: "\x00"}} {
		if _, err := e.s.ContainerLogs(ctx, e.who, q); !errors.Is(err, ErrInput) {
			t.Errorf("%+v: %v", q, err)
		}
	}
}

func TestCrontabEdit(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeChange)
	ctx := t.Context()
	e.ssh.tab = "# mine\nPATH=/opt:/bin\n30 2 * * 1 /bin/backup --secret=hunter2\n"
	tab, err := e.s.Crontab(ctx, e.who)
	if err != nil || len(tab.Lines) != 3 || tab.Lines[2].Words != "Every Monday at 02:30" || len(tab.Lines[2].Runs) != 5 || !tab.Editable || tab.Previous != nil {
		t.Fatalf("%+v, %v", tab, err)
	}
	if r := tab.Lines[2].Runs[0]; r.At.Format(time.RFC3339) != "2026-12-28T02:30:00+01:00" || r.Zone != "CET" {
		t.Errorf("first run %+v", r)
	}
	before := e.ssh.tab
	edit := cron.Edit{Op: cron.TurnOff, Index: 2, Old: tab.Lines[2].Raw}
	next, err := e.s.EditCrontab(ctx, e.who, tab.Hash, edit, Confirm{})
	if err != nil || next.Lines[2].Kind != cron.Off || next.Previous == nil || *next.Previous != before {
		t.Fatalf("off: %+v, %v", next, err)
	}
	// The page still shows the old content: nothing is written.
	if _, err := e.s.EditCrontab(ctx, e.who, tab.Hash, edit, Confirm{}); !errors.Is(err, ErrChanged) {
		t.Errorf("stale: %v", err)
	}
	if _, err := e.s.EditCrontab(ctx, e.who, next.Hash, cron.Edit{Op: cron.Add, New: "* * * * * a\nb"}, Confirm{}); !errors.Is(err, ErrInput) {
		t.Errorf("two lines: %v", err)
	}
	if _, err := e.s.UndoCrontab(ctx, e.who, next.Hash, sum("another"), Confirm{}); !errors.Is(err, ErrChanged) {
		t.Errorf("undo of something else: %v", err)
	}
	back, err := e.s.UndoCrontab(ctx, e.who, next.Hash, next.PreviousHash, Confirm{})
	if err != nil || e.ssh.tab != before || back.Hash != tab.Hash {
		t.Fatalf("undo: %q, %v", e.ssh.tab, err)
	}
	for _, ev := range append(e.events(ActionChange), e.events(ActionView)...) {
		if strings.Contains(ev, "hunter2") || strings.Contains(ev, "backup") {
			t.Errorf("an event holds a cron line: %s", ev)
		}
	}
	e.ssh.answers[sshx.ToolCrontabRead] = sshx.ToolResult{Output: []byte("1\n" + framed("You (ops) are not allowed to use this program") + "0\n\nno\n0\n")}
	if tab, err := e.s.Crontab(ctx, e.who); err != nil || tab.Allowed {
		t.Errorf("not allowed: %+v, %v", tab, err)
	}
	e.ssh.answers[sshx.ToolCrontabRead] = sshx.ToolResult{Output: []byte("1\n" + framed("no crontab for ops") + "0\n\nno\n0\n")}
	if tab, err := e.s.Crontab(ctx, e.who); err != nil || !tab.Allowed || len(tab.Lines) != 0 {
		t.Errorf("none yet: %+v, %v", tab, err)
	}
	e.ssh.answers[sshx.ToolCrontabRead] = sshx.ToolResult{Status: 47, Output: []byte("0\n" + framed(""))}
	if _, err := e.s.Crontab(ctx, e.who); !errors.Is(err, ErrNotEditable) {
		t.Errorf("with a NUL: %v", err)
	}
}

func TestSystemCron(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeView)
	e.ssh.answers[sshx.ToolSystemCron] = sshx.ToolResult{Output: []byte(framed("/etc/crontab") + "yes\n" + framed("17 * * * * root run-parts /etc/cron.hourly\n") +
		framed("/etc/cron.d/x\x1b[1m") + "no\n" + framed("") + "@@LRT:dirs@@\n" + framed("/etc/cron.daily/logrotate"))}
	c, err := e.s.SystemCron(t.Context(), e.who)
	if err != nil || len(c.Files) != 2 || c.Files[0].Lines[0].User != "root" || c.Files[1].Readable || c.Files[1].Path != "/etc/cron.d/x" ||
		len(c.Scripts) != 1 || c.Cut {
		t.Fatalf("%+v, %v", c, err)
	}
	// Cut in the middle: what is whole is shown.
	e.ssh.answers[sshx.ToolSystemCron] = sshx.ToolResult{Output: []byte(framed("/etc/crontab") + "yes\n999\nshort@@LRT:dirs@@\n")}
	if c, err := e.s.SystemCron(t.Context(), e.who); err != nil || !c.Cut || len(c.Files) != 0 {
		t.Fatalf("cut: %+v, %v", c, err)
	}
}

func TestConnections(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeView)
	ctx := t.Context()
	for range 3 {
		if _, err := e.s.Overview(ctx, e.who); err != nil {
			t.Fatal(err)
		}
	}
	if e.ssh.connects != 1 {
		t.Errorf("%d connections for one host", e.ssh.connects)
	}
	for i := 2; i <= MaxPerUser; i++ {
		w := e.who
		w.HostID = "h" + strconv.Itoa(i)
		if _, err := e.s.Overview(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
	w := e.who
	w.HostID = "h99"
	if _, err := e.s.Overview(ctx, w); !errors.Is(err, ErrLimit) {
		t.Errorf("one too many: %v", err)
	}
	// A dead connection is replaced for a view.
	e.ssh.mu.Lock()
	e.ssh.errs[sshx.ToolContainers] = sshx.ErrExecRefused
	e.ssh.mu.Unlock()
	if _, _, err := e.s.Containers(ctx, e.who); !errors.Is(err, sshx.ErrExecRefused) || e.ssh.connects != MaxPerUser+1 {
		t.Errorf("dead: %v, %d connections", err, e.ssh.connects)
	}
	e.s.CloseSession("s1")
	if n := len(e.s.conns); n != 0 {
		t.Errorf("%d connections after sign-out", n)
	}
	start, end := 0, 0
	for _, ev := range e.events(ActionSession) {
		if strings.Contains(ev, `"phase":"start"`) {
			start++
		} else {
			end++
		}
	}
	if start != end || start != MaxPerUser+1 {
		t.Errorf("%d starts, %d ends", start, end)
	}
	// Refused logins hold no place.
	e.ssh.errs["connect"] = sshx.ErrAuthFailed
	if _, err := e.s.Overview(ctx, e.who); !errors.Is(err, sshx.ErrAuthFailed) || len(e.s.conns) != 0 {
		t.Errorf("refused: %v", err)
	}
}

func TestIdleConnectionCloses(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeView)
	e.s.cfg.Idle = 10 * time.Millisecond
	if _, err := e.s.Overview(t.Context(), e.who); err != nil {
		t.Fatal(err)
	}
	for range 500 {
		if ev := e.events(ActionSession); len(ev) == 2 && strings.Contains(ev[1], `"reason":"idle"`) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the idle connection stayed open")
}

func TestParseProbe(t *testing.T) {
	t.Parallel()
	base := fmt.Sprintf(probeText, now.Unix()+90)
	p, ok := parseProbe(base, now)
	if !ok || p.skew != 90*time.Second || p.fixed {
		t.Fatalf("%+v, %v", p, ok)
	}
	// A zone file that does not agree with the clock is not believed.
	p, ok = parseProbe(strings.Replace(base, "Europe/Berlin", "Asia/Tokyo", 1), now)
	if !ok || !p.fixed || p.zone != "UTC+01:00" {
		t.Errorf("stale zone: %+v", p)
	}
	p, ok = parseProbe(strings.NewReplacer("/usr/share/zoneinfo/Europe/Berlin", "/etc/localtime", "zonefile=", "zonefile=Europe/Berlin").Replace(base), now)
	if !ok || p.zone != "Europe/Berlin" {
		t.Errorf("zone file: %+v", p)
	}
	if p, _ := parseProbe(strings.Replace(base, "Docker version", "podman version", 1), now); p.docker != DockerAbsent || !p.podman {
		t.Errorf("podman: %+v", p)
	}
	for _, bad := range []string{"", "os=Linux\n", strings.Replace(base, "+0100", "x", 1), base + "os=Linux\n"} {
		if _, ok := parseProbe(bad, now); ok {
			t.Errorf("%.30q was accepted", bad)
		}
	}
}
