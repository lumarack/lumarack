package servertools

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/servertools/cron"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

func stat(pid int, name string, ticks, rss int) string {
	return fmt.Sprintf("%d (%s) S 1 1 1 0 -1 0 0 0 0 0 %d 0 0 0 20 0 1 0 77 1000 %d 1\n", pid, name, ticks, rss)
}

func vitalsText() string {
	return "cpus=4\nuptime=3600.55 100.0\nload=0.12 0.08 0.01 1/200 99\npage=4096\nrestart=yes\nrestartfor=libc6 linux-image\n" +
		"@@LRT:mem@@\nMemTotal: 1000000 kB\nMemAvailable: 400000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n" +
		"@@LRT:disks@@\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 860 100 90% /\n/dev/sda1 1000 860 100 90% /srv/again\n" +
		"/dev/sdb1 5 9 1 10% /broken\n/dev/sdc1 100 10 90 10% /my data\n" +
		"@@LRT:cpu1@@\ncpu 100 0 0 900 0 0 0 0 0 0\n" + stat(1, "systemd", 5, 100) + stat(7, "a (b) c", 10, 25000) + stat(9, "old", 500, 1) +
		"\n@@LRT:owners@@\n/proc/1 root\n/proc/7 www-data\n" +
		"\n@@LRT:cpu2@@\ncpu 150 0 0 1050 0 0 0 0 0 0\n" + stat(1, "systemd", 5, 100) + stat(7, "a (b) c", 50, 25000) +
		strings.Replace(stat(9, "new\x1b[31m", 600, 1), " 77 ", " 99 ", 1) +
		"\n@@LRT:failed@@\n● backup.service loaded failed failed Nightly backup\n@@LRT:known@@\n"
}

func TestVitals(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeView)
	e.ssh.answers[sshx.ToolOverview] = sshx.ToolResult{Output: []byte(vitalsText())}
	v, err := e.s.Vitals(t.Context(), e.who)
	if err != nil {
		t.Fatal(err)
	}
	if v.CPU != 25 || v.Cores != 4 || v.MemUsed != 600000<<10 || v.SwapTotal != 0 || v.Uptime != time.Hour || v.Restart != RestartYes ||
		len(v.RestartFor) != 2 || !v.Since.Equal(now.Add(-time.Hour)) {
		t.Errorf("figures %+v", v)
	}
	// One entry for a device, broken rows left out, a space in a path kept.
	if len(v.Disks) != 2 || v.Disks[0] != (Disk{"/", 1000 << 10, 860 << 10, 90}) || v.Disks[1].Mount != "/my data" {
		t.Errorf("disks %+v", v.Disks)
	}
	// 40 of 200 ticks; a process ID that was used again has no share yet.
	if p := v.Processes; len(p) != 3 || p[0].Name != "a (b) c" || p[0].CPU != 20 || p[0].User != "www-data" || p[0].Memory != 10 ||
		p[2].Name != "new" || p[2].CPU != 0 {
		t.Errorf("processes %+v", p)
	}
	if len(v.Failed) != 1 || v.Failed[0].Name != "backup.service" || !v.FailedKnown {
		t.Errorf("failed %+v", v.Failed)
	}
	// What the host does not say is unknown, not fine.
	empty := "cpus=\n@@LRT:mem@@\n@@LRT:disks@@\n@@LRT:cpu1@@\n@@LRT:owners@@\n@@LRT:cpu2@@\n@@LRT:failed@@\n"
	v, ok := parseVitals(empty)
	if !ok || v.CPU != -1 || v.Cores != -1 || v.MemTotal != -1 || v.Uptime != -1 || v.Restart != RestartUnknown || v.FailedKnown || len(v.Disks) != 0 {
		t.Errorf("an empty answer: %+v, %v", v, ok)
	}
	if _, ok := parseVitals("cpus=4\n"); ok {
		t.Error("an answer that was cut off passed")
	}
}

const planText = "NOTE: This is only a simulation!\n" +
	"Inst libc6 [2.39-0ubuntu8] (2.39-0ubuntu8.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) [x:amd64 ]\n" +
	"Inst curl [8.5.0-2] (8.5.0-3 Ubuntu:24.04/noble-updates [amd64])\nConf curl (8.5.0-3 Ubuntu:24.04/noble-updates [amd64])\n" +
	"Inst libnew (1.0 Debian-Security:12/stable-security [all])\nRemv oldpkg [0.9]\n"

func TestUpdates(t *testing.T) {
	t.Parallel()
	e := sudoEnv(t, ModeChange)
	ctx := t.Context()
	unit := "LoadState=not-found\nActiveState=inactive\nDescription=lumarack-update.service\n"
	history := "\nStart-Date: 2026-12-01  10:00:00\nCommandline: apt-get install -y vim\nInstall: vim:amd64 (9)\nEnd-Date: 2026-12-01  10:00:09\n" +
		"\nStart-Date: 2026-12-02  10:00:00\nCommandline: /usr/bin/apt-get -q -y -o Lumarack::Update=1 -o x install\nUpgrade: a:amd64 (1, 2), b:amd64 (1, 2)\nEnd-Date: 2026-12-02  10:00:09\n"
	answer := func(unit, history string) {
		e.ssh.answers[sshx.ToolUpdates] = sshx.ToolResult{Output: []byte(framed(planText) + "restart=no\nrestartfor=\nlisted=" +
			fmt.Sprint(now.Add(-time.Hour).Unix()) + "\nbroken=\nunits=yes\n@@LRT:unit@@\n" + unit + "@@LRT:history@@\n" + history)}
	}
	answer(unit, history)
	u, err := e.s.Updates(ctx, e.who, false)
	if err != nil {
		t.Fatal(err)
	}
	if !u.Supported || len(u.Packages) != 2 || u.Packages[0].Name != "libc6" || !u.Packages[0].Security || u.Packages[1].Security ||
		u.New != 1 || u.Removed != 1 || !u.Listed.Equal(now.Add(-time.Hour)) || u.Restart != RestartNo || !u.CanInstall ||
		u.Run.State != "done" || u.Run.Packages != 2 {
		t.Errorf("updates %+v", u)
	}
	answer("LoadState=loaded\nActiveState=active\nDescription=Lumarack: install updates\n", history)
	if u, err := e.s.Updates(ctx, e.who, false); err != nil || u.Run.State != "running" || u.Run.Kind != "install" {
		t.Errorf("running: %+v, %v", u.Run, err)
	}
	answer("LoadState=loaded\nActiveState=failed\nExecMainStatus=100\nDescription=Lumarack: refresh the package list\n", history)
	if u, err := e.s.Updates(ctx, e.who, false); err != nil || u.Run.State != "failed" || u.Run.Kind != "refresh" || u.Run.Exit != 100 {
		t.Errorf("failed: %+v, %v", u.Run, err)
	}

	// Without D-Bus systemd says nothing of the unit: an entry without an end is
	// under way only while apt works.
	open := "\nStart-Date: 2026-12-02  10:00:00\nCommandline: /usr/bin/apt-get -q -y -o Lumarack::Update=1 -o x install\nUpgrade: a:amd64 (1, 2)\n"
	for atWork, want := range map[bool]string{true: "running", false: "failed"} {
		if run := parseRun(nil, open, atWork); run.State != want {
			t.Errorf("no end in the history, apt at work %v: %+v", atWork, run)
		}
	}

	plan := strings.TrimSuffix(planText[strings.Index(planText, "Inst"):], "\n")
	e.ssh.answers[sshx.ToolUpdatePlan] = sshx.ToolResult{Output: []byte(strings.TrimSuffix(framed(plan), "\n"))}
	want := []Choice{{"libc6", "2.39-0ubuntu8.7"}}
	p, err := e.s.PlanUpdates(ctx, e.who, want)
	if err != nil || len(p.Packages) != 4 || p.Packages[2].Old != "" || p.Packages[3].New != "" || p.Hash != sum(plan) {
		t.Fatalf("plan %+v, %v", p, err)
	}
	if _, err := e.s.PlanUpdates(ctx, e.who, []Choice{{"libc6", "9"}}); !errors.Is(err, ErrPlanChanged) {
		t.Errorf("a version that is not in the plan: %v", err)
	}
	for _, bad := range []Choice{{"-o", "1"}, {"a b", "1"}, {"a;id", "1"}, {"A", "1"}, {"../x", "1"}, {"a", ""}, {"a", "1-"}, {"a", "1+"}, {"a", "1 2"},
		{"a", "$(id)"}, {"a=b", "1"}, {"^task", "1"}, {"a\nb", "1"}} {
		if _, err := e.s.PlanUpdates(ctx, e.who, []Choice{bad}); !errors.Is(err, ErrInput) {
			t.Errorf("%+v: %v", bad, err)
		}
		if err := e.s.InstallUpdates(ctx, e.who, []Choice{bad}, p.Hash, true, Confirm{}); !errors.Is(err, ErrNeedsRoot) {
			t.Errorf("install %+v: %v", bad, err)
		}
	}
	e.ssh.answers[sshx.ToolUpdatePlan] = sshx.ToolResult{Status: 49, Output: []byte(strings.TrimSuffix(framed(" amber : Breaks: mesa"), "\n"))}
	if c, err := e.s.PlanUpdates(ctx, e.who, want); err != nil || c.Hash != "" || len(c.Conflicts) != 1 || c.Conflicts[0] != "amber : Breaks: mesa" {
		t.Errorf("conflict: %+v, %v", c, err)
	}
	e.ssh.answers[sshx.ToolUpdatePlan] = sshx.ToolResult{Status: 49, Output: []byte("0\n")}
	if _, err := e.s.PlanUpdates(ctx, e.who, want); !errors.Is(err, ErrPlanChanged) {
		t.Errorf("versions that are gone: %v", err)
	}
	e.ssh.answers[sshx.ToolUpdatePlan] = sshx.ToolResult{Output: []byte(strings.TrimSuffix(framed(plan), "\n"))}
	install := func(hash string, removals bool) error {
		return e.s.InstallUpdates(ctx, e.who, want, hash, removals, Confirm{Host: "web-01"})
	}
	if err := install(p.Hash, true); !errors.Is(err, ErrNeedsRoot) {
		t.Errorf("without root: %v", err)
	}
	e.on(t)
	for _, bad := range []Choice{{"-o", "1"}, {"a", "$(id)"}, {"a\nb", "1"}} {
		if err := e.s.InstallUpdates(ctx, e.who, []Choice{bad}, p.Hash, true, Confirm{}); !errors.Is(err, ErrInput) {
			t.Errorf("install %+v: %v", bad, err)
		}
	}
	e.inv.env = "prod"
	if err := e.s.InstallUpdates(ctx, e.who, want, p.Hash, true, Confirm{Host: "prod"}); !errors.Is(err, ErrProdUnconfirmed) {
		t.Errorf("prod: %v", err)
	}
	if err := install(p.Hash, false); !errors.Is(err, ErrRemovals) {
		t.Errorf("unconfirmed removal: %v", err)
	}
	if err := install(sum("another"), true); !errors.Is(err, ErrPlanChanged) {
		t.Errorf("another plan: %v", err)
	}
	if n := len(e.ssh.called(sshx.ToolUpdateInstall)); n != 0 {
		t.Fatalf("%d installations began", n)
	}
	if err := install(p.Hash, true); err != nil {
		t.Fatal(err)
	}
	c := e.ssh.called(sshx.ToolUpdateInstall)[0]
	if c.pw != sudoPassword || strings.Join(c.args, "|") != p.Hash+"|remove|libc6=2.39-0ubuntu8.7|" {
		t.Errorf("call %+v", c.args)
	}
	ev := e.events(ActionChange)
	if last := ev[len(ev)-1]; !strings.Contains(last, `"removed":1`) || !strings.Contains(last, `libc6 2.39-0ubuntu8.7`) || !strings.Contains(last, p.Hash) {
		t.Errorf("event %s", last)
	}
	e.ssh.answers[sshx.ToolUpdateInstall] = sshx.ToolResult{Status: 45}
	if err := install(p.Hash, true); !errors.Is(err, ErrBusy) {
		t.Errorf("a second one: %v", err)
	}
	for off, op := range map[bool]sshx.ToolOp{false: sshx.ToolReboot, true: sshx.ToolPoweroff} {
		if err := e.s.PowerHost(ctx, e.who, off, Confirm{Host: "web-01"}); !errors.Is(err, ErrCritical) {
			t.Errorf("%s without the tick: %v", op, err)
		}
		if err := e.s.PowerHost(ctx, e.who, off, Confirm{Critical: true}); !errors.Is(err, ErrProdUnconfirmed) {
			t.Errorf("%s without the name: %v", op, err)
		}
		if n := len(e.ssh.called(op)); n != 0 {
			t.Errorf("%s ran unconfirmed", op)
		}
		if err := e.s.PowerHost(ctx, e.who, off, Confirm{Host: "web-01", Critical: true}); err != nil || len(e.ssh.called(op)) != 1 {
			t.Errorf("%s: %v", op, err)
		}
	}
}

func TestUpdatesElsewhere(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeChange)
	e.ssh.probe = strings.Replace(e.ssh.probe, "packages=apt-get", "packages=apk", 1)
	if u, err := e.s.Updates(t.Context(), e.who, false); err != nil || u.Supported || u.Manager != "apk" || u.Restart != RestartUnknown {
		t.Errorf("%+v, %v", u, err)
	}
	if err := e.s.RefreshUpdates(t.Context(), e.who, Confirm{}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("refresh: %v", err)
	}
	// A line of a plan that is not understood is not hidden.
	if _, ok := parsePlan("Inst a [1] (2 x [all])\nInst strange\n"); ok {
		t.Error("a plan with an unknown line passed")
	}
}

func TestLogFiles(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeView)
	ctx := t.Context()
	e.ssh.answers[sshx.ToolLogFiles] = sshx.ToolResult{Output: []byte("2\nr120 1700000000.5 /var/log/syslog\x00-9 1700000100.1 /var/log/auth.log\x00" +
		"r5 1.0 /var/log/a.gz\x00r5 1.0 /var/log/wtmp\x00r5 1.0 /etc/shadow\x00r5 1.0 /var/log/../x\x00r5 1.0 /var/log/bad\x1bname\x00r5 1.0 /var/log/cut")}
	l, err := e.s.LogFiles(ctx, e.who)
	if err != nil || len(l.Files) != 4 || l.Files[0].Path != "/var/log/auth.log" || l.Files[0].Readable || !l.Files[1].Readable || l.Files[1].Size != 120 ||
		l.Files[2].Kind != "compressed" || l.Files[3].Kind != "binary" || l.Hidden != 2 || !l.Cut {
		t.Fatalf("%+v, %v", l, err)
	}
	for _, bad := range []string{"/etc/shadow", "/var/log", "/var/log/", "/var/log/../../etc/shadow", "/var/log/./a", "/var/log//a", "/var/log/a/", "var/log/a",
		"/var/log/a\nb", "/var/log/a\x00", "/var/log/\u202ex", "/var/logs/a"} {
		if _, err := e.s.LogFile(ctx, e.who, LogFileQuery{Path: bad, Lines: 10}); !errors.Is(err, ErrInput) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, q := range []LogFileQuery{{Path: "/var/log/a", Lines: 0}, {Path: "/var/log/a", Lines: 5, After: "x"}, {Path: "/var/log/a", Lines: 5, After: "1:-1"},
		{Path: "/var/log/a", Lines: 5, Search: "a\nb"}} {
		if _, err := e.s.LogFile(ctx, e.who, q); !errors.Is(err, ErrInput) {
			t.Errorf("%+v: %v", q, err)
		}
	}
	read := func(q LogFileQuery, status int, out string) (Log, error) {
		e.ssh.answers[sshx.ToolLogFile] = sshx.ToolResult{Status: status, Output: []byte(out)}
		q.Path, q.Lines = "/var/log/syslog", 10
		return e.s.LogFile(ctx, e.who, q)
	}
	for status, want := range map[int]error{42: ErrUnreadable, 43: ErrGone, 44: ErrGone, 47: ErrBinary} {
		if _, err := read(LogFileQuery{}, status, ""); !errors.Is(err, want) {
			t.Errorf("status %d: %v", status, err)
		}
	}
	// An unfinished last line comes with the next answer.
	x, err := read(LogFileQuery{}, 0, "77 24 0\none\x1b[31m\ntwo\nunfinished")
	if err != nil || len(x.Lines) != 2 || x.Lines[0].Text != "one" || x.Next != "77:14" || x.Cut {
		t.Errorf("first: %+v, %v", x, err)
	}
	x, err = read(LogFileQuery{After: x.Next}, 0, "77 30 14\nunfinished line\n")
	if err != nil || len(x.Lines) != 1 || x.Lines[0].Text != "unfinished line" || x.Next != "77:30" {
		t.Errorf("next: %+v, %v", x, err)
	}
	// A rotated file begins again; the cut first line of a long one goes.
	x, err = read(LogFileQuery{After: "77:30"}, 0, "78 4 0\nnew\n")
	if err != nil || len(x.Lines) != 1 || x.Next != "78:4" {
		t.Errorf("rotated: %+v, %v", x, err)
	}
	if x, err = read(LogFileQuery{}, 0, "77 100 90\nhalf\nwhole\n"); err != nil || len(x.Lines) != 1 || x.Lines[0].Text != "whole" || !x.Cut {
		t.Errorf("long: %+v, %v", x, err)
	}
	if x, err = read(LogFileQuery{After: "77:30", Search: "ERR"}, 0, "77 60 30\nan error\nfine\n"); err != nil || len(x.Lines) != 1 {
		t.Errorf("search while following: %+v, %v", x, err)
	}
	if _, err = read(LogFileQuery{}, 0, "77 9 0\n\x01\x02\xff\xfe\x01\x02ab"); !errors.Is(err, ErrBinary) {
		t.Errorf("binary: %v", err)
	}
	for _, bad := range []string{"", "x", "77 5 9\nabc", "77 5\nabc"} {
		if _, err := read(LogFileQuery{}, 0, bad); !errors.Is(err, sshx.ErrToolOutput) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if ev := e.events(ActionLogs); len(ev) != 1 || !strings.Contains(ev[0], `"object":"/var/log/syslog"`) {
		t.Errorf("events %v", ev)
	}
}

func journalLine(at time.Time, pid, msg string) string {
	b, _ := json.Marshal(map[string]string{"__REALTIME_TIMESTAMP": fmt.Sprint(at.UnixMicro()), "_PID": pid, "MESSAGE": msg})
	return string(b) + "\n"
}

func TestLastRuns(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeChange)
	e.ssh.tab = "# Name: Dump\n30 2 * * * /bin/dump\n0 * * * * /bin/check é\n5 5 * * * mail -s 100\\% x%body\n# 1 1 * * * /bin/never\n"
	at := func(h int) time.Time { return now.Add(-time.Duration(h) * time.Hour) }
	e.ssh.answers[sshx.ToolCronRuns] = sshx.ToolResult{Output: []byte(journalLine(at(100), "1", "boot") + "@@LRT:runs@@\n" +
		journalLine(at(1), "501", "(root) CMD (/bin/dump)") +
		journalLine(at(2), "400", "(CRON) error (grandchild #401 failed with exit status 3)") +
		journalLine(at(2), "401", "(ops) CMD (/bin/dump)") +
		journalLine(at(3), "301", `(ops) CMD (/bin/check \303\251)`) +
		journalLine(at(4), "201", "(ops) CMD (mail -s 100% x)") +
		journalLine(at(26), "401", "(ops) CMD (/bin/dump)"))}
	tab, err := e.s.Crontab(t.Context(), e.who)
	if err != nil {
		t.Fatal(err)
	}
	if tab.Lines[0].Kind != cron.NameLine || tab.Lines[1].Name != "Dump" {
		t.Errorf("name %+v", tab.Lines[:2])
	}
	if l := tab.Lines[1].Last; l.State != RunFailed || l.Exit != 3 || !l.At.Equal(at(2)) || !l.Since.Equal(at(100)) {
		t.Errorf("failed %+v", l)
	}
	if a, b := tab.Lines[2].Last, tab.Lines[3].Last; a.State != RunStarted || !a.At.Equal(at(3)) || b.State != RunStarted {
		t.Errorf("started %+v, %+v", a, b)
	}
	if l := tab.Lines[4].Last; l.State != RunNone {
		t.Errorf("never %+v", l)
	}
	// Silence of cron and a journal that cannot be read are both unknown.
	e.ssh.answers[sshx.ToolCronRuns] = sshx.ToolResult{Output: []byte(journalLine(at(100), "1", "boot") + "@@LRT:runs@@\n")}
	if tab, err := e.s.Crontab(t.Context(), e.who); err != nil || tab.Lines[1].Last.State != RunUnknown {
		t.Errorf("silence: %+v, %v", tab.Lines[1].Last, err)
	}
	e.ssh.fail(sshx.ToolCronRuns, sshx.ErrExecTimeout)
	if tab, err := e.s.Crontab(t.Context(), e.who); err != nil || tab.Lines[1].Last.State != RunUnknown {
		t.Errorf("no answer: %+v, %v", tab.Lines[1].Last, err)
	}
}

// TestLargeInstallIsRecorded: hundreds of long names fit both events.
func TestLargeInstallIsRecorded(t *testing.T) {
	t.Parallel()
	e := newEnv(t, ModeChange)
	var plan []string
	var list []Choice
	for i := range 1500 {
		c := Choice{fmt.Sprintf("%s%d", strings.Repeat("long-name", 11), i), strings.Repeat("1.2.3~", 25) + "4"}
		list = append(list, c)
		plan = append(plan, "Inst "+c.Name+" [1] ("+c.Version+" x:1/y [all])")
	}
	text := strings.Join(plan, "\n") + "\nPurg old [1]"
	e.ssh.answers[sshx.ToolUpdatePlan] = sshx.ToolResult{Output: []byte(strings.TrimSuffix(framed(text), "\n"))}
	e.ssh.answers[sshx.ToolUpdateInstall] = sshx.ToolResult{Status: 49}
	if err := e.s.InstallUpdates(t.Context(), e.who, list, sum(text), false, Confirm{}); !errors.Is(err, ErrRemovals) {
		t.Errorf("a purge is a removal: %v", err)
	}
	if err := e.s.InstallUpdates(t.Context(), e.who, list, sum(text), true, Confirm{}); !errors.Is(err, ErrFailed) {
		t.Fatal(err)
	}
	ev := e.events(ActionChange)
	if len(ev) != 2 || !strings.Contains(ev[1], `"packages_more":`) || !strings.Contains(ev[1], `"error":"failed"`) || !strings.Contains(ev[1], `"upgraded":1500`) {
		t.Errorf("%d events: %.300s", len(ev), ev)
	}
}
