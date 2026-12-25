package servertools

import (
	"errors"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/sshx"
)

// The texts below are what dnf 5 (Fedora 42), dnf 4 (Rocky 9), zypper (Leap
// 15.6, Tumbleweed) and pacman 7 printed.
const (
	dnf5Plan = "Upgrading:\n vim-data noarch 2:9.2.390-1.fc42 updates 10.2 KiB\n replacing vim-data noarch 2:9.2.280-1.fc42 4d50ae1e 10.2 KiB\n" +
		"Installing dependencies:\n new-lib x86_64 1.0-1.fc42 updates 1.7 MiB\n replacing old-lib x86_64 0.9-1.fc42 4d50ae1e 1.7 MiB\n"
	dnf4Plan = "================\nUpgrading:\n a-very-long-package-name-that-needs-a-line-of-its-own\n x86_64 1:3.5.10-1.el9_9 baseos 1.4 M\n" +
		" expat x86_64 2.5.0-9.el9_9.11 baseos 123 k\n replacing oldexpat.x86_64 2.4-1.el9\n\n"
	zypperPlan = `<to-upgrade>
<solvable type="package" name="curl" edition="8.14.1-150600.4.40.1" arch="x86_64" repository="repo-sle-update" edition-old="8.6.0-150600.4.21.1" arch-old="x86_64" summary="A &quot;Tool&quot;">
</to-upgrade>
<to-install>
<solvable type="patch" name="openSUSE-SLE-15.6-2025-3198" edition="1" arch="noarch" repository="repo-sle-update" summary="Security update for curl">
</to-install>
<to-remove>
<solvable type="package" name="libcurl-mini4" edition="8.23.0-3.1" arch="x86_64" repository="@System" summary="Library">
</to-remove>`
	pacmanPlan = "@systemd-libs|263-1|core|libsystemd\n@systemd|263-1|core|nss-myhostname systemd-tools udev\n@dog|0.1.0-9|extra|dog-dns<2"
	state      = "restart=no\nrestartfor=\nunits=yes\n@@LRT:unit@@\nDescription=Lumarack: install updates\nLoadState=loaded\nActiveState=active\nSubState=exited\n" +
		"ExecMainStatus=103\nExecMainExitTimestamp=Thu 2026-12-24 23:14:38 UTC\n@@LRT:config@@\n/etc/ssh/sshd_config.rpmnew\n@@LRT:list@@\n"
)

func managerEnv(t *testing.T, name string) env {
	e := sudoEnv(t, ModeChange)
	e.ssh.probe = strings.Replace(e.ssh.probe, "packages=apt-get", "packages="+name, 1)
	return e
}

func plan(text, more string) sshx.ToolResult {
	return sshx.ToolResult{Output: []byte(strings.TrimSuffix(framed(text), "\n") + more)}
}

func TestDnfUpdates(t *testing.T) {
	t.Parallel()
	e := managerEnv(t, "dnf")
	ctx := t.Context()
	e.ssh.answers[sshx.ToolDnfUpdates] = sshx.ToolResult{Output: []byte("listed=1700000000\nknown=yes\n" + state +
		"vim-minimal|2:9.2.390-1.fc42|x86_64|updates\nexpat|2.5.0-9.el9|x86_64|baseos\nbad;id|1-1|x86_64|x\n" +
		"@@LRT:security@@\nknown\nName Type Severity Package Issued\nFEDORA-1 security Moderate vim-minimal-2:9.2.390-1.fc42.x86_64 2026-05-07\n" +
		"@@LRT:installed@@\nvim-minimal|x86_64|2:9.2.280-1.fc42\n")}
	u, err := e.s.Updates(ctx, e.who, false)
	if err != nil {
		t.Fatal(err)
	}
	if !u.Supported || !u.Known || !u.HasSecurity || !u.RootPlan || u.Mode != ModePackages || len(u.Packages) != 2 ||
		u.Packages[0] != (Package{Name: "vim-minimal.x86_64", Old: "2:9.2.280-1.fc42", New: "2:9.2.390-1.fc42", Security: true, Origin: "updates"}) ||
		u.Packages[1].Security || len(u.ConfigFiles) != 1 || u.Run.State != "done" || !u.Run.Again || u.Run.Ended == "" {
		t.Errorf("updates %+v", u)
	}
	e.ssh.answers[sshx.ToolDnfPlan] = plan(dnf5Plan, "")
	want := []Choice{{"vim-data.noarch", "2:9.2.390-1.fc42"}}
	if _, err := e.s.PlanUpdates(ctx, e.who, want); !errors.Is(err, ErrNeedsRoot) {
		t.Errorf("a plan without root: %v", err)
	}
	e.on(t)
	p, err := e.s.PlanUpdates(ctx, e.who, want)
	if err != nil || len(p.Packages) != 3 || p.Packages[0].Old != "2:9.2.280-1.fc42" || p.Packages[1].Old != "" ||
		p.Packages[2] != (Package{Name: "old-lib.x86_64", Old: "0.9-1.fc42"}) || p.Hash == "" {
		t.Fatalf("plan %+v, %v", p, err)
	}
	if c := e.ssh.called(sshx.ToolDnfPlan)[0]; strings.Join(c.args, "|") != "vim-data-2:9.2.390-1.fc42.noarch|" {
		t.Errorf("asked %q", c.args)
	}
	for _, bad := range []Choice{{"vim", "1-1"}, {"-x.noarch", "1-1"}, {"a*.noarch", "1-1"}, {"a.noarch", "1 2"}, {"a.noarch", "$(id)"}, {"a.noarch", "-1"},
		{"a.no\nx", "1-1"}, {"@group.noarch", "1-1"}, {"/etc/x.noarch", "1-1"}} {
		if _, err := e.s.PlanUpdates(ctx, e.who, []Choice{bad}); !errors.Is(err, ErrInput) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if err := e.s.InstallUpdates(ctx, e.who, want, p.Hash, false, Confirm{Host: "web-01"}); !errors.Is(err, ErrRemovals) {
		t.Errorf("a replaced package without its tick: %v", err)
	}
	if err := e.s.InstallUpdates(ctx, e.who, want, p.Hash, true, Confirm{Host: "web-01"}); err != nil {
		t.Fatal(err)
	}
	if c := e.ssh.called(sshx.ToolDnfInstall)[0]; strings.Join(c.args, "|") != p.Hash+"|vim-data-2:9.2.390-1.fc42.noarch|" || c.pw != sudoPassword {
		t.Errorf("install %q", c.args)
	}
	list, _, ok := parseDnfPlan(dnf4Plan)
	if !ok || len(list) != 3 || list[0].New != "1:3.5.10-1.el9_9" || list[1].Name != "expat.x86_64" || list[2] != (Package{Name: "oldexpat.x86_64", Old: "2.4-1.el9"}) {
		t.Errorf("dnf 4: %+v, %v", list, ok)
	}
	for _, bad := range []string{"", "Upgrading:\n", "a x86_64 1-1 r 1 k\n", "Skipping packages:\n a x86_64 1-1 r 1 k\n", "Upgrading:\n a x86_64 1-1 r\n"} {
		if _, _, ok := parseDnfPlan(bad); ok {
			t.Errorf("%q passed for a plan", bad)
		}
	}
}

func TestZypperUpdates(t *testing.T) {
	t.Parallel()
	e := managerEnv(t, "zypper")
	ctx := t.Context()
	list := `<update kind="patch" name="openSUSE-SLE-15.6-2025-3198" edition="1" arch="noarch" status="needed" category="security" severity="important"><summary>Security update for curl</summary><description>x` + "\n"
	answer := func(full, list string) {
		e.ssh.answers[sshx.ToolZypperUpdates] = sshx.ToolResult{Output: []byte("listed=1700000000\nfull=" + full + "\nknown=yes\n" + state + list)}
	}
	answer("no", list+"<update broken\n")
	u, err := e.s.Updates(ctx, e.who, false)
	if err != nil || u.Mode != ModePatches || !u.HasSecurity || len(u.Packages) != 1 || !u.Packages[0].Security || u.Packages[0].Origin != "Security update for curl" {
		t.Errorf("patches %+v, %v", u, err)
	}
	answer("yes", `<update kind="package" name="curl" edition="2-1" edition-old="1-1"/>`+"\n")
	if u, err = e.s.Updates(ctx, e.who, false); err != nil || u.Mode != ModeFull || u.HasSecurity || len(u.Packages) != 1 || u.Packages[0].Old != "1-1" {
		t.Errorf("rolling %+v, %v", u, err)
	}
	e.on(t)
	e.ssh.answers[sshx.ToolZypperPlan] = plan(zypperPlan, "\n")
	p, err := e.s.PlanUpdates(ctx, e.who, []Choice{{"openSUSE-SLE-15.6-2025-3198", "1"}})
	if err != nil || len(p.Packages) != 2 || p.Packages[0].Old != "8.6.0-150600.4.21.1" || p.Packages[1].New != "" || p.Packages[1].Old != "8.23.0-3.1" {
		t.Errorf("plan %+v, %v", p, err)
	}
	if _, err := e.s.PlanUpdates(ctx, e.who, []Choice{{"another", "1"}}); !errors.Is(err, ErrPlanChanged) {
		t.Errorf("a patch that is not in the plan: %v", err)
	}
	for _, bad := range []string{"", "<to-install>\n", "<solvable name=\"x\">", "<to-install>\n<other>\n</to-install>"} {
		if _, _, ok := parseZypperPlan(bad); ok {
			t.Errorf("%q passed for a plan", bad)
		}
	}
}

func TestPacmanUpdates(t *testing.T) {
	t.Parallel()
	e := managerEnv(t, "pacman")
	ctx := t.Context()
	e.ssh.answers[sshx.ToolPacmanUpdates] = sshx.ToolResult{Output: []byte("listed=1700000000\nfull=yes\nknown=yes\n" + state +
		"base 3-3 -> 3-4\nlinux 1 -> 2 [ignored]\nnonsense\n")}
	u, err := e.s.Updates(ctx, e.who, false)
	if err != nil || u.Mode != ModeFull || u.HasSecurity || len(u.Packages) != 1 || u.Packages[0].Old != "3-3" {
		t.Errorf("updates %+v, %v", u, err)
	}
	if _, err := e.s.Updates(ctx, e.who, true); !errors.Is(err, ErrNeedsRoot) {
		t.Errorf("fresh without root: %v", err)
	}
	e.on(t)
	if _, err := e.s.Updates(ctx, e.who, true); err != nil {
		t.Errorf("fresh: %v", err)
	}
	if c := e.ssh.called(sshx.ToolPacmanUpdates); c[len(c)-1].args[0] != "fresh" || c[0].args[0] != "" {
		t.Errorf("calls %+v", c)
	}
	// Never a list without the upgrade, never a single package.
	if err := e.s.RefreshUpdates(ctx, e.who, Confirm{Host: "web-01"}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a bare refresh: %v", err)
	}
	if _, err := e.s.PlanUpdates(ctx, e.who, []Choice{{"base", "3-4"}}); !errors.Is(err, ErrInput) {
		t.Errorf("a single package: %v", err)
	}
	e.ssh.answers[sshx.ToolPacmanPlan] = plan(pacmanPlan, "\n@@LRT:installed@@\nsystemd 262-1\nsystemd-libs 262-1\ndog-dns 1-1\n")
	p, err := e.s.PlanUpdates(ctx, e.who, nil)
	if err != nil || len(p.Packages) != 4 || p.Packages[0].Old != "262-1" || p.Packages[3] != (Package{Name: "dog-dns", Old: "1-1"}) {
		t.Fatalf("plan %+v, %v", p, err)
	}
	if err := e.s.InstallUpdates(ctx, e.who, nil, p.Hash, false, Confirm{Host: "web-01"}); !errors.Is(err, ErrRemovals) {
		t.Errorf("a replaced package without its tick: %v", err)
	}
	if err := e.s.InstallUpdates(ctx, e.who, nil, p.Hash, true, Confirm{Host: "web-01"}); err != nil {
		t.Error(err)
	}
	e.ssh.answers[sshx.ToolPacmanPlan] = plan("@a|1-1|core|\n:: a and b are in conflict. Remove b? [y/N]", "\n@@LRT:installed@@\n")
	if p, err := e.s.PlanUpdates(ctx, e.who, nil); err != nil || p.Hash != "" || len(p.Conflicts) != 1 {
		t.Errorf("a conflict: %+v, %v", p, err)
	}
}
