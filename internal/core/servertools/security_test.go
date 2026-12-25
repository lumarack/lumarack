package servertools

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/sshx"
)

const securityText = "id=ubuntu\nversion=24.04\nname=Ubuntu 24.04 LTS\nrestart=no\nrestartfor=\naslr=2\nsync=yes\nufw=no\nfirewalld=inactive\nsocket=660 root docker\n" +
	"dockergroup=ops\nsshd=/usr/sbin/sshd\nautoapt=APT::Periodic::Unattended-Upgrade \"1\";\nautodnf=\n@@LRT:ports@@\nknown\n" +
	"LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::]:22 [::]:*\nLISTEN 0 5 127.0.0.1:5432 0.0.0.0:*\nLISTEN 0 5 [::1]:6379 [::]:*\nLISTEN 0 5 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 5 *:3306 *:*\n" +
	"@@LRT:uid0@@\nroot:0\ntoor:0\n@@LRT:writable@@\n/etc/cron.d/x\n@@LRT:root@@\n0\n@@LRT:sshconf@@\npermitrootlogin without-password\npasswordauthentication no\nkbdinteractiveauthentication yes\npermitemptypasswords no\n" +
	"@@LRT:empty@@\nknown\n@@LRT:nopasswd@@\nknown\nops ALL=(ALL) NOPASSWD: ALL\n@@LRT:filter@@\n0\n0\n3\ndone\n"

func TestSecurity(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	want := func(text string, states map[string]string) {
		t.Helper()
		list, _, ok := judgeSecurity(text, at)
		if !ok || len(list) != 15 {
			t.Fatalf("%d results, %v", len(list), ok)
		}
		for _, r := range list {
			if s, asked := states[r.ID]; asked && s != strings.TrimSuffix(string(r.State)+":"+r.Detail+r.Why, ":") {
				t.Errorf("%s: %s %q %s, want %s", r.ID, r.State, r.Detail, r.Why, s)
			}
		}
	}
	want(securityText, map[string]string{CheckRootLogin: "ok:permitrootlogin without-password", CheckPassword: "problem:passwordauthentication no", CheckEmptySSH: "ok:permitemptypasswords no",
		CheckAutoUpdates: "ok", CheckRestart: "ok", CheckOldSystem: "ok:Ubuntu 24.04 LTS, 2029-05-31", CheckFirewall: "ok:iptables", CheckPorts: "problem:3306 (MySQL)",
		CheckNoPassword: "ok", CheckUID0: "problem:toor", CheckNoPasswd: "problem:ops", CheckWritable: "problem:/etc/cron.d/x", CheckDocker: "problem:ops", CheckTime: "ok", CheckMemory: "ok"})
	// Without root, what only root can read is unknown, never fine.
	plain := strings.NewReplacer("@@LRT:root@@\n0\n", "@@LRT:root@@\n1000\n", "permitrootlogin without-password\npasswordauthentication no\nkbdinteractiveauthentication yes\npermitemptypasswords no\n", "",
		"@@LRT:empty@@\nknown\n", "@@LRT:empty@@\n", "known\nops ALL=(ALL) NOPASSWD: ALL\n", "", "0\n0\n3\ndone", "0\n0\n0\ndone").Replace(securityText)
	want(plain, map[string]string{CheckRootLogin: "unknown:root", CheckPassword: "unknown:root", CheckEmptySSH: "unknown:root", CheckFirewall: "unknown:root",
		CheckNoPassword: "unknown:root", CheckNoPasswd: "unknown:root"})
	old := strings.NewReplacer("id=ubuntu\nversion=24.04", "id=debian\nversion=11", "aslr=2", "aslr=0", "sync=yes", "sync=", "known\nLISTEN", "LISTEN", "0\n0\n3\ndone", "0\n0\n0\ndone").Replace(securityText)
	want(old, map[string]string{CheckOldSystem: "problem:Ubuntu 24.04 LTS, 2026-08-31", CheckMemory: "problem", CheckTime: "unknown:missing", CheckPorts: "unknown:missing", CheckFirewall: "problem"})
	want(strings.Replace(securityText, "id=ubuntu", "id=somethingelse", 1), map[string]string{CheckOldSystem: "unknown:Ubuntu 24.04 LTSunsupported", CheckAutoUpdates: "unknown:unsupported"})
	for _, bad := range []string{"", strings.TrimSuffix(securityText, "done\n")} { // cut off: no pass by silence
		if _, _, ok := judgeSecurity(bad, at); ok {
			t.Error("a cut answer passed")
		}
	}

	e := newEnv(t, ModeView)
	e.ssh.answers[sshx.ToolSecurity] = sshx.ToolResult{Output: []byte(securityText)}
	r, err := e.s.Security(t.Context(), e.who)
	if err != nil || len(r.Results) != 16 || r.Results[3].ID != CheckSecUpdates {
		t.Fatalf("%+v, %v", r, err)
	}
	if ev := e.events(ActionView); len(ev) == 0 || !strings.Contains(ev[0], `"tool":"security"`) || strings.Contains(strings.Join(ev, ""), "toor") {
		t.Errorf("events %v", ev)
	}
	off := newEnv(t, ModeOff)
	if _, err := off.s.Security(t.Context(), off.who); !errors.Is(err, ErrDisabled) {
		t.Errorf("with the tools off: %v", err)
	}
}
