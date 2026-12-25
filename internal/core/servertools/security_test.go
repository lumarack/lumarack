package servertools

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/sshx"
)

const securityText = "id=ubuntu\nversion=24.04\nname=Ubuntu 24.04 LTS\nrestart=no\nrestartfor=\naslr=2\nsync=yes\nufw=no\nfirewalld=inactive\nsocket=660 root docker\n" +
	"dockergroup=ops\nsshd=/usr/sbin/sshd\nautoapt=APT::Periodic::Unattended-Upgrade \"1\";\nautodnf=\n@@LRT:ports@@\nknown\n" +
	"LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::]:22 [::]:*\nLISTEN 0 5 127.0.0.1:5432 0.0.0.0:*\nLISTEN 0 5 [::1]:6379 [::]:*\nLISTEN 0 5 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 5 *:3306 *:*\n" +
	"@@LRT:uid0@@\nroot:0\ntoor:0\n@@LRT:writable@@\nknown\n/etc/cron.d/x\n@@LRT:root@@\n0\n@@LRT:sshconf@@\npermitrootlogin without-password\npasswordauthentication no\nkbdinteractiveauthentication yes\npermitemptypasswords no\n" +
	"@@LRT:empty@@\nknown\n@@LRT:nopasswd@@\nknown\nops ALL=(ALL) NOPASSWD: ALL\n@@LRT:nft@@\nknown\n\n@@LRT:iptables@@\nknown\n-P INPUT DROP\n\ndone\n"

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
		"@@LRT:empty@@\nknown\n", "@@LRT:empty@@\n", "known\nops ALL=(ALL) NOPASSWD: ALL\n", "", "-P INPUT DROP", "-P INPUT ACCEPT").Replace(securityText)
	want(plain, map[string]string{CheckRootLogin: "unknown:root", CheckPassword: "unknown:root", CheckEmptySSH: "unknown:root", CheckFirewall: "unknown:root",
		CheckNoPassword: "unknown:root", CheckNoPasswd: "unknown:root"})
	want(strings.Replace(securityText, "ops ALL=(ALL) NOPASSWD: ALL", "Defaults !authenticate\nDefaults:%wheel env_reset, !authenticate\nDefaults:bob authenticate", 1), map[string]string{CheckNoPasswd: "problem:everybody, %wheel"})
	want(strings.Replace(securityText, "ops ALL=(ALL) NOPASSWD: ALL", "Defaults env_keep += \""+strings.Repeat("LONG_NAME ", 60)+"\", !authenticate", 1), map[string]string{CheckNoPasswd: "problem:everybody"})
	want(strings.Replace(securityText, "ops ALL=(ALL) NOPASSWD: ALL", "Defaults authenticate", 1), map[string]string{CheckNoPasswd: "ok"})
	old := strings.NewReplacer("id=ubuntu\nversion=24.04", "id=debian\nversion=11", "aslr=2", "aslr=0", "sync=yes", "sync=", "known\nLISTEN", "LISTEN", "-P INPUT DROP", "-P INPUT ACCEPT").Replace(securityText)
	want(old, map[string]string{CheckOldSystem: "problem:Ubuntu 24.04 LTS, 2026-08-31", CheckMemory: "problem", CheckTime: "unknown:missing", CheckPorts: "unknown:missing", CheckFirewall: "problem"})
	want(strings.Replace(securityText, "id=ubuntu", "id=somethingelse", 1), map[string]string{CheckOldSystem: "unknown:Ubuntu 24.04 LTSunsupported", CheckAutoUpdates: "unknown:unsupported"})
	want(strings.NewReplacer("permitemptypasswords no\n", "permitemptypasswords no\nmatch yes\n", "\nsocket=660 root docker", "\nsocket=unknown", "@@LRT:writable@@\nknown\n", "@@LRT:writable@@\n").Replace(securityText),
		map[string]string{CheckRootLogin: "unknown:match", CheckEmptySSH: "unknown:match", CheckDocker: "unknown:missing", CheckWritable: "unknown:missing"})
	const chain = "table %s filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy %s;\n%s\t}\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n"
	for name, tc := range map[string]struct {
		nft, ipt string
		rules    bool
		closed   string
	}{
		"nothing":           {"", "-P INPUT ACCEPT\n", false, ""},
		"only forwarding":   {fmt.Sprintf(chain, "ip", "accept", ""), "", false, ""},
		"policy":            {fmt.Sprintf(chain, "inet", "drop", "\t\ttcp dport 22 accept\n"), "", true, "nftables"},
		"only IPv6":         {fmt.Sprintf(chain, "ip6", "drop", ""), "", false, ""},
		"a last rule":       {fmt.Sprintf(chain, "inet", "accept", "\t\ttcp dport 22 accept\n\t\tcounter packets 1 bytes 60 reject with icmpx admin-prohibited\n"), "", true, "nftables"},
		"fail2ban, nft":     {fmt.Sprintf(chain, "inet", "accept", "\t\ttcp dport 22 ip saddr @addr-set-sshd reject with icmp port-unreachable\n"), "", true, ""},
		"fail2ban":          {"", "-P INPUT ACCEPT\n-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\n", true, ""},
		"iptables, a last":  {"", "-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n", true, "iptables"},
		"iptables, open":    {"", "-P INPUT DROP\n-A INPUT -j ACCEPT\n-A INPUT -j DROP\n", true, ""},
		"nftables, open":    {fmt.Sprintf(chain, "inet", "drop", "\t\tcounter packets 9 bytes 720 accept\n\t\tdrop\n"), "", true, ""},
		"iptables, a word":  {"", "-P INPUT DROP\n-A INPUT -m comment --comment \"for now\" -j ACCEPT\n", true, ""},
		"nftables, a word":  {fmt.Sprintf(chain, "inet", "drop", "\t\taccept comment \"x\"\n"), "", true, ""},
		"a log, one drop":   {fmt.Sprintf(chain, "inet", "accept", "\t\tlog group 0 ip saddr 1.2.3.4 drop\n"), "", true, ""},
		"iptables, all TCP": {"", "-P INPUT DROP\n-A INPUT -p tcp -j ACCEPT\n", true, ""},
		"iptables, all new": {"", "-P INPUT DROP\n-A INPUT -m conntrack --ctstate NEW -j ACCEPT\n", true, ""},
		"iptables, a chain": {"", "-P INPUT DROP\n-A INPUT -j mine\n", true, ""},
		"iptables, not one": {"", "-P INPUT DROP\n-A INPUT ! -s 10.0.0.1/32 -j ACCEPT\n", true, ""},
		"iptables, a trick": {"", "-P INPUT DROP\n-A INPUT -p tcp -m comment --comment \"for --dport 22 only\" -j ACCEPT\n", true, ""},
		"iptables, common":  {"", "-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -p icmp -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -j ACCEPT\n-A INPUT -j LOG --log-prefix \"in \"\n", true, "iptables"},
		"nftables, all TCP": {fmt.Sprintf(chain, "inet", "drop", "\t\tmeta l4proto tcp accept\n"), "", true, ""},
		"nftables, all new": {fmt.Sprintf(chain, "inet", "drop", "\t\tct state new accept\n"), "", true, ""},
		"nftables, a chain": {fmt.Sprintf(chain, "inet", "drop", "\t\tjump mine\n"), "", true, ""},
		"nftables, common":  {fmt.Sprintf(chain, "inet", "drop", "\t\tct state vmap { invalid : drop, established : accept, related : accept }\n\t\tct state { established, related } accept\n\t\tiifname \"lo\" accept\n\t\ttcp dport { 22, 443 } ct state new accept\n\t\tmeta l4proto icmp accept\n"), "", true, "nftables"},
		"nftables, a map":   {fmt.Sprintf(chain, "inet", "drop", "\t\tct state vmap { established : accept, new : accept }\n"), "", true, ""},
		"iptables, a guard": {"", "-P INPUT ACCEPT\n-A INPUT -s 10.0.0.1/32 -j DROP\n", true, ""},
	} {
		if rules, closed := inputFilter(tc.nft, tc.ipt); rules != tc.rules || closed != tc.closed {
			t.Errorf("%s: %v %q", name, rules, closed)
		}
	}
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
