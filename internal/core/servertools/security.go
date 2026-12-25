package servertools

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/sshx"
)

// The security check of one host (R0.17, T210): a few questions with an answer
// each, asked by a user, nothing repaired. It is no audit of a host: it knows
// only what it asks, and a host can lie.

// SecurityState is how one question was answered.
type SecurityState string

// States. A question that could not be answered is never a pass.
const (
	SecurityOK      SecurityState = "ok"
	SecurityProblem SecurityState = "problem"
	SecurityUnknown SecurityState = "unknown"
)

// SecurityResult is the answer to one question; the page has its words. Detail
// names what was found. Why is a constant word for an unknown one: "root",
// "missing" (the host has no tool that says it) or "unsupported".
type SecurityResult struct {
	ID     string
	State  SecurityState
	Detail string
	Why    string
}

// SecurityReport is one run.
type SecurityReport struct {
	At      time.Time
	System  string
	AsRoot  bool
	Results []SecurityResult
}

// Questions, in the order of the page.
const (
	CheckRootLogin   = "ssh_root_login"
	CheckPassword    = "ssh_password_login"
	CheckEmptySSH    = "ssh_empty_password"
	CheckSecUpdates  = "security_updates"
	CheckAutoUpdates = "automatic_updates"
	CheckRestart     = "restart"
	CheckOldSystem   = "old_system"
	CheckFirewall    = "firewall"
	CheckPorts       = "open_ports"
	CheckNoPassword  = "account_without_password"
	CheckUID0        = "second_root"
	CheckNoPasswd    = "sudo_without_password" // #nosec G101 -- a question, not a password
	CheckWritable    = "writable_files"
	CheckDocker      = "docker_socket"
	CheckTime        = "time_sync"
	CheckMemory      = "memory_protection"
)

// Security asks the questions. With sudo on, or a root login, it can answer
// those that only root can.
func (s *Service) Security(ctx context.Context, who Caller) (SecurityReport, error) {
	out := SecurityReport{At: s.cfg.Now().UTC()}
	err := s.with(ctx, who, false, func(c *conn) error {
		if !c.probe.linux {
			return ErrUnavailable
		}
		// Each run, not only the first on a connection: who looked for weak
		// spots, and when.
		ev := s.event(c, ActionView)
		ev.Details["tool"], ev.Details["root"] = "security", s.how(c)
		if err := s.append(ctx, ev); err != nil {
			return err
		}
		res, err := s.root(ctx, c, sshx.ToolSecurity, false, nil, nil)
		if err != nil {
			return err
		}
		out.System = c.probe.osName
		var ok bool
		if out.Results, out.AsRoot, ok = judgeSecurity(string(res.Output), out.At); !ok {
			return sshx.ErrToolOutput
		}
		return nil
	})
	if err != nil {
		return SecurityReport{}, err
	}
	sec := SecurityResult{ID: CheckSecUpdates, State: SecurityUnknown, Why: "missing"}
	if u, err := s.Updates(ctx, who, false); err == nil && u.Supported && u.Known && u.HasSecurity && !u.Listed.IsZero() {
		n := 0
		for _, p := range u.Packages {
			if p.Security {
				n++
			}
		}
		switch {
		case n > 0:
			sec = SecurityResult{ID: sec.ID, State: SecurityProblem, Detail: strconv.Itoa(n)}
		case out.At.Sub(u.Listed) > 7*24*time.Hour:
			sec.Why = "old_list"
		default:
			sec = SecurityResult{ID: sec.ID, State: SecurityOK}
		}
	}
	i := slices.IndexFunc(out.Results, func(r SecurityResult) bool { return r.ID == CheckAutoUpdates })
	out.Results = slices.Insert(out.Results, i, sec)
	return out, nil
}

// supportEnds is when the maker's free support of a release ends. Releases it
// does not know are unknown, not fine.
var supportEnds = map[string]string{
	"ubuntu 16.04": "2021-04-30", "ubuntu 18.04": "2023-05-31", "ubuntu 20.04": "2025-05-31", "ubuntu 22.04": "2027-04-30", "ubuntu 24.04": "2029-05-31",
	"ubuntu 24.10": "2025-07-10", "ubuntu 25.04": "2026-01-15", "ubuntu 25.10": "2026-07-31",
	"debian 9": "2022-06-30", "debian 10": "2024-06-30", "debian 11": "2026-08-31", "debian 12": "2028-06-30", "debian 13": "2030-06-30",
	"el 6": "2020-11-30", "el 7": "2024-06-30", "el 8": "2029-05-31", "el 9": "2032-05-31", "el 10": "2035-05-31",
	"centos 7": "2024-06-30", "centos 8": "2024-05-31", "centos 9": "2027-05-31",
	"fedora 40": "2025-05-13", "fedora 41": "2025-12-15", "fedora 42": "2026-05-27",
	"opensuse-leap 15.5": "2024-12-31", "opensuse-leap 15.6": "2026-04-30",
}

func release(id, version string) string {
	major, _, _ := strings.Cut(version, ".")
	switch id {
	case "rhel", "rocky", "almalinux", "ol":
		return "el " + major
	case "centos", "debian", "fedora":
		return id + " " + major
	}
	return id + " " + version
}

// riskyPorts are services that should not answer the whole network: databases
// and tools without a login or without encryption.
var riskyPorts = map[int]string{21: "FTP", 23: "Telnet", 111: "rpcbind", 139: "Windows shares", 445: "Windows shares", 512: "rexec", 513: "rlogin", 514: "rsh",
	873: "rsync", 1433: "SQL Server", 2049: "NFS", 2375: "Docker without a login", 2379: "etcd", 3306: "MySQL", 5432: "PostgreSQL", 5900: "VNC", 5984: "CouchDB",
	6379: "Redis", 8086: "InfluxDB", 9200: "Elasticsearch", 11211: "memcached", 27017: "MongoDB"}

func judgeSecurity(text string, now time.Time) (list []SecurityResult, asRoot, ok bool) {
	sec, ok := sections(text, "ports", "uid0", "writable", "root", "sshconf", "empty", "nopasswd", "filter")
	if !ok || !strings.Contains(sec[8], "done") {
		return nil, false, false
	}
	kv := values(sec[0])
	asRoot = strings.TrimSpace(sec[4]) == "0"
	add := func(id string, st SecurityState, detail, why string) {
		list = append(list, SecurityResult{ID: id, State: st, Detail: detail, Why: why})
	}
	// yes answers a question from a list of what is wrong.
	yes := func(id string, bad []string) {
		if len(bad) > 0 {
			add(id, SecurityProblem, cut(strings.Join(bad, ", "), 300), "")
			return
		}
		add(id, SecurityOK, "", "")
	}
	lines := func(s string) []string {
		out := []string{}
		for l := range strings.Lines(s) {
			if l = short(strings.TrimSpace(l)); l != "" {
				out = append(out, l)
			}
		}
		return out
	}

	conf := map[string]string{}
	for l := range strings.Lines(sec[5]) {
		if f := strings.Fields(strings.ToLower(l)); len(f) >= 2 && conf[f[0]] == "" {
			conf[f[0]] = f[1]
		}
	}
	ssh := func(id, key string, bad func(string) bool) {
		v, known := conf[key]
		switch {
		case kv["sshd"] == "":
			add(id, SecurityUnknown, "", "missing")
		case !known && !asRoot:
			add(id, SecurityUnknown, "", "root")
		case !known:
			add(id, SecurityUnknown, "", "missing")
		case bad(v):
			add(id, SecurityProblem, key+" "+short(v), "")
		default:
			add(id, SecurityOK, key+" "+short(v), "")
		}
	}
	ssh(CheckRootLogin, "permitrootlogin", func(v string) bool { return v == "yes" })
	// Without its own switch off, the interactive method asks for the same
	// password.
	ssh(CheckPassword, "passwordauthentication", func(v string) bool { return v != "no" || conf["kbdinteractiveauthentication"] == "yes" })
	ssh(CheckEmptySSH, "permitemptypasswords", func(v string) bool { return v != "no" })

	switch id := kv["id"]; {
	case id == "ubuntu" || id == "debian":
		if strings.Contains(kv["autoapt"], `"1"`) {
			add(CheckAutoUpdates, SecurityOK, "", "")
		} else {
			add(CheckAutoUpdates, SecurityProblem, "", "")
		}
	case strings.HasPrefix(release(id, kv["version"]), "el ") || id == "centos" || id == "fedora":
		if kv["autodnf"] == "enabled" {
			add(CheckAutoUpdates, SecurityOK, "", "")
		} else {
			add(CheckAutoUpdates, SecurityProblem, "", "")
		}
	default:
		add(CheckAutoUpdates, SecurityUnknown, "", "unsupported")
	}
	switch r, _ := parseRestart(kv); r {
	case RestartYes:
		add(CheckRestart, SecurityProblem, "", "")
	case RestartNo:
		add(CheckRestart, SecurityOK, "", "")
	default:
		add(CheckRestart, SecurityUnknown, "", "missing")
	}
	system := short(kv["name"])
	switch end, known := supportEnds[release(kv["id"], kv["version"])]; {
	case known && now.Format("2006-01-02") > end:
		add(CheckOldSystem, SecurityProblem, system+", "+end, "")
	case known:
		add(CheckOldSystem, SecurityOK, system+", "+end, "")
	case slices.Contains([]string{"arch", "opensuse-tumbleweed", "manjaro", "endeavouros"}, kv["id"]):
		add(CheckOldSystem, SecurityOK, system, "")
	default:
		add(CheckOldSystem, SecurityUnknown, system, "unsupported")
	}

	filter := lines(sec[8])
	count := func(i int) int64 {
		if i < len(filter) {
			return number(filter[i])
		}
		return -1
	}
	switch {
	case kv["ufw"] == "yes":
		add(CheckFirewall, SecurityOK, "ufw", "")
	case kv["firewalld"] == "active":
		add(CheckFirewall, SecurityOK, "firewalld", "")
	case !asRoot:
		add(CheckFirewall, SecurityUnknown, "", "root")
	case count(0) > 0 && count(1) > 0:
		add(CheckFirewall, SecurityOK, "nftables", "")
	case count(2) > 0:
		add(CheckFirewall, SecurityOK, "iptables", "")
	default:
		add(CheckFirewall, SecurityProblem, "", "")
	}
	open, risky := openPorts(sec[1])
	switch {
	case !strings.HasPrefix(sec[1], "known"):
		add(CheckPorts, SecurityUnknown, "", "missing")
	case len(risky) > 0:
		add(CheckPorts, SecurityProblem, cut(strings.Join(risky, ", "), 300), "")
	default:
		add(CheckPorts, SecurityOK, cut(strings.Join(open, ", "), 300), "")
	}
	known := func(id, s string, judge func([]string)) {
		rest, isKnown := strings.CutPrefix(s, "known\n")
		if !isKnown {
			why := "missing"
			if !asRoot {
				why = "root"
			}
			add(id, SecurityUnknown, "", why)
			return
		}
		judge(lines(rest))
	}
	known(CheckNoPassword, sec[6], func(l []string) { yes(CheckNoPassword, l) })
	second := []string{}
	for _, l := range lines(sec[2]) {
		if name, _, _ := strings.Cut(l, ":"); name != "root" {
			second = append(second, name)
		}
	}
	if len(lines(sec[2])) == 0 {
		add(CheckUID0, SecurityUnknown, "", "missing")
	} else {
		yes(CheckUID0, second)
	}
	known(CheckNoPasswd, sec[7], func(l []string) {
		for i := range l {
			if f := strings.Fields(l[i]); len(f) > 0 {
				l[i] = f[0]
			}
		}
		yes(CheckNoPasswd, slices.Compact(l))
	})
	yes(CheckWritable, lines(sec[3]))
	switch f := strings.Fields(kv["socket"]); {
	case len(f) != 3:
		add(CheckDocker, SecurityOK, "", "")
	case strings.HasSuffix(f[0], "2") || strings.HasSuffix(f[0], "3") || strings.HasSuffix(f[0], "6") || strings.HasSuffix(f[0], "7"):
		add(CheckDocker, SecurityProblem, "everybody", "")
	case kv["dockergroup"] != "":
		add(CheckDocker, SecurityProblem, short(strings.ReplaceAll(kv["dockergroup"], ",", ", ")), "")
	default:
		add(CheckDocker, SecurityOK, "", "")
	}
	for _, x := range []struct{ id, value, good string }{{CheckTime, kv["sync"], "yes"}, {CheckMemory, kv["aslr"], "2"}} {
		switch x.value {
		case x.good:
			add(x.id, SecurityOK, "", "")
		case "":
			add(x.id, SecurityUnknown, "", "missing")
		default:
			add(x.id, SecurityProblem, "", "")
		}
	}
	return list, asRoot, true
}

// openPorts reads "ss -Hltn": the ports that answer on other addresses than the
// host's own loopback, and those of them that should not.
func openPorts(text string) (open, risky []string) {
	seen := map[int]bool{}
	var ports []int
	for l := range strings.Lines(text) {
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		i := strings.LastIndexByte(f[3], ':')
		if i < 0 {
			continue
		}
		host, _, _ := strings.Cut(strings.Trim(f[3][:i], "[]"), "%")
		port, err := strconv.Atoi(f[3][i+1:])
		if ip, perr := netip.ParseAddr(host); err != nil || port < 1 || port > 65535 || perr == nil && ip.Unmap().IsLoopback() || seen[port] {
			continue
		}
		seen[port] = true
		ports = append(ports, port)
	}
	slices.Sort(ports)
	for _, p := range ports {
		open = append(open, strconv.Itoa(p))
		if what, bad := riskyPorts[p]; bad {
			risky = append(risky, strconv.Itoa(p)+" ("+what+")")
		}
	}
	return open, risky
}
