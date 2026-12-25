package servertools

import (
	"regexp"
	"strings"
	"time"
)

// What the background checks read (R0.17). They run without a user, over
// sshx.RunCheck; internal/core/alerts judges them. A figure the host did not
// give is -1 or unknown, never fine.

// CheckState is a host's state at one moment.
type CheckState struct {
	// Boot names the time since the last start; CPUTotal and CPUIdle count
	// from it, in ticks.
	Boot              string
	CPUTotal, CPUIdle int64
	MemTotal, MemUsed int64
	Disks             []Disk
	// DisksCut: the host has more than were read.
	DisksCut    bool
	Failed      []string
	FailedKnown bool
	Restart     Restart
}

// ParseCheckState reads the answer of sshx.CheckState.
func ParseCheckState(out string) (CheckState, bool) {
	known := false
	if i := strings.LastIndex(out, "@@LRT:known@@"); i >= 0 {
		out, known = out[:i], true
	}
	sec, ok := sections(out, "mem", "disks", "failed")
	if !ok {
		return CheckState{}, false
	}
	kv := values(sec[0])
	if kv["os"] != "Linux" {
		return CheckState{}, false
	}
	v := Vitals{MemTotal: -1, MemUsed: -1}
	parseMemory(sec[1], &v)
	s := CheckState{Boot: short(kv["boot"]), CPUTotal: -1, MemTotal: v.MemTotal, MemUsed: v.MemUsed, Disks: parseDisks(sec[2]), FailedKnown: known, Failed: []string{}}
	s.DisksCut = len(s.Disks) == maxDisks || strings.Count(strings.TrimSpace(sec[2]), "\n") >= 199
	s.Restart, _ = parseRestart(kv)
	if total, idle, _ := parseStat(kv["cpu"]); total > 0 {
		s.CPUTotal, s.CPUIdle = total, idle
	}
	if known {
		units, err := parseUnits(sec[3] + "@@LRT:files@@\n")
		if err != nil {
			return CheckState{}, false
		}
		for _, u := range units {
			s.Failed = append(s.Failed, u.Name)
		}
	}
	return s, true
}

// CheckSlow is what changes seldom.
type CheckSlow struct {
	// Security counts the waiting security updates of the host's own list, -1
	// when the host cannot say; Listed is how old that list is, -1 if unknown.
	Security int
	Listed   time.Duration
	// CronFailed counts cron's failures of the last day, -1 when unknown.
	CronFailed int
	// CertEnds is the end of the certificate the host serves, zero for none.
	CertEnds time.Time
}

var dnfAdvisory = regexp.MustCompile(`(?m)^\S+ .*\S+-\S+-\S+\.\S+`)

// ParseCheckSlow reads the answer of sshx.CheckSlow.
func ParseCheckSlow(out string) (CheckSlow, bool) {
	sec, ok := sections(out, "security", "cron")
	if !ok {
		return CheckSlow{}, false
	}
	kv := values(sec[0])
	s := CheckSlow{Security: -1, Listed: -1, CronFailed: -1}
	if at, now := number(kv["listed"]), number(kv["now"]); at > 0 && now >= at {
		s.Listed = time.Duration(min(now-at, 1<<31)) * time.Second
	}
	// Without the mark the tool failed, and its silence says nothing.
	updates, said := strings.CutPrefix(strings.TrimLeft(sec[1], "\n"), "known\n")
	if s.Listed >= 0 && said {
		switch kv["packages"] {
		case "apt-get":
			list, ok := parsePlan(updates)
			if !ok {
				break
			}
			s.Security = 0
			for _, p := range list {
				if p.Security && p.Old != "" {
					s.Security++
				}
			}
		case "dnf":
			names := map[string]bool{}
			for _, l := range dnfAdvisory.FindAllString(updates, maxPackages) {
				for _, w := range strings.Fields(l)[1:] {
					if strings.Count(w, "-") >= 2 && strings.Contains(w, ".") {
						// Several versions of one package are one update.
						w = w[:strings.LastIndexByte(w, '-')]
						names[w[:strings.LastIndexByte(w, '-')]] = true
					}
				}
			}
			s.Security = len(names)
		case "zypper":
			s.Security = len(parseZypperList(updates))
		}
	}
	if kv["cron"] == "yes" {
		if n := number(strings.TrimSpace(sec[2])); n >= 0 {
			s.CronFailed = int(min(n, 1<<20))
		}
	}
	if v, ok := strings.CutPrefix(kv["cert"], "notAfter="); ok {
		if at, err := time.Parse("Jan _2 15:04:05 2006 MST", v); err == nil {
			s.CertEnds = at.UTC()
		}
	}
	return s, true
}
