package servertools

import (
	"cmp"
	"context"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/sshx"
)

// Restart says whether the system asks for a restart.
type Restart string

// Unknown: nothing on the host would say so.
const (
	RestartYes     Restart = "yes"
	RestartNo      Restart = "no"
	RestartUnknown Restart = "unknown"
)

// Vitals are the figures of the host page (R0.16): one reading, taken when a
// user asks for it. What the host did not say is -1 or empty, never zero.
type Vitals struct {
	// CPU is the share of all cores in use over one second, in percent.
	CPU                 float64
	Cores               int64
	Load                string
	MemTotal, MemUsed   int64
	SwapTotal, SwapUsed int64
	Uptime              time.Duration
	Since               time.Time // when it started, on the host's clock
	Disks               []Disk
	Processes           []Process
	// Failed are the services that failed; FailedKnown: they could be asked for.
	Failed      []Unit
	FailedKnown bool
	Restart     Restart
	RestartFor  []string
}

// Disk is a local file system. Sizes are bytes.
type Disk struct {
	Mount       string
	Total, Used int64
	// Percent is how full it is for ordinary users, as df says it.
	Percent int
}

// Process is one of the busiest processes: by name, never its command line.
type Process struct {
	PID        int64
	Name, User string
	// CPU and Memory are shares of the whole host, in percent.
	CPU, Memory float64
}

const (
	maxDisks     = 40
	maxProcesses = 8
)

// Vitals reads the host's figures.
func (s *Service) Vitals(ctx context.Context, who Caller) (Vitals, error) {
	var v Vitals
	err := s.with(ctx, who, false, func(c *conn) error {
		if !c.probe.linux {
			return ErrUnavailable
		}
		if err := s.viewed(ctx, c, "overview"); err != nil {
			return err
		}
		res, err := s.run(ctx, c, sshx.ToolOverview, nil, nil)
		if err != nil {
			return err
		}
		var ok bool
		if v, ok = parseVitals(string(res.Output)); !ok {
			return sshx.ErrToolOutput
		}
		if v.Uptime > 0 {
			v.Since = s.hostNow(c).Add(-v.Uptime).In(c.probe.loc)
		}
		return nil
	})
	return v, err
}

// sections cuts an answer at its marks, which must come in this order.
func sections(out string, marks ...string) ([]string, bool) {
	list := make([]string, 0, len(marks)+1)
	for _, m := range marks {
		before, after, ok := strings.Cut(out, "@@LRT:"+m+"@@\n")
		if !ok {
			return nil, false
		}
		list = append(list, before)
		out = after
	}
	return append(list, out), true
}

// values reads "key=value" lines.
func values(text string) map[string]string {
	kv := map[string]string{}
	for line := range strings.Lines(text) {
		if k, v, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "="); ok {
			if _, dup := kv[k]; !dup {
				kv[k] = v
			}
		}
	}
	return kv
}

func number(v string) int64 {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || n > 1<<60 {
		return -1
	}
	return n
}

func parseVitals(out string) (Vitals, bool) {
	// The last section is absent on a host without systemd.
	known := false
	if i := strings.LastIndex(out, "@@LRT:known@@"); i >= 0 {
		out, known = out[:i], true
	}
	sec, ok := sections(out, "mem", "disks", "cpu1", "owners", "cpu2", "failed")
	if !ok {
		return Vitals{}, false
	}
	kv := values(sec[0])
	v := Vitals{CPU: -1, Cores: number(kv["cpus"]), MemTotal: -1, MemUsed: -1, SwapTotal: -1, SwapUsed: -1, Uptime: -1,
		Disks: []Disk{}, Processes: []Process{}, Failed: []Unit{}, FailedKnown: known}
	v.Restart, v.RestartFor = parseRestart(kv)
	if f := strings.Fields(kv["load"]); len(f) >= 3 {
		v.Load = short(strings.Join(f[:3], " "))
	}
	if f := strings.Fields(kv["uptime"]); len(f) > 0 {
		if sec, err := strconv.ParseFloat(f[0], 64); err == nil && sec >= 0 && sec < 1<<32 {
			v.Uptime = time.Duration(sec) * time.Second
		}
	}
	parseMemory(sec[1], &v)
	v.Disks = parseDisks(sec[2])
	parseProcesses(sec[3], sec[4], sec[5], number(kv["page"]), &v)
	if known {
		v.Failed, _ = parseUnits(sec[6] + "@@LRT:files@@\n")
	}
	return v, true
}

// parseRestart reads what toolRestart printed.
func parseRestart(kv map[string]string) (Restart, []string) {
	pkgs := []string{}
	for _, p := range strings.Fields(kv["restartfor"]) {
		if len(pkgs) < 30 {
			pkgs = append(pkgs, short(p))
		}
	}
	return one(kv["restart"], RestartUnknown, RestartYes, RestartNo), pkgs
}

func parseMemory(text string, v *Vitals) {
	kib := map[string]int64{}
	for line := range strings.Lines(text) {
		if k, rest, ok := strings.Cut(line, ":"); ok {
			if f := strings.Fields(rest); len(f) == 2 && f[1] == "kB" {
				if n := number(f[0]); n >= 0 && n < 1<<50 {
					kib[k] = n
				}
			}
		}
	}
	total, ok1 := kib["MemTotal"]
	avail, ok2 := kib["MemAvailable"]
	if ok1 && ok2 && total > 0 && avail <= total {
		v.MemTotal, v.MemUsed = total<<10, (total-avail)<<10
	}
	swap, ok1 := kib["SwapTotal"]
	free, ok2 := kib["SwapFree"]
	if ok1 && ok2 && free <= swap {
		v.SwapTotal, v.SwapUsed = swap<<10, (swap-free)<<10
	}
}

// parseDisks reads df -kP. A device mounted in several places counts once, at
// its shortest path.
func parseDisks(text string) []Disk {
	type row struct {
		dev string
		Disk
	}
	var rows []row
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) < 6 || !strings.HasSuffix(f[4], "%") {
			continue
		}
		total, used := number(f[1]), number(f[2])
		pct, err := strconv.Atoi(strings.TrimSuffix(f[4], "%"))
		mount := strings.Join(f[5:], " ")
		if total <= 0 || total >= 1<<50 || used < 0 || used > total || err != nil || pct < 0 || pct > 100 || !path.IsAbs(mount) {
			continue
		}
		rows = append(rows, row{f[0], Disk{Mount: short(mount), Total: total << 10, Used: used << 10, Percent: pct}})
	}
	slices.SortStableFunc(rows, func(a, b row) int { return cmp.Compare(len(a.Mount), len(b.Mount)) })
	seen := map[string]bool{}
	list := []Disk{}
	for _, r := range rows {
		if strings.HasPrefix(r.dev, "/") && seen[r.dev] || len(list) == maxDisks {
			continue
		}
		seen[r.dev] = true
		list = append(list, r.Disk)
	}
	return list
}

// procStat is what one line of /proc/PID/stat says.
type procStat struct {
	name       string
	start      int64
	ticks, rss int64
}

// parseStat reads the first line of /proc/stat and the processes' lines.
func parseStat(text string) (total, idle int64, procs map[int64]procStat) {
	procs = map[int64]procStat{}
	total = -1
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if f := strings.Fields(line); len(f) >= 6 && f[0] == "cpu" {
			total = 0
			for i, x := range f[1:min(len(f), 9)] {
				n := number(x)
				if n < 0 || n > 1<<55 {
					return -1, 0, procs
				}
				total += n
				if i == 3 || i == 4 {
					idle += n
				}
			}
			continue
		}
		// "PID (name) state ...": the name may hold spaces and parentheses.
		open, end := strings.IndexByte(line, '('), strings.LastIndexByte(line, ')')
		if open < 1 || end < open {
			continue
		}
		pid, f := number(strings.TrimSpace(line[:open])), strings.Fields(line[end+1:])
		if pid < 1 || len(f) < 22 {
			continue
		}
		user, sys, start, rss := number(f[11]), number(f[12]), number(f[19]), number(f[21])
		if user < 0 || sys < 0 {
			continue
		}
		procs[pid] = procStat{name: line[open+1 : end], start: start, ticks: user + sys, rss: rss}
	}
	return total, idle, procs
}

func parseProcesses(first, owners, second string, page int64, v *Vitals) {
	t1, i1, p1 := parseStat(first)
	t2, i2, p2 := parseStat(second)
	span := t2 - t1
	if t1 < 0 || t2 < 0 || span <= 0 {
		return
	}
	v.CPU = percent(span-(i2-i1), span)
	users := map[int64]string{}
	for line := range strings.Lines(owners) {
		if f := strings.Fields(line); len(f) == 2 {
			users[number(strings.TrimPrefix(f[0], "/proc/"))] = f[1]
		}
	}
	for pid, now := range p2 {
		p := Process{PID: pid, Name: now.name, User: users[pid], Memory: -1}
		if was, ok := p1[pid]; ok && was.start == now.start {
			p.CPU = percent(now.ticks-was.ticks, span)
		}
		if page > 0 && page <= 1<<20 && v.MemTotal > 0 && now.rss >= 0 && now.rss < 1<<40 {
			p.Memory = percent(now.rss*page, v.MemTotal)
		}
		v.Processes = append(v.Processes, p)
	}
	slices.SortFunc(v.Processes, func(a, b Process) int {
		return cmp.Or(cmp.Compare(b.CPU, a.CPU), cmp.Compare(b.Memory, a.Memory), cmp.Compare(a.PID, b.PID))
	})
	v.Processes = v.Processes[:min(len(v.Processes), maxProcesses)]
	for i := range v.Processes {
		v.Processes[i].Name, v.Processes[i].User = short(v.Processes[i].Name), short(v.Processes[i].User)
	}
}

// percent is part of whole with one decimal, from 0 to 100.
func percent(part, whole int64) float64 {
	if whole <= 0 {
		return -1
	}
	return math.Round(min(max(float64(part)/float64(whole), 0), 1)*1000) / 10
}
