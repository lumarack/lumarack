package sshx

import (
	"bytes"
	"errors"
	"math"
	"regexp"
	"strings"
	"time"
)

// statsCommand is the one command host statistics run (T9.1 Decision 3,
// G11, T70). It is a constant: nothing from a request, the host, the
// database or a setting is ever added to it. env -i drops the login's
// environment, and sh -c with single quotes reads the same in the POSIX
// shells, csh and fish. It only reads: /proc files, uname -s and df -kP /,
// with fixed marker lines between the sections.
const statsCommand = `env -i LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin sh -c '` +
	`echo @@LRS:uname@@; uname -s; ` +
	`echo @@LRS:uptime@@; cat /proc/uptime; ` +
	`echo @@LRS:loadavg@@; cat /proc/loadavg; ` +
	`echo @@LRS:stat@@; head -n 1 /proc/stat; ` +
	`echo @@LRS:meminfo@@; cat /proc/meminfo; ` +
	`echo @@LRS:netdev@@; cat /proc/net/dev; ` +
	`echo @@LRS:df@@; df -kP /; ` +
	`echo @@LRS:end@@'`

// Bounds of one statistics sample.
const (
	statsOutputLimit = 64 << 10
	statsTimeout     = 5 * time.Second
	// statsJunkLimit is how much output before the first marker is
	// skipped (shell start-up files that print).
	statsJunkLimit = 4 << 10
	// maxStatsInterfaces is how many network interfaces are read; later
	// ones are ignored.
	maxStatsInterfaces = 64
	maxMeminfoLines    = 256
	maxNetdevLines     = 1024
	// maxKiB bounds memory and disk sizes (2^50 KiB, 1 EiB).
	maxKiB = 1 << 50
	// maxCounter bounds CPU jiffies and network byte counters.
	maxCounter = 1 << 62
	// maxUptime bounds the uptime in seconds (about 35 000 years).
	maxUptime = 1 << 40
	// maxLoad bounds a load average, in hundredths.
	maxLoad = 100_000_000
)

// Parse errors. Neither carries any of the output.
var (
	errStatsUnsupported = errors.New("not a Linux host")
	errStatsUnparsable  = errors.New("statistics output not understood")
)

var statsSections = []string{"uname", "uptime", "loadavg", "stat", "meminfo", "netdev", "df"}

// rawStats is one parsed sample: counters and sizes as the host reported
// them.
type rawStats struct {
	uptime              int64 // seconds
	load                [3]int64
	cpuTotal, cpuIdle   uint64
	memTotal, memAvail  uint64 // KiB
	swapTotal, swapFree uint64 // KiB
	diskTotal, diskUsed uint64 // KiB
	net                 map[string][2]uint64
}

// parseStats reads statsCommand's output strictly. Output before the
// first marker is skipped up to statsJunkLimit; after it every byte must
// be printable ASCII, a tab or a line feed, every section must be present
// in order, and every value read must be a number in its range.
// errStatsUnsupported means the host is not Linux.
func parseStats(out []byte) (rawStats, error) {
	first := []byte("@@LRS:uname@@\n")
	i := bytes.Index(out[:min(len(out), statsJunkLimit+len(first))], first)
	if i < 0 || (i > 0 && out[i-1] != '\n') {
		return rawStats{}, errStatsUnparsable
	}
	body := out[i:]
	for _, c := range body {
		if (c < 0x20 || c > 0x7e) && c != '\n' && c != '\t' {
			return rawStats{}, errStatsUnparsable
		}
	}
	text := strings.TrimSuffix(string(body), "\n")
	lines := strings.Split(text, "\n")
	if len(lines) == 0 || lines[len(lines)-1] != "@@LRS:end@@" {
		// The uname section is checked first, so that a non-Linux host
		// whose /proc reads failed still says so.
		if len(lines) > 2 && lines[0] == "@@LRS:uname@@" && lines[2] == "@@LRS:uptime@@" &&
			lines[1] != "Linux" && unamePattern.MatchString(lines[1]) {
			return rawStats{}, errStatsUnsupported
		}
		return rawStats{}, errStatsUnparsable
	}
	lines = lines[:len(lines)-1]
	sec := map[string][]string{}
	cur := ""
	next := 0
	for _, l := range lines {
		if strings.HasPrefix(l, "@@LRS:") {
			if next >= len(statsSections) || l != "@@LRS:"+statsSections[next]+"@@" {
				return rawStats{}, errStatsUnparsable
			}
			cur = statsSections[next]
			next++
			sec[cur] = []string{}
			continue
		}
		sec[cur] = append(sec[cur], l)
	}
	if next != len(statsSections) {
		return rawStats{}, errStatsUnparsable
	}
	if u := sec["uname"]; len(u) != 1 || u[0] != "Linux" {
		if len(u) == 1 && unamePattern.MatchString(u[0]) {
			return rawStats{}, errStatsUnsupported
		}
		return rawStats{}, errStatsUnparsable
	}
	var r rawStats
	ok := parseUptime(sec["uptime"], &r) && parseLoad(sec["loadavg"], &r) && parseCPU(sec["stat"], &r) &&
		parseMeminfo(sec["meminfo"], &r) && parseNetdev(sec["netdev"], &r) && parseDF(sec["df"], &r)
	if !ok {
		return rawStats{}, errStatsUnparsable
	}
	return r, nil
}

var (
	unamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)
	ifacePattern = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,15}$`)
	// decimalPattern is a non-negative decimal with 1 to 3 fraction digits.
	decimalPattern = regexp.MustCompile(`^([0-9]{1,15})\.([0-9]{1,3})$`)
	percentPattern = regexp.MustCompile(`^[0-9]{1,3}%$`)
)

// uintField parses a non-negative decimal integer of at most 19 digits, at most
// limit.
func uintField(s string, limit uint64) (uint64, bool) {
	if s == "" || len(s) > 19 {
		return 0, false
	}
	var v uint64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + uint64(c-'0')
	}
	return v, v <= limit
}

// hundredths parses a decimal such as "12345.67" into hundredths, at most
// limit hundredths.
func hundredths(s string, limit int64) (int64, bool) {
	m := decimalPattern.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	whole, ok := uintField(m[1], uint64(max(limit, 0)/100)) //nolint:gosec // limit >= 0
	if !ok {
		return 0, false
	}
	frac := (m[2] + "00")[:2]
	f, _ := uintField(frac, 99)
	v := int64(whole)*100 + int64(f) //nolint:gosec // whole <= limit/100
	return v, v <= limit
}

func parseUptime(l []string, r *rawStats) bool {
	if len(l) != 1 {
		return false
	}
	f := strings.Fields(l[0])
	if len(f) != 2 {
		return false
	}
	v, ok := hundredths(f[0], maxUptime*100)
	r.uptime = v / 100
	return ok
}

func parseLoad(l []string, r *rawStats) bool {
	if len(l) != 1 {
		return false
	}
	f := strings.Fields(l[0])
	if len(f) != 5 {
		return false
	}
	for i := range 3 {
		v, ok := hundredths(f[i], maxLoad)
		if !ok {
			return false
		}
		r.load[i] = v
	}
	return true
}

func parseCPU(l []string, r *rawStats) bool {
	if len(l) != 1 {
		return false
	}
	f := strings.Fields(l[0])
	if len(f) < 5 || len(f) > 11 || f[0] != "cpu" {
		return false
	}
	var v [10]uint64
	for i, s := range f[1:] {
		// Each field at most maxCounter/8, so the sum below cannot wrap.
		n, ok := uintField(s, maxCounter/8)
		if !ok {
			return false
		}
		v[i] = n
	}
	// user nice system idle iowait irq softirq steal; guest time is
	// already counted in user and nice.
	for i := range min(len(f)-1, 8) {
		r.cpuTotal += v[i]
	}
	r.cpuIdle = v[3] + v[4]
	return r.cpuTotal <= maxCounter
}

func parseMeminfo(l []string, r *rawStats) bool {
	if len(l) == 0 || len(l) > maxMeminfoLines {
		return false
	}
	want := map[string]bool{"MemTotal": true, "MemAvailable": true, "MemFree": true, "Buffers": true, "Cached": true,
		"SwapTotal": true, "SwapFree": true}
	got := map[string]uint64{}
	for _, line := range l {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			return false
		}
		if !want[key] {
			continue
		}
		if _, dup := got[key]; dup {
			return false
		}
		f := strings.Fields(rest)
		if len(f) != 2 || f[1] != "kB" {
			return false
		}
		v, ok := uintField(f[0], maxKiB)
		if !ok {
			return false
		}
		got[key] = v
	}
	for _, k := range []string{"MemTotal", "SwapTotal", "SwapFree"} {
		if _, ok := got[k]; !ok {
			return false
		}
	}
	r.memTotal, r.swapTotal, r.swapFree = got["MemTotal"], got["SwapTotal"], got["SwapFree"]
	if v, ok := got["MemAvailable"]; ok {
		r.memAvail = v
	} else {
		// Kernels before 3.14 have no MemAvailable.
		for _, k := range []string{"MemFree", "Buffers", "Cached"} {
			v, ok := got[k]
			if !ok {
				return false
			}
			r.memAvail += v
		}
		r.memAvail = min(r.memAvail, r.memTotal)
	}
	return r.memTotal > 0 && r.memAvail <= r.memTotal && r.swapFree <= r.swapTotal
}

func parseNetdev(l []string, r *rawStats) bool {
	if len(l) < 2 || len(l) > maxNetdevLines || !strings.Contains(l[0], "|") || !strings.Contains(l[1], "|") {
		return false
	}
	r.net = map[string][2]uint64{}
	for _, line := range l[2:] {
		if len(r.net) == maxStatsInterfaces {
			break
		}
		name, rest, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || !ifacePattern.MatchString(name) {
			return false
		}
		f := strings.Fields(rest)
		if len(f) != 16 {
			return false
		}
		rx, ok1 := uintField(f[0], maxCounter)
		tx, ok2 := uintField(f[8], maxCounter)
		if !ok1 || !ok2 {
			return false
		}
		if _, dup := r.net[name]; dup {
			return false
		}
		if name != "lo" {
			r.net[name] = [2]uint64{rx, tx}
		}
	}
	return true
}

func parseDF(l []string, r *rawStats) bool {
	if len(l) != 2 || !strings.HasPrefix(l[0], "Filesystem") {
		return false
	}
	f := strings.Fields(l[1])
	n := len(f)
	if n < 6 || f[n-1] != "/" {
		return false
	}
	pct := f[n-2]
	if pct != "-" && !percentPattern.MatchString(pct) {
		return false
	}
	total, ok1 := uintField(f[n-5], maxKiB)
	used, ok2 := uintField(f[n-4], maxKiB)
	if _, ok3 := uintField(f[n-3], maxKiB); !ok1 || !ok2 || !ok3 || used > total {
		return false
	}
	r.diskTotal, r.diskUsed = total, used
	return true
}

// Stats is one statistics sample as the browser receives it: numbers only.
// CPU and the network rates need two samples and are nil on the first one,
// or when a counter went backwards.
type Stats struct {
	// CPU is the busy share since the last sample, 0 to 100.
	CPU *float64
	// Memory, swap and disk in KiB; Used never exceeds Total.
	MemTotal, MemUsed   uint64
	SwapTotal, SwapUsed uint64
	DiskTotal, DiskUsed uint64
	// Load averages over 1, 5 and 15 minutes.
	Load [3]float64
	// Uptime in seconds.
	Uptime int64
	// RxRate and TxRate are bytes per second over every interface but
	// loopback.
	RxRate, TxRate *float64
}

// computeStats turns the current sample, and the previous one taken
// elapsed earlier (nil for the first), into Stats.
func computeStats(prev *rawStats, cur rawStats, elapsed time.Duration) Stats {
	s := Stats{MemTotal: cur.memTotal, MemUsed: cur.memTotal - cur.memAvail, SwapTotal: cur.swapTotal,
		SwapUsed: cur.swapTotal - cur.swapFree, DiskTotal: cur.diskTotal, DiskUsed: cur.diskUsed, Uptime: cur.uptime}
	for i, v := range cur.load {
		s.Load[i] = float64(v) / 100
	}
	if prev == nil || elapsed <= 0 {
		return s
	}
	if cur.cpuTotal > prev.cpuTotal && cur.cpuIdle >= prev.cpuIdle {
		dt, di := cur.cpuTotal-prev.cpuTotal, cur.cpuIdle-prev.cpuIdle
		if di <= dt {
			cpu := math.Round(1000*float64(dt-di)/float64(dt)) / 10
			s.CPU = &cpu
		}
	}
	var rx, tx float64
	for name, c := range cur.net {
		p, ok := prev.net[name]
		if !ok || c[0] < p[0] || c[1] < p[1] {
			// A new interface or a counter reset: not counted this time.
			continue
		}
		rx += float64(c[0] - p[0])
		tx += float64(c[1] - p[1])
	}
	secs := elapsed.Seconds()
	rr, tr := math.Round(rx/secs), math.Round(tx/secs)
	s.RxRate, s.TxRate = &rr, &tr
	return s
}
