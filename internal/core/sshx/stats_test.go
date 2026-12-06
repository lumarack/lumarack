package sshx

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// linuxOutput is statsCommand's output on a Linux host: busy and idle CPU
// jiffies and eth0's received and sent bytes are the knobs.
func linuxOutput(busy, idle, rx, tx uint64) string {
	return "@@LRS:uname@@\nLinux\n" +
		"@@LRS:uptime@@\n93784.52 180000.10\n" +
		"@@LRS:loadavg@@\n0.52 1.05 2.00 1/467 12345\n" +
		fmt.Sprintf("@@LRS:stat@@\ncpu  %d 0 0 %d 0 0 0 0 0 0\n", busy, idle) +
		"@@LRS:meminfo@@\nMemTotal:       16000000 kB\nMemFree:         1000000 kB\nMemAvailable:    6000000 kB\n" +
		"Buffers:          100000 kB\nCached:          2000000 kB\nSwapTotal:       2000000 kB\nSwapFree:        1500000 kB\n" +
		"HugePages_Total:       0\n" +
		"@@LRS:netdev@@\nInter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"    lo: 999999 10 0 0 0 0 0 0 999999 10 0 0 0 0 0 0\n" +
		fmt.Sprintf("  eth0: %d 10 0 0 0 0 0 0 %d 10 0 0 0 0 0 0\n", rx, tx) +
		"@@LRS:df@@\nFilesystem     1024-blocks      Used Available Capacity Mounted on\n" +
		"/dev/sda1        102400000  51200000  51200000      50% /\n" +
		"@@LRS:end@@\n"
}

func TestParseStats(t *testing.T) {
	t.Parallel()
	good := linuxOutput(100, 900, 1000, 2000)
	r, err := parseStats([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if r.uptime != 93784 || r.load != [3]int64{52, 105, 200} || r.cpuTotal != 1000 || r.cpuIdle != 900 ||
		r.memTotal != 16000000 || r.memAvail != 6000000 || r.swapTotal != 2000000 || r.swapFree != 1500000 ||
		r.diskTotal != 102400000 || r.diskUsed != 51200000 || len(r.net) != 1 || r.net["eth0"] != [2]uint64{1000, 2000} {
		t.Fatalf("parsed %+v", r)
	}

	many := strings.Builder{}
	for i := range 100 {
		fmt.Fprintf(&many, "veth%d: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n", i)
	}
	cases := map[string]struct {
		out  string
		want error
	}{
		"junk before the marker":     {strings.Repeat("motd line\n", 400) + good, nil},
		"junk over 4 KiB":            {strings.Repeat("motd line\n", 420) + good, errStatsUnparsable},
		"marker inside a line":       {"x" + good, errStatsUnparsable},
		"no MemAvailable":            {strings.Replace(good, "MemAvailable:    6000000 kB\n", "", 1), nil},
		"64 interfaces at most":      {strings.Replace(good, "@@LRS:df@@", many.String()+"@@LRS:df@@", 1), nil},
		"FreeBSD":                    {strings.Replace(good, "\nLinux\n", "\nFreeBSD\n", 1), errStatsUnsupported},
		"FreeBSD without /proc":      {"@@LRS:uname@@\nFreeBSD\n@@LRS:uptime@@\n@@LRS:loadavg@@\n", errStatsUnsupported},
		"no end marker":              {strings.TrimSuffix(good, "@@LRS:end@@\n"), errStatsUnparsable},
		"text after end":             {good + "more\n", errStatsUnparsable},
		"sections out of order":      {strings.Replace(good, "@@LRS:stat@@", "@@LRS:meminfo@@", 1), errStatsUnparsable},
		"section missing":            {strings.Replace(good, "@@LRS:df@@\n", "", 1), errStatsUnparsable},
		"NUL":                        {strings.Replace(good, "16000000", "1600\x000", 1), errStatsUnparsable},
		"bidi override":              {strings.Replace(good, "eth0", "eth\u202e0", 1), errStatsUnparsable},
		"non-ASCII digit":            {strings.Replace(good, "16000000", "1600000\u0661", 1), errStatsUnparsable},
		"huge memory":                {strings.Replace(good, "16000000 kB", "99999999999999999 kB", 1), errStatsUnparsable},
		"digits overflowing uint64":  {strings.Replace(good, "cpu  100", "cpu  99999999999999999999", 1), errStatsUnparsable},
		"negative counter":           {strings.Replace(good, "cpu  100", "cpu  -100", 1), errStatsUnparsable},
		"free over total":            {strings.Replace(good, "SwapFree:        1500000", "SwapFree:        2500000", 1), errStatsUnparsable},
		"used over disk size":        {strings.Replace(good, "51200000  51200000", "999999999  51200000", 1), errStatsUnparsable},
		"load as an exponent":        {strings.Replace(good, "0.52 1.05", "5e2 1.05", 1), errStatsUnparsable},
		"load as infinity":           {strings.Replace(good, "0.52 1.05", "inf 1.05", 1), errStatsUnparsable},
		"duplicate key":              {strings.Replace(good, "SwapTotal:", "MemTotal: 1 kB\nSwapTotal:", 1), errStatsUnparsable},
		"bad interface name":         {strings.Replace(good, "eth0:", "e th0:", 1), errStatsUnparsable},
		"df mounted elsewhere":       {strings.Replace(good, "50% /\n", "50% /mnt\n", 1), errStatsUnparsable},
		"two cpu lines":              {strings.Replace(good, "0 0 0 0 0 0\n", "0 0 0 0 0 0\ncpu0 1 2 3 4\n", 1), errStatsUnparsable},
		"empty":                      {"", errStatsUnparsable},
		"forced command output only": {"Backup started\nBackup done\n", errStatsUnparsable},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := parseStats([]byte(tc.out))
			if !errors.Is(err, tc.want) && (tc.want != nil || err != nil) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	r, _ = parseStats([]byte(strings.Replace(good, "@@LRS:df@@", many.String()+"@@LRS:df@@", 1)))
	if len(r.net) != maxStatsInterfaces {
		t.Fatalf("%d interfaces read", len(r.net))
	}
}

func TestComputeStats(t *testing.T) {
	t.Parallel()
	a, _ := parseStats([]byte(linuxOutput(100, 900, 1000, 2000)))
	b, _ := parseStats([]byte(linuxOutput(350, 1650, 6000, 4000)))
	first := computeStats(nil, a, 0)
	if first.CPU != nil || first.RxRate != nil || first.MemUsed != 10000000 || first.SwapUsed != 500000 ||
		first.Load != [3]float64{0.52, 1.05, 2} || first.Uptime != 93784 {
		t.Fatalf("first %+v", first)
	}
	s := computeStats(&a, b, 5*time.Second)
	if s.CPU == nil || *s.CPU != 25 || *s.RxRate != 1000 || *s.TxRate != 400 {
		t.Fatalf("second %+v cpu %v", s, s.CPU)
	}
	// Counters that went backwards (a reboot, a counter reset) give no rate.
	back := computeStats(&b, a, 5*time.Second)
	if back.CPU != nil || *back.RxRate != 0 {
		t.Fatalf("backwards %+v", back)
	}
}

// Hostile output never panics, and whatever parses gives numbers within
// their ranges.
func FuzzParseStats(f *testing.F) {
	f.Add([]byte(linuxOutput(1, 2, 3, 4)))
	f.Add([]byte(strings.Repeat("\x00", 100) + linuxOutput(1, 2, 3, 4)))
	f.Add([]byte("@@LRS:uname@@\nLinux\n@@LRS:end@@\n"))
	f.Add([]byte(strings.Repeat("A", statsOutputLimit)))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := parseStats(b)
		if err != nil {
			return
		}
		s := computeStats(&r, r, time.Second)
		if s.MemUsed > s.MemTotal || s.SwapUsed > s.SwapTotal || s.DiskUsed > s.DiskTotal || s.Uptime < 0 ||
			s.MemTotal > maxKiB || len(r.net) > maxStatsInterfaces {
			t.Fatalf("out of range: %+v", s)
		}
		for _, l := range s.Load {
			if l < 0 || l > maxLoad/100 {
				t.Fatalf("load %v", l)
			}
		}
	})
}
