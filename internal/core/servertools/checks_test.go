package servertools

import (
	"testing"
	"time"
)

func TestParseChecks(t *testing.T) {
	t.Parallel()
	const state = "os=Linux\nboot=abc\nrestart=yes\nrestartfor=\ncpu=cpu  100 0 0 900 0 0 0 0 0 0\n@@LRT:mem@@\nMemTotal: 1000 kB\nMemAvailable: 50 kB\n" +
		"@@LRT:disks@@\n/dev/sda1 1000 960 40 96% /\n\n@@LRT:failed@@\n● web.service loaded failed failed Web\n@@LRT:known@@\n"
	s, ok := ParseCheckState(state)
	if !ok || s.CPUTotal != 1000 || s.CPUIdle != 900 || s.MemUsed != 950<<10 || len(s.Disks) != 1 || len(s.Failed) != 1 || s.Failed[0] != "web.service" || s.Restart != RestartYes {
		t.Errorf("%+v, %v", s, ok)
	}
	s, ok = ParseCheckState("os=Linux\n@@LRT:mem@@\n@@LRT:disks@@\n@@LRT:failed@@\n")
	if !ok || s.CPUTotal != -1 || s.MemTotal != -1 || s.FailedKnown || s.Restart != RestartUnknown {
		t.Errorf("an empty answer reads as fine: %+v, %v", s, ok)
	}
	for _, bad := range []string{"", "os=Linux\n", "os=FreeBSD\n@@LRT:mem@@\n@@LRT:disks@@\n@@LRT:failed@@\n"} {
		if _, ok := ParseCheckState(bad); ok {
			t.Errorf("%q passed", bad)
		}
	}
	for name, tc := range map[string]struct {
		text                 string
		security, cronFailed int
	}{
		"apt": {"packages=apt-get\nlisted=1000\nnow=4600\ncron=yes\ncert=notAfter=Jan  2 03:04:05 2027 GMT\n@@LRT:security@@\nknown\n" + planText + "\n@@LRT:cron@@\n3\n", 1, 3},
		"dnf 4": {"packages=dnf\nlisted=1000\nnow=4600\ncron=none\n@@LRT:security@@\nknown\nRLSA-2026:1 Important/Sec. expat-2.5.0-9.el9_9.11.x86_64\nRLSA-2026:2 Important/Sec. expat-2.5.0-9.el9_9.11.x86_64\n" +
			"RLSA-2026:2 Low/Sec. a-1-1.noarch\n\n@@LRT:cron@@\n", 2, -1},
		"dnf 5":      {"packages=dnf\nlisted=1000\nnow=4600\n@@LRT:security@@\nknown\nName Type Severity Package Issued\nFEDORA-1 security Low vim-2:9-1.fc42.noarch 2026-05-07 01:26:58\n\n@@LRT:cron@@\n", 1, -1},
		"dnf failed": {"packages=dnf\nlisted=1000\nnow=4600\n@@LRT:security@@\n\n@@LRT:cron@@\n", -1, -1},
		"no list":    {"packages=apt-get\nlisted=0\nnow=4600\n@@LRT:security@@\n\n@@LRT:cron@@\n", -1, -1},
		"pacman":     {"packages=pacman\nlisted=1000\nnow=4600\n@@LRT:security@@\n\n@@LRT:cron@@\n", -1, -1},
	} {
		s, ok := ParseCheckSlow(tc.text)
		if !ok || s.Security != tc.security || s.CronFailed != tc.cronFailed {
			t.Errorf("%s: %+v, %v", name, s, ok)
		}
		if name == "apt" && (s.Listed != time.Hour || !s.CertEnds.Equal(time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC))) {
			t.Errorf("%s: %+v", name, s)
		}
	}
}
