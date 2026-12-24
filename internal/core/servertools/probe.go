package servertools

import (
	"context"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the server's zone must be known on a computer without zone files

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/termtext"
)

// Root is how the login can do what needs root.
type Root string

// Ways to root.
const (
	RootLogin Root = "root"
	RootSudo  Root = "sudo"
	RootNone  Root = "none"
)

// Docker is how Docker can be used on the host.
type Docker string

// States of Docker. Denied: it runs, but the login may not use it. Down: it
// is installed, but its socket is missing.
const (
	DockerAbsent Docker = "absent"
	DockerDirect Docker = "direct"
	DockerSudo   Docker = "sudo"
	DockerDenied Docker = "denied"
	DockerDown   Docker = "down"
)

// Journal is how much of the journal the login sees.
type Journal string

// Reaches of the journal. Own: only the login's own messages.
const (
	JournalNone  Journal = "no"
	JournalOwn   Journal = "own"
	JournalGroup Journal = "group"
	JournalAll   Journal = "all"
)

// probe is what the host said about itself when the connection opened.
type probe struct {
	linux                             bool
	user, dockerVersion, systemdLabel string
	osName, kernel                    string
	// packages is the package manager's command, or "none".
	packages string
	// sudo: the host has it, whether or not the login may use it.
	sudo                      bool
	root                      Root
	docker                    Docker
	journal                   Journal
	podman, rootless, systemd bool
	crontab, cron, cronTZ     bool
	loc                       *time.Location
	// zone names loc; fixed: only today's offset is known.
	zone  string
	fixed bool
	// skew is the host's clock minus this one's.
	skew time.Duration
}

// runProbe asks the host once. Its answers decide what is offered; the
// scripts themselves find out again.
func (s *Service) runProbe(ctx context.Context, c *conn) error {
	res, err := s.run(ctx, c, sshx.ToolProbe, nil, nil)
	if err != nil {
		return err
	}
	p, ok := parseProbe(string(res.Output), s.cfg.Now())
	if !ok {
		return sshx.ErrToolOutput
	}
	c.probe = p
	return nil
}

func one[T ~string](v string, def T, known ...T) T {
	for _, k := range known {
		if v == string(k) {
			return k
		}
	}
	return def
}

var zonePattern = regexp.MustCompile(`^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,3}$`)

func parseProbe(out string, now time.Time) (probe, bool) {
	kv := map[string]string{}
	for line := range strings.Lines(out) {
		if k, v, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "="); ok {
			if _, dup := kv[k]; dup {
				return probe{}, false
			}
			kv[k] = v
		}
	}
	if kv["os"] == "" {
		return probe{}, false
	}
	yes := func(k string) bool { return kv[k] == "yes" }
	p := probe{linux: kv["os"] == "Linux", user: short(kv["user"]), dockerVersion: short(kv["dockerversion"]),
		systemdLabel: short(kv["systemdversion"]),
		osName:       short(kv["osname"]), kernel: short(kv["kernel"]), sudo: yes("sudo"),
		packages: one(kv["packages"], "none", "apt-get", "dnf", "yum", "zypper", "pacman", "apk"),
		root:     one(kv["root"], RootNone, RootLogin, RootSudo),
		docker:   one(kv["docker"], DockerAbsent, DockerDirect, DockerSudo, DockerDenied, DockerDown),
		journal:  one(kv["journal"], JournalNone, JournalOwn, JournalGroup, JournalAll),
		podman:   yes("podman"), rootless: yes("rootless"), systemd: yes("systemd"), crontab: yes("crontab"),
		cron: path.IsAbs(kv["cron"]), cronTZ: yes("crontz")}
	if strings.Contains(strings.ToLower(p.dockerVersion), "podman") {
		// Podman under Docker's name.
		p.docker, p.podman = DockerAbsent, true
	}
	f := strings.Fields(kv["now"])
	if len(f) < 2 {
		return probe{}, false
	}
	sec, err := strconv.ParseInt(f[0], 10, 64)
	off, ok := offset(f[1])
	if err != nil || !ok || sec < 0 || sec > 1<<40 {
		return probe{}, false
	}
	p.skew = time.Unix(sec, 0).Sub(now).Truncate(time.Second)
	_, name, found := strings.Cut(kv["zone"], "/zoneinfo/")
	name = strings.TrimPrefix(strings.TrimPrefix(name, "posix/"), "right/")
	if !found {
		name = kv["zonefile"]
	}
	if zonePattern.MatchString(name) && name != "Local" {
		if loc, err := time.LoadLocation(name); err == nil {
			// The name must agree with the clock, or it is a stale file.
			if _, have := time.Unix(sec, 0).In(loc).Zone(); have == off {
				p.loc, p.zone = loc, name
			}
		}
	}
	if p.loc == nil {
		p.zone = "UTC" + f[1][:3] + ":" + f[1][3:]
		p.loc, p.fixed = time.FixedZone(p.zone, off), true
	}
	return p, true
}

// offset reads "+0100".
func offset(s string) (int, bool) {
	if len(s) != 5 || s[0] != '+' && s[0] != '-' {
		return 0, false
	}
	h, err1 := strconv.Atoi(s[1:3])
	m, err2 := strconv.Atoi(s[3:])
	if err1 != nil || err2 != nil || h < 0 || h > 14 || m < 0 || m > 59 {
		return 0, false
	}
	v := h*3600 + m*60
	if s[0] == '-' {
		v = -v
	}
	return v, true
}

// short is a line of the host's for the page: plain text, cut.
func short(v string) string { return cut(termtext.Line(v), 200) }

func cut(v string, n int) string {
	r := []rune(v)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return v
}

// Overview is what the panel starts with.
type Overview struct {
	Policy Mode
	Linux  bool
	// User is the login, and Root how it does what needs root.
	User string
	Root Root
	// MayChange: the policy and the caller's rights allow changes.
	MayChange bool
	Sudo      SudoState
	// System and Kernel name the host's system; Packages its package manager.
	System, Kernel, Packages string

	Docker                    Docker
	DockerVersion             string
	Podman, Rootless          bool
	Systemd                   bool
	SystemdVersion            string
	Journal                   Journal
	Crontab, CronRuns, CronTZ bool
	Zone                      string
	ZoneFixed                 bool
	Now                       time.Time
	ClockSkew                 time.Duration
}

// Overview opens the connection, if there is none, and says what the host
// has and what the caller may do.
func (s *Service) Overview(ctx context.Context, who Caller) (Overview, error) {
	var o Overview
	err := s.with(ctx, who, false, func(c *conn) error {
		m, err := s.Policy(ctx, who.WorkspaceID)
		if err != nil {
			return err
		}
		p := c.probe
		may := m == ModeChange && rbac.CheckHost(ctx, s.cfg.Authz, who.UserID, rbac.PermChangeServerTools, who.WorkspaceID, who.HostID) == nil
		sudo, err := s.sudoState(ctx, who, c)
		if err != nil {
			return err
		}
		journal := p.journal
		if journal != JournalNone && s.canRoot(c) {
			journal = JournalAll
		}
		o = Overview{Policy: m, Linux: p.linux, User: p.user, Root: p.root, MayChange: may, Docker: s.docker(c), Sudo: sudo,
			System: p.osName, Kernel: p.kernel, Packages: p.packages,
			DockerVersion: p.dockerVersion, Podman: p.podman, Rootless: p.rootless, Systemd: p.systemd,
			SystemdVersion: p.systemdLabel, Journal: journal, Crontab: p.crontab, CronRuns: p.cron, CronTZ: p.cronTZ,
			Zone: p.zone, ZoneFixed: p.fixed, Now: s.hostNow(c).In(p.loc), ClockSkew: p.skew}
		return nil
	})
	return o, err
}

func (s *Service) hostNow(c *conn) time.Time { return s.cfg.Now().Add(c.probe.skew) }

// SudoState is what the page says about sudo on the host.
type SudoState struct {
	// Until is when the kept password is forgotten; zero while sudo is off.
	Until time.Time
	// Left is the time until then by this server's clock.
	Left time.Duration
	// Blocked says why it cannot be turned on: "" when it can, else
	// "not_needed", "not_installed", "not_allowed" (the host's rule),
	// "forbidden" (the caller's right) or "wait" (too many wrong passwords).
	Blocked string
	Wait    time.Duration
	// MayAllow: the caller may change the host's rule.
	MayAllow bool
}

func (s *Service) sudoState(ctx context.Context, who Caller, c *conn) (SudoState, error) {
	var o SudoState
	o.MayAllow = s.cfg.Authz.Authorize(ctx, who.UserID, rbac.PermManageWorkspace, who.WorkspaceID) == nil
	if g := s.grantOf(c.key); g != nil {
		o.Until, o.Left = g.until, g.until.Sub(s.cfg.Now())
		return o, nil
	}
	allowed, err := s.sudoAllowed(ctx, who.WorkspaceID, who.HostID)
	if err != nil {
		return o, err
	}
	o.Wait = s.SudoWait(who)
	switch {
	case c.probe.root != RootNone:
		o.Blocked = "not_needed"
	case !c.probe.sudo:
		o.Blocked = "not_installed"
	case rbac.CheckHost(ctx, s.cfg.Authz, who.UserID, rbac.PermUseSudo, who.WorkspaceID, who.HostID) != nil:
		o.Blocked = "forbidden"
	case !allowed:
		o.Blocked = "not_allowed"
	case o.Wait > 0:
		o.Blocked = "wait"
	}
	return o, nil
}
