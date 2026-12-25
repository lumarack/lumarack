package sshx

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Background checks (R0.17, T202, T203): the only commands Lumarack runs on a
// host while nobody asks. Two constants that take no input and only read. They
// know no way to root: neither names sudo, not even to try (TestCheckScripts).
const (
	checkOpen = `env -i LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin sh -c '` +
		`end() { printf "\n@@LRT:end:%s@@\n" "$1"; exit 0; }; ` +
		`k() { printf "%s=%s\n" "$1" "$(printf "%s" "$2" | head -n 1 | head -c 200)"; }; ` +
		`echo; echo "@@LRT:begin@@"; `

	// checkState is read every few minutes: figures from /proc, file systems
	// and failed services. The processor's counters are compared with those of
	// the check before.
	checkState = checkOpen +
		`k os "$(uname -s)"; k boot "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"; ` + toolRestart +
		`k cpu "$(head -n 1 /proc/stat 2>/dev/null)"; echo "@@LRT:mem@@"; head -n 60 /proc/meminfo 2>/dev/null; ` +
		`echo "@@LRT:disks@@"; { df -kPl -x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs 2>/dev/null </dev/null || df -kP / 2>/dev/null; } | head -n 200; ` +
		`echo; echo "@@LRT:failed@@"; if [ -d /run/systemd/system ] && o=$(systemctl list-units --type=service --state=failed --all ` +
		`--no-legend --no-pager --plain --full </dev/null 2>/dev/null); then printf "%s\n" "$o" | head -n 200; echo "@@LRT:known@@"; fi; end 0'`

	// checkSlow takes longer and changes seldom: waiting security updates from
	// the lists the host has, failed cron jobs of the last day where the login
	// may read them and cron writes them down (Debian's does, cronie does not), and the certificate the host itself serves on port 443.
	checkSlow = checkOpen +
		`p=none; for x in apt-get dnf zypper pacman; do if command -v "$x" >/dev/null; then p=$x; break; fi; done; k packages "$p"; ` +
		`t=0; for f in /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists /var/cache/dnf/*/repodata /var/cache/libdnf5/*/repodata /var/cache/zypp/raw/*/repodata; do ` +
		`x=$(stat -c %Y "$f" 2>/dev/null || echo 0); if [ "$x" -gt "$t" ]; then t=$x; fi; done; k listed "$t"; k now "$(date +%s)"; ` +
		`c=none; for g in $(id -Gn); do case "$g" in root|systemd-journal|adm|wheel) c=yes;; esac; done; command -v journalctl >/dev/null && command -v cron >/dev/null || c=none; k cron "$c"; ` +
		`e=; if command -v openssl >/dev/null && command -v timeout >/dev/null; then ` +
		`e=$(timeout 5 openssl s_client -connect 127.0.0.1:443 </dev/null 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null); fi; k cert "$e"; ` +
		`echo "@@LRT:security@@"; case "$p" in ` +
		`apt-get) if o=$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null </dev/null); then echo known; printf "%s\n" "$o" | grep "^Inst " | head -c 700000; fi;; ` +
		`dnf) if T=$(mktemp -d /tmp/lumarack.XXXXXXXX); then case "$(readlink -f "$(command -v dnf)")" in *dnf5) d=/var/cache/libdnf5; q() { x "$d" "$T" advisory list "$@"; };; ` +
		`*) d=/var/cache/dnf; q() { x "$d" "$T" updateinfo list "$@"; };; esac; ` +
		`x() { a="$1"; b="$2"; shift 2; XDG_STATE_HOME="$b" XDG_CACHE_HOME="$b" timeout 20 dnf -q -C --setopt=cachedir="$a" --setopt=logdir="$b" "$@" 2>/dev/null </dev/null; }; ` +
		// Without one advisory at all the repositories do not say which updates are for security.
		`if o=$(q --security); then if [ -n "$o" ] || [ -n "$(q --all | head -n 1)" ]; then echo known; printf "%s\n" "$o" | head -c 700000; fi; fi; rm -rf "$T"; fi;; ` +
		`zypper) case "$(sed -n "s/^ID=//p" /etc/os-release 2>/dev/null)" in ` +
		// The rolling releases have no patches, so none waiting says nothing.
		`*tumbleweed*|*slowroll*) ;; *) if o=$(timeout 20 zypper -n --no-refresh -x list-patches --category security 2>/dev/null </dev/null); then ` +
		`echo known; printf "%s\n" "$o" | grep -E "^ *<update " | head -c 700000; fi;; esac;; esac; ` +
		`echo; echo "@@LRT:cron@@"; if [ "$c" = yes ]; then journalctl --no-pager -q -o cat --since -24h _SYSTEMD_UNIT=cron.service _SYSTEMD_UNIT=crond.service ` +
		`2>/dev/null </dev/null | awk "/failed with exit status/ { n++ } END { if (NR) print n + 0 }"; fi; end 0'`
)

// CheckOp is one of the background checks.
type CheckOp string

// The checks.
const (
	CheckState CheckOp = "state"
	CheckSlow  CheckOp = "slow"
)

var checkScripts = map[CheckOp]string{CheckState: checkState, CheckSlow: checkSlow}

// checkOutputLimit bounds a check's answer, checkTimeout its command.
const (
	checkOutputLimit = 1 << 20
	checkTimeout     = 45 * time.Second
)

// CheckPlan is what a background check would do on a host: which logins it
// sends, and where. It holds no secret.
type CheckPlan struct {
	actorID, workspaceID, hostID string
	hops                         []hop
	ev                           auditEvent
	// Logins names each login on the way by profile, revision and user, the
	// host's own last. One account may serve many hosts.
	Logins []string
	// Path changes with every address, login and confirmed key on the way.
	Path string
}

// ErrCheckKey means that a key on the way is not the confirmed one. The background
// accepts none, and does not even keep it for an admin to look at.
var ErrCheckKey = errors.New("the host's key is not the confirmed one")

// PlanCheck does everything of Connect that comes before the network, for
// actorID, on whose behalf the check runs: connect on the host, the vault, the
// jump chain and the saved logins. Only internal/core/alerts may call it and
// RunCheck, and it audits (TestSessionCallers).
func (s *Service) PlanCheck(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (*CheckPlan, error) {
	ev := newEvent(ActionConnect, actorID, workspaceID, endpointID)
	hops, err := s.plan(ctx, actorID, workspaceID, hostID, hostID, endpointID, &ev, false)
	if err != nil {
		return nil, err
	}
	p := &CheckPlan{actorID: actorID, workspaceID: workspaceID, hostID: hostID, hops: hops, ev: ev}
	var path []string
	for i := range hops {
		h := &hops[i]
		pins, err := loadPins(ctx, s.db, workspaceID, h.ep.ID)
		if err != nil {
			return nil, err
		}
		if pins.pinned == nil {
			return nil, ErrHostKeyUnconfirmed
		}
		p.Logins = append(p.Logins, h.account())
		path = append(path, h.login(), pins.pinned.Fingerprint)
	}
	p.Path = strings.Join(path, "\x00")
	return p, nil
}

// CheckResult is how a background check went.
type CheckResult struct {
	Output []byte
	// Refused is the index of the plan's login that was refused, or that may
	// have been when the connection ended right after it was sent, or -1.
	Refused int
	// Failed is the index of the hop that could not be passed, or -1. Before
	// the last one it is a jump host, which says nothing about the host.
	Failed int
}

// RunCheck connects as Connect does, with its host keys and confirmed
// addresses, runs one constant and closes the connection. It writes no event
// and marks no login as used: the caller records what changed (T202). turn is
// asked before each login is sent (T203).
func (s *Service) RunCheck(ctx context.Context, p *CheckPlan, op CheckOp, turn LoginTurn) (CheckResult, error) {
	res := CheckResult{Refused: -1, Failed: -1}
	checkCommand, ok := checkScripts[op]
	if !ok || p == nil || turn == nil {
		return res, ErrToolInput
	}
	for i := range p.hops {
		p.hops[i].turn = turn
	}
	c, failed, _, err := s.dialChain(ctx, p.actorID, p.workspaceID, p.hostID, p.hops, &p.ev)
	if err != nil {
		res.Failed = failed
		if errors.Is(err, ErrAuthFailed) {
			res.Refused = failed
		}
		if errors.Is(err, ErrHostKeyChanged) || errors.Is(err, ErrHostKeyUnconfirmed) || errors.Is(err, ErrHostKeyType) {
			return res, fmt.Errorf("%w: %w", ErrCheckKey, err)
		}
		return res, atHop(err, failed < len(p.hops)-1)
	}
	defer func() { _ = c.Close() }()
	// Connecting took its time.
	if err := s.recheck(ctx, p.actorID, p.workspaceID, c); err != nil {
		return res, err
	}
	out, err := exec(ctx, c, checkCommand, execLimits{Output: checkOutputLimit, Timeout: checkTimeout}, nil)
	if err != nil {
		return res, err
	}
	t, err := parseTool(out.Stdout)
	res.Output = t.Output
	return res, err
}

// Permitted reports whether actorID may still have checks run on hostID.
func (s *Service) Permitted(ctx context.Context, actorID, workspaceID, hostID string) error {
	return s.authorizeHost(ctx, actorID, rbac.PermConnect, workspaceID, hostID)
}
