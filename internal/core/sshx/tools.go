package sshx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// The server tools (R0.15, G11, T184): Docker, cron, services and logs, and
// since R0.16 the overview, updates and log files. Each script below is a
// constant. What varies, such as a container's ID, a search text or a crontab,
// is never part of a script: RunTool sends it on the script's standard input,
// where "read -r" puts it into a variable that is only ever used in double
// quotes. So no value can become a command, whatever it holds. The scripts hold
// no single quote, since each is one single-quoted word for the login's shell
// (POSIX shells, csh and fish read it the same).
//
// A script prints toolBegin, its answer, and toolEnd with a status. Its first
// input line says how R runs what needs root: not at all as root, "sudo" for
// "sudo -n", which never asks, or "ask", which takes the sudo password from the
// second line (R0.16, T195):
//
//   - The shell's own printf hands it to "sudo -S", so it is on no command
//     line; without a built-in printf the script stops. It is in no
//     environment and no file.
//   - Its prompt goes to the standard error, which nobody sees. "-p" would hide
//     it, but not every sudo-rs knows that option.
//   - "-k" with a command makes sudo ask every time and leave no ticket on
//     the host that another program of the login could use.
//   - The command gets an empty input of its own: where sudo does not ask, the
//     password would be left for it to read.
//   - One harmless command goes first. If sudo refuses it, the script ends:
//     one wrong password is one try, however often the script needs root. Where
//     the host counts failures, that one try counts twice (sudo asks again and
//     meets the end of the input), so it is told apart.
const (
	toolOpen = `env -i LRH="$HOME" LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/snap/bin sh -c '` +
		`end() { printf "\n@@LRT:end:%s@@\n" "$1"; exit 0; }; ` +
		`part() { printf "%s\n%s\n" "${#1}" "$1"; }; ` +
		`k() { printf "%s=%s\n" "$1" "$(printf "%s" "$2" | head -n 1 | head -c 200)"; }; ` +
		`R() { case "$m" in sudo) sudo -n -- "$@" </dev/null;; ` +
		`ask) printf "%s\n" "$pw" | sudo -S -k -- /bin/sh -c "exec \"\$@\" </dev/null" sh "$@" 2>/dev/null;; ` +
		`*) "$@" </dev/null;; esac; }; ` +
		`echo; echo "@@LRT:begin@@"; IFS= read -r m; ` +
		`if [ "$m" = ask ]; then IFS= read -r pw; [ "$(command -v printf)" = printf ] || end 52; ` +
		`e=$(printf "%s\n" "$pw" | sudo -S -k -- /bin/sh -c "echo @@LRT:root@@" 2>&1 | tail -c 4000); ` +
		`case "$e" in *@@LRT:root@@*) ;; *"have a tty"*|*"usage: sudo"*) end 53;; *"not in the sudoers"*|*"not allowed"*|*"may not run"*|*"not found"*|*"afraid I can"*) end 54;; ` +
		`*) if cat /etc/pam.d/sudo /etc/pam.d/common-auth /etc/pam.d/system-auth /etc/pam.d/password-auth 2>/dev/null | ` +
		`grep -q -E "^[^#]*pam_(faillock|tally)"; then end 55; fi; end 51;; esac; e=; fi; `
	toolClose = `'`

	// toolDocker is the Docker of the host itself: its own socket, and none
	// of the login's settings, which could name another machine.
	toolDocker = `D="docker -H unix:///var/run/docker.sock --config /nonexistent"; `

	toolProbe = toolOpen +
		`k os "$(uname -s)"; k uid "$(id -u)"; k user "$(id -un)"; ` +
		`if [ "$(id -u)" = 0 ]; then r=root; ` +
		`elif command -v sudo >/dev/null && sudo -n true </dev/null >/dev/null 2>&1; then r=sudo; m=sudo; else r=none; fi; k root "$r"; ` +
		`p=no; command -v sudo >/dev/null && p=yes; k sudo "$p"; ` +
		`k osname "$(sed -n "s/^PRETTY_NAME=//p" /etc/os-release 2>/dev/null | tr -d "\"")"; k kernel "$(uname -r)"; ` +
		`p=none; for x in apt-get dnf yum zypper pacman apk; do if command -v "$x" >/dev/null; then p=$x; break; fi; done; k packages "$p"; ` +
		`k now "$(date "+%s %z %Z")"; ` +
		`k zone "$(readlink -f /etc/localtime)"; k zonefile "$(cat /etc/timezone 2>/dev/null)"; ` +
		toolDocker +
		`d=absent; v=; if command -v docker >/dev/null; then v=$(docker --version 2>/dev/null </dev/null); ` +
		`if $D version </dev/null >/dev/null 2>&1; then d=direct; ` +
		`elif [ "$m" = sudo ] && R $D version </dev/null >/dev/null 2>&1; then d=sudo; ` +
		`elif [ -S /var/run/docker.sock ]; then d=denied; else d=down; fi; fi; ` +
		`k docker "$d"; k dockerversion "$v"; ` +
		`p=no; command -v podman >/dev/null && p=yes; k podman "$p"; ` +
		`p=no; [ -S "/run/user/$(id -u)/docker.sock" ] && p=yes; k rootless "$p"; ` +
		`p=no; [ -d /run/systemd/system ] && command -v systemctl >/dev/null && p=yes; k systemd "$p"; ` +
		`k systemdversion "$(systemctl --version 2>/dev/null </dev/null)"; ` +
		`p=no; command -v journalctl >/dev/null && p=own; ` +
		`if [ "$p" = own ]; then if [ "$r" = none ]; then ` +
		`for g in $(id -Gn); do case "$g" in systemd-journal|adm|wheel) p=group;; esac; done; else p=all; fi; fi; k journal "$p"; ` +
		`p=no; command -v crontab >/dev/null && p=yes; k crontab "$p"; ` +
		`c=$(command -v crond || command -v cron); k cron "$c"; ` +
		`p=no; [ -n "$c" ] && grep -q CRON_TZ "$c" 2>/dev/null && p=yes; k crontz "$p"; ` +
		`end 0` + toolClose

	// Names, images, state, ports and the Compose project; never the command,
	// environment, mounts or other labels, which can hold secrets.
	toolContainers = toolOpen + toolDocker +
		`o=$(R $D ps -a --no-trunc --format "[{{json .ID}},{{json .Names}},{{json .Image}},{{json .Status}},{{json .Ports}},` +
		`{{json .CreatedAt}},{{json (.Label \"com.docker.compose.project\")}}]" </dev/null 2>/dev/null); r=$?; ` +
		`printf "%s\n" "$o" | head -n 501; end "$r"` + toolClose

	toolContainerCheck = `IFS= read -r i; ` + toolDocker +
		`h=$(R $D inspect --type container --format "{{.Id}}" "$i" </dev/null 2>/dev/null); [ -n "$i" ] && [ "$h" = "$i" ] || end 44; `

	toolContainerLogs = toolOpen + toolContainerCheck +
		`IFS= read -r n; IFS= read -r s; IFS= read -r q; ` +
		`set -- --timestamps; if [ -n "$s" ]; then set -- "$@" --since "$s"; fi; ` +
		`if [ -n "$q" ]; then R /bin/sh -c "exec \"\$@\" 2>&1" sh $D logs "$@" --tail 20000 "$i" | tr -d "\000" | grep -iF -e "$q" | tail -n "$n" | tail -c 1000000; ` +
		`else R /bin/sh -c "exec \"\$@\" 2>&1" sh $D logs "$@" --tail "$n" "$i" | tail -c 1000000; fi; end 0` + toolClose

	toolContainerChange = toolOpen + toolContainerCheck +
		`IFS= read -r a; case "$a" in start) R $D start "$i" </dev/null >/dev/null 2>&1;; ` +
		`stop) R $D stop -t 10 "$i" </dev/null >/dev/null 2>&1;; ` +
		`restart) R $D restart -t 10 "$i" </dev/null >/dev/null 2>&1;; *) end 43;; esac; end "$?"` + toolClose

	toolUnits = toolOpen +
		`systemctl list-units --type=service --all --no-legend --no-pager --plain --full </dev/null 2>/dev/null | head -n 2000; ` +
		`echo "@@LRT:files@@"; ` +
		`systemctl list-unit-files --type=service --no-legend --no-pager --full </dev/null 2>/dev/null | head -n 4000; end 0` + toolClose

	// Chosen properties only: never Environment or the command line.
	toolUnit = toolOpen + `IFS= read -r u; ` +
		`systemctl show --no-pager -p Id -p Names -p Description -p LoadState -p ActiveState -p SubState -p UnitFileState ` +
		`-p MainPID -p ActiveEnterTimestamp -p InactiveEnterTimestamp -p FragmentPath -p NRestarts -p Result -p ExecMainStatus ` +
		`-p MemoryCurrent -p TasksCurrent -p TriggeredBy -- "$u" </dev/null 2>/dev/null | head -c 65536; end 0` + toolClose

	toolUnitChange = toolOpen + `IFS= read -r u; IFS= read -r a; ` +
		`case "$(systemctl show --no-pager -p LoadState -- "$u" </dev/null 2>/dev/null)" in LoadState=loaded) ;; *) end 44;; esac; ` +
		`case "$a" in start|stop|restart|enable|disable) ;; *) end 43;; esac; ` +
		`R systemctl --no-ask-password --no-pager "$a" -- "$u" </dev/null >/dev/null 2>&1; end "$?"` + toolClose

	// The newest entries first; those after a cursor come oldest first, since
	// "-r" would turn "after" round. With a search text the last 50,000
	// entries are looked through. The journal writes a message with control
	// characters, colours for example, as a list of bytes, which a search
	// cannot match: those come along, and the caller looks into them.
	toolJournal = toolOpen +
		`IFS= read -r o; IFS= read -r u; IFS= read -r a; IFS= read -r b; IFS= read -r p; IFS= read -r n; IFS= read -r c; IFS= read -r q; ` +
		`set -- --no-pager -q -o json -p "$p"; ` +
		`if journalctl --help 2>/dev/null </dev/null | grep -q -e --output-fields; then ` +
		`set -- "$@" --output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_COMM,_SYSTEMD_UNIT; fi; ` +
		`if [ -n "$u" ]; then set -- "$@" -u "$u"; fi; ` +
		`case "$o" in "") ;; kernel) set -- "$@" _TRANSPORT=kernel;; ` +
		`ssh) set -- "$@" _COMM=sshd _COMM=sshd-session _COMM=sshd-auth;; ` +
		`cron) set -- "$@" _SYSTEMD_UNIT=cron.service _SYSTEMD_UNIT=crond.service;; *) end 43;; esac; ` +
		`if [ -n "$a" ]; then set -- "$@" --since "@$a"; fi; ` +
		`if [ -n "$b" ]; then set -- "$@" --until "@$b"; fi; ` +
		`find() { if [ -n "$q" ]; then grep -iF -e "$q" -e "\"MESSAGE\":[" -e "\"MESSAGE\" : ["; else cat; fi; }; ` +
		`if [ -n "$q" ]; then n=50000; fi; ` +
		`if [ -n "$c" ]; then R journalctl "$@" --after-cursor "$c" -n "$n" </dev/null 2>/dev/null | find | tail -c 3000000; ` +
		`else R journalctl "$@" -r -n "$n" </dev/null 2>/dev/null | find | head -c 3000000; fi; end 0` + toolClose

	// c holds the crontab byte for byte: the "x" keeps the line feeds at its
	// end. A crontab with a NUL, which a variable cannot hold, is reported
	// as status 47 and never written.
	toolCrontab = `case "$LRH" in /*) ;; *) end 48;; esac; f="$LRH/.lumarack-crontab.previous"; ` +
		`now() { c=$(crontab -l 2>/dev/null </dev/null; echo x); c=${c%x}; ` +
		`[ "$(crontab -l 2>/dev/null </dev/null | wc -c)" -eq "${#c}" ] || end "${x:-47}"; }; ` +
		`sum() { printf "%s" "$1" | sha256sum | head -c 64; }; `

	toolCrontabRead = toolOpen + toolCrontab +
		`e=$(crontab -l 2>&1 >/dev/null </dev/null); r=$?; printf "%s\n" "$r"; part "$(printf "%s" "$e" | head -c 300)"; ` +
		`now; [ "${#c}" -le 262144 ] || end 41; part "$c"; ` +
		`p=; if [ -L "$f" ]; then echo no; elif [ -f "$f" ]; then p=$(head -c 262145 "$f"; echo x); p=${p%x}; echo yes; else echo no; fi; part "$p"; end 0` + toolClose

	// The new crontab arrives whole or not at all: its SHA-256 comes first,
	// so a connection that breaks installs nothing. The old one is written to
	// the login's home first, and takes the place of the one kept before only
	// once cron took the new one.
	toolCrontabWrite = toolOpen + toolCrontab +
		`IFS= read -r w; IFS= read -r h; n=$(cat; echo x); n=${n%x}; ` +
		`[ "$(sum "$n")" = "$h" ] || end 45; now; [ "$(sum "$c")" = "$w" ] || end 46; ` +
		`umask 077; t="$f.$$"; if [ -d "$f" ]; then end 48; fi; (set -C; printf "%s" "$c" >"$t") 2>/dev/null || { rm -f "$t"; end 48; }; ` +
		`printf "%s" "$n" | crontab - >/dev/null 2>&1 || { rm -f "$t"; end 49; }; x=50; mv -f "$t" "$f" || end 50; ` +
		`now; [ "$(sum "$c")" = "$h" ] || end 50; end 0` + toolClose

	// The files are read in one shell, so that sudo is asked once for all.
	toolSystemCron = toolOpen +
		`R /bin/sh -c "for f in /etc/crontab /etc/cron.d/*; do [ -f \"\$f\" ] || continue; printf \"%s\\n%s\\n\" \"\${#f}\" \"\$f\"; ` +
		`c=x; if [ -r \"\$f\" ]; then echo yes; c=\$(head -c 65537 \"\$f\"; echo x); else echo no; fi; ` +
		`c=\${c%x}; printf \"%s\\n%s\\n\" \"\${#c}\" \"\$c\"; done" 2>/dev/null | head -c 1000000; ` +
		`echo "@@LRT:dirs@@"; for d in hourly daily weekly monthly; do ` +
		`for f in "/etc/cron.$d"/*; do [ -f "$f" ] && part "$f"; done; done | head -c 200000; end 0` + toolClose

	// Whether sudo takes the password: toolOpen has asked it by then.
	toolSudoCheck = toolOpen + `end 0` + toolClose

	// toolRestart says whether the system asks for a restart. Without the
	// file, "no" is an answer only where something would have made it.
	toolRestart = `r=unknown; if [ -f /run/reboot-required ] || [ -f /var/run/reboot-required ]; then r=yes; ` +
		`elif [ -x /usr/share/update-notifier/notify-reboot-required ] || [ -f /etc/kernel/postinst.d/unattended-upgrades ]; then r=no; ` +
		`elif [ -f /run/reboot-needed ] || [ -f /var/run/reboot-needed ]; then r=yes; elif command -v zypper >/dev/null; then r=no; ` +
		`elif command -v pacman >/dev/null && [ -d /usr/lib/modules ]; then if [ -d "/usr/lib/modules/$(uname -r)" ]; then r=no; else r=yes; fi; ` +
		`elif command -v dnf >/dev/null; then x=$(rpm -q kernel-core --qf "%{INSTALLTIME} %{VERSION}-%{RELEASE}.%{ARCH}\n" 2>/dev/null </dev/null | sort -n | tail -n 1); ` +
		`case "$x" in [0-9]*" $(uname -r)") ;; [0-9]*) r=yes;; esac; fi; ` +
		`k restart "$r"; k restartfor "$(sort -u /run/reboot-required.pkgs 2>/dev/null | head -n 30 | tr "\n" " ")"; `

	// The figures of the host page, taken twice, a second apart. Processes by
	// name and owner only: a command line can hold secrets.
	toolOverview = toolOpen +
		`k cpus "$(grep -c "^processor" /proc/cpuinfo)"; k uptime "$(cat /proc/uptime)"; k load "$(cat /proc/loadavg)"; ` +
		`k page "$(getconf PAGESIZE 2>/dev/null)"; ` + toolRestart +
		`echo "@@LRT:mem@@"; head -n 60 /proc/meminfo; ` +
		`echo "@@LRT:disks@@"; { df -kPl -x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs 2>/dev/null </dev/null || df -kP / 2>/dev/null; } | head -n 60; ` +
		`echo "@@LRT:cpu1@@"; head -n 1 /proc/stat; cat /proc/[0-9]*/stat 2>/dev/null | head -c 1200000; ` +
		`echo; echo "@@LRT:owners@@"; stat -c "%n %U" /proc/[0-9]* 2>/dev/null | head -c 600000; ` +
		`sleep 1; echo; echo "@@LRT:cpu2@@"; head -n 1 /proc/stat; cat /proc/[0-9]*/stat 2>/dev/null | head -c 1200000; ` +
		`echo; echo "@@LRT:failed@@"; if [ -d /run/systemd/system ]; then systemctl list-units --type=service --state=failed --all ` +
		`--no-legend --no-pager --plain --full </dev/null 2>/dev/null | head -n 200; echo "@@LRT:known@@"; fi; end 0` + toolClose

	// What cron says it did in the last week, newest first, after the oldest
	// entry there is. By its unit, which the journal knows itself: the name of
	// the process may be the job's already when the journal looks.
	toolCronRuns = toolOpen +
		`set -- --no-pager -q -o json; if journalctl --help 2>/dev/null </dev/null | grep -q -e --output-fields; then ` +
		`set -- "$@" --output-fields=MESSAGE,_PID; fi; ` +
		`R journalctl "$@" 2>/dev/null | head -n 1; echo "@@LRT:runs@@"; ` +
		`R journalctl "$@" --since -7d -r -n 20000 _SYSTEMD_UNIT=cron.service _SYSTEMD_UNIT=crond.service ` +
		`SYSLOG_IDENTIFIER=CRON SYSLOG_IDENTIFIER=cron SYSLOG_IDENTIFIER=CROND SYSLOG_IDENTIFIER=crond 2>/dev/null | ` +
		`grep -F -e " CMD (" -e "failed with exit status" | head -n 5000 | head -c 2000000; end 0` + toolClose

	// toolUpdateUnit is the unit an update runs in: it goes on without the
	// connection, systemd refuses a second one of its name, and a transient
	// unit leaves no file.
	toolUpdateUnit = `U=lumarack-update.service; ` +
		`busy() { case "$(systemctl show -p ActiveState -- "$U" </dev/null 2>/dev/null)" in *=active|*=activating|*=deactivating|*=reloading) return 0;; esac; return 1; }; ` +
		`command -v apt-get >/dev/null && command -v dpkg >/dev/null || end 44; `

	// toolAtWork finds a package manager that is running, by the processes'
	// names, which every login may read. Ubuntu's service that only waits for a
	// shutdown has the name of the unattended update, cut at 15 characters.
	toolAtWork = `atwork() { cat /proc/[0-9]*/comm 2>/dev/null | grep -q -x -E "apt|apt-get|aptitude|dpkg|dnf|dnf5|dnf-automatic|yum|rpm|zypper|pacman" && return 0; ` +
		// PackageKit idles most of the time: what counts is the lock of rpm.
		`for x in $(stat -c %i /var/lib/rpm/.rpm.lock /usr/lib/sysimage/rpm/.rpm.lock 2>/dev/null </dev/null); do grep -q " WRITE .*:$x " /proc/locks 2>/dev/null && return 0; done; ` +
		`for x in $(grep -l -x unattended-upgr /proc/[0-9]*/comm 2>/dev/null </dev/null); do ` +
		`grep -q -a -F unattended-upgrade-shutdown "${x%comm}cmdline" 2>/dev/null </dev/null || return 0; done; return 1; }; `

	toolUpdates = toolOpen + toolUpdateUnit + toolAtWork +
		`y=yes; o=$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null </dev/null) || y=no; part "$(printf "%s" "$o" | head -c 1500000)"; k known "$y"; ` + toolRestart +
		`t=0; for f in /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists; do x=$(stat -c %Y "$f" 2>/dev/null || echo 0); ` +
		`if [ "$x" -gt "$t" ]; then t=$x; fi; done; k listed "$t"; k broken "$(ls /var/lib/dpkg/updates 2>/dev/null | head -n 1)"; ` +
		`p=no; [ -d /run/systemd/system ] && command -v systemd-run >/dev/null && p=yes; k units "$p"; ` +
		// Without D-Bus systemd does not tell of the unit: then only this knows an
		// installation that is under way from one that was cut off.
		`p=no; atwork && p=yes; k atwork "$p"; ` +
		`echo "@@LRT:unit@@"; systemctl show --no-pager -p LoadState -p ActiveState -p Result -p ExecMainStatus -p Description ` +
		`-p ExecMainStartTimestamp -- "$U" </dev/null 2>/dev/null | head -c 4000; ` +
		`echo "@@LRT:history@@"; tail -c 200000 /var/log/apt/history.log 2>/dev/null; end 0` + toolClose

	// toolPackages reads "name=version" lines up to an empty one, and P plans
	// their installation: every package it would install, upgrade or remove. Q
	// says as whom: the installation plans as root, who may read more of apt's
	// configuration.
	toolPackages = `set --; while IFS= read -r x && [ -n "$x" ]; do set -- "$@" "$x"; done; [ "$#" -gt 0 ] || end 43; ` +
		`P() { Q /usr/bin/env LC_ALL=C apt-get -s -o Debug::NoLocking=1 install --only-upgrade -- "$@" 2>/dev/null | grep -E "^(Inst|Remv|Purg) " | head -c 1000000; }; `

	toolUpdatePlan = toolOpen + toolUpdateUnit + toolPackages +
		`Q() { "$@" </dev/null; }; o=$(P "$@"); if [ -z "$o" ]; then ` +
		`part "$(apt-get -s -o Debug::NoLocking=1 install --only-upgrade -- "$@" 2>&1 </dev/null | grep -E "^ [a-z0-9][^ ]* : " | head -n 20)"; end 49; fi; ` +
		`part "$o"; end 0` + toolClose

	toolUpdateStart = `R systemctl --no-ask-password reset-failed "$U" >/dev/null 2>&1; ` +
		`go() { d="$1"; shift; R systemd-run --quiet --no-ask-password --unit="$U" --description="$d" -p KillMode=process -p TimeoutStopSec=900 ` +
		`--setenv=DEBIAN_FRONTEND=noninteractive --setenv=DEBIAN_PRIORITY=critical --setenv=APT_LISTCHANGES_FRONTEND=none ` +
		`--setenv=UCF_FORCE_CONFFOLD=1 --setenv=NEEDRESTART_MODE=l --setenv=LC_ALL=C -- /usr/bin/apt-get -q -y -o Lumarack::Update=1 ` +
		`-o Dpkg::Use-Pty=0 -o DPkg::Lock::Timeout=10 "$@" >/dev/null 2>&1 && end 0; busy && end 45; end 49; }; `

	toolUpdateRefresh = toolOpen + toolUpdateUnit +
		`[ -d /run/systemd/system ] && command -v systemd-run >/dev/null || end 42; busy && end 45; ` + toolUpdateStart +
		`go "Lumarack: refresh the package list" -o APT::Update::Error-Mode=any update` + toolClose

	// The plan is made again and must be the one that was shown. While another
	// package manager works nothing starts, since the plan would be old when it
	// is done. A removal needs its own word; without it apt refuses one by
	// itself, too.
	toolUpdateInstall = toolOpen + toolUpdateUnit + toolAtWork +
		`IFS= read -r h; IFS= read -r a; ` + toolPackages +
		`[ -d /run/systemd/system ] && command -v systemd-run >/dev/null || end 42; busy && end 45; atwork && end 45; ` +
		`Q() { R "$@"; }; o=$(P "$@"); [ "$(printf "%s" "$o" | sha256sum | head -c 64)" = "$h" ] || end 46; ` + toolUpdateStart +
		`case "$a" in remove) ;; "") set -- --no-remove "$@";; *) end 43;; esac; ` +
		`go "Lumarack: install updates" -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install --only-upgrade "$@"` + toolClose

	// Restart and shut down. Neither begins while a package manager works.
	toolPowerReady = toolOpen + toolAtWork + `atwork && end 45; [ -d /run/systemd/system ] || end 42; `
	toolReboot     = toolPowerReady + `R systemctl --no-ask-password reboot >/dev/null 2>&1; end "$?"` + toolClose
	toolPoweroff   = toolPowerReady + `R systemctl --no-ask-password poweroff >/dev/null 2>&1; end "$?"` + toolClose

	// Regular files below /var/log, each ended by a NUL, and how many folders
	// could not be looked into.
	toolLogFiles = toolOpen + `find --version 2>/dev/null </dev/null | grep -q GNU || end 42; ` +
		`R find /var/log/ -xdev -path /var/log/journal -prune -o -type d -not -readable -printf "x" 2>/dev/null | wc -c; ` +
		`R find /var/log/ -xdev -path /var/log/journal -prune -o -type f "(" -readable -printf "r" -o -printf "-" ")" -printf "%s %T@ %p\0" 2>/dev/null | head -c 1500000; end 0` + toolClose

	// The file is opened first and judged after: what the open file really is
	// must be the path that was asked for, so that neither a symbolic link in
	// it nor a swap between a check and the opening reads anything else. A file
	// with a second name is refused, too, and the time limit is for a pipe put
	// in its place. What is read ends at the size the answer names. In: path, lines, inode and
	// offset to go on from, search.
	toolLogFile = toolOpen +
		`IFS= read -r f; IFS= read -r n; IFS= read -r a; IFS= read -r b; IFS= read -r q; ` +
		`R timeout 20 /bin/sh -c "p=/proc/self/fd/3; [ -f \"\$1\" ] || exit 44; [ -r \"\$1\" ] || exit 42; exec 3<\"\$1\"; ` +
		`[ -f \$p ] && [ \"\$(readlink \$p)\" = \"\$(readlink -f /var/log)/\${1#/var/log/}\" ] && [ \"\$(stat -L -c %h \$p)\" = 1 ] || exit 43; ` +
		`[ \"\$(head -c 8192 \$p | wc -c)\" -eq \"\$(head -c 8192 \$p | tr -d \"\\000\" | wc -c)\" ] || exit 47; ` +
		`i=\$(stat -L -c %i \$p); s=\$(stat -L -c %s \$p); g=; ` +
		`o=0; [ \"\$s\" -le 1000000 ] || o=\$((s - 1000000)); ` +
		`if [ \"\$i\" = \"\$3\" ] && [ \"\$4\" -ge \"\$o\" ] && [ \"\$4\" -le \"\$s\" ]; then o=\$4; ` +
		`elif [ -n \"\$5\" ]; then g=1; o=0; [ \"\$s\" -le 20000000 ] || o=\$((s - 20000000)); fi; echo \"\$i \$s \$o\"; ` +
		`tail -c +\$((o + 1)) \$p | head -c \$((s - o)) | if [ -n \"\$g\" ]; then grep -iaF -e \"\$5\" | tail -n \"\$2\" | tail -c 1000000; else cat; fi" ` +
		`sh "$f" "$n" "$a" "${b:-0}" "$q" 2>/dev/null; r=$?; [ "$r" -eq 0 ] || end "$r"; end 0` + toolClose
)

// ToolOp is one of the scripts.
type ToolOp string

// The scripts by what they do, with the lines of input each reads after the
// first.
const (
	ToolProbe           ToolOp = "probe"
	ToolContainers      ToolOp = "containers"
	ToolContainerLogs   ToolOp = "container_logs"   // ID, lines, since, search
	ToolContainerChange ToolOp = "container_change" // ID, action
	ToolUnits           ToolOp = "units"
	ToolUnit            ToolOp = "unit"          // name
	ToolUnitChange      ToolOp = "unit_change"   // name, action
	ToolJournal         ToolOp = "journal"       // source, unit, since, until, priority, lines, cursor, search
	ToolCrontabRead     ToolOp = "crontab_read"  //
	ToolCrontabWrite    ToolOp = "crontab_write" // SHA-256 of old and new, then the new crontab
	ToolSystemCron      ToolOp = "system_cron"
	ToolSudoCheck       ToolOp = "sudo_check"
	ToolOverview        ToolOp = "overview"
	ToolCronRuns        ToolOp = "cron_runs"
	ToolUpdates         ToolOp = "updates"
	ToolUpdatePlan      ToolOp = "update_plan"    // name=version lines, an empty line
	ToolUpdateRefresh   ToolOp = "update_refresh" //
	ToolUpdateInstall   ToolOp = "update_install" // SHA-256 of the plan, "remove" or "", then as the plan
	ToolReboot          ToolOp = "reboot"
	ToolPoweroff        ToolOp = "poweroff"
	// The same for the other package managers (tools_updates.go).
	ToolDnfUpdates    ToolOp = "dnf_updates"
	ToolDnfPlan       ToolOp = "dnf_plan"
	ToolDnfRefresh    ToolOp = "dnf_refresh"
	ToolDnfInstall    ToolOp = "dnf_install"
	ToolZypperUpdates ToolOp = "zypper_updates"
	ToolZypperPlan    ToolOp = "zypper_plan"
	ToolZypperRefresh ToolOp = "zypper_refresh"
	ToolZypperInstall ToolOp = "zypper_install"
	ToolPacmanUpdates ToolOp = "pacman_updates"
	ToolPacmanPlan    ToolOp = "pacman_plan"
	ToolPacmanInstall ToolOp = "pacman_install"
	ToolSecurity      ToolOp = "security"
	ToolLogFiles      ToolOp = "log_files"
	ToolLogFile       ToolOp = "log_file" // path, lines, inode, offset, search
)

// toolScripts are the only commands RunTool runs. TestToolScripts checks that
// each is a constant and that a change says so.
var toolScripts = map[ToolOp]string{
	ToolProbe:           toolProbe,
	ToolContainers:      toolContainers,
	ToolContainerLogs:   toolContainerLogs,
	ToolContainerChange: toolContainerChange,
	ToolUnits:           toolUnits,
	ToolUnit:            toolUnit,
	ToolUnitChange:      toolUnitChange,
	ToolJournal:         toolJournal,
	ToolCrontabRead:     toolCrontabRead,
	ToolCrontabWrite:    toolCrontabWrite,
	ToolSystemCron:      toolSystemCron,
	ToolSudoCheck:       toolSudoCheck,
	ToolOverview:        toolOverview,
	ToolCronRuns:        toolCronRuns,
	ToolUpdates:         toolUpdates,
	ToolUpdatePlan:      toolUpdatePlan,
	ToolUpdateRefresh:   toolUpdateRefresh,
	ToolUpdateInstall:   toolUpdateInstall,
	ToolReboot:          toolReboot,
	ToolPoweroff:        toolPoweroff,
	ToolDnfUpdates:      toolDnfUpdates,
	ToolDnfPlan:         toolDnfPlan,
	ToolDnfRefresh:      toolDnfRefresh,
	ToolDnfInstall:      toolDnfInstall,
	ToolZypperUpdates:   toolZypperUpdates,
	ToolZypperPlan:      toolZypperPlan,
	ToolZypperRefresh:   toolZypperRefresh,
	ToolZypperInstall:   toolZypperInstall,
	ToolPacmanUpdates:   toolPacmanUpdates,
	ToolPacmanPlan:      toolPacmanPlan,
	ToolPacmanInstall:   toolPacmanInstall,
	ToolLogFiles:        toolLogFiles,
	ToolLogFile:         toolLogFile,
	ToolSecurity:        toolSecurity,
}

// Changes reports whether op changes the host, which needs
// change_server_tools.
func (op ToolOp) Changes() bool {
	switch op {
	case ToolContainerChange, ToolUnitChange, ToolCrontabWrite, ToolUpdateRefresh, ToolUpdateInstall, ToolReboot, ToolPoweroff,
		ToolDnfRefresh, ToolDnfInstall, ToolZypperRefresh, ToolZypperInstall, ToolPacmanInstall:
		return true
	}
	return false
}

// AsRoot reports whether op's script runs something through R, and so may be
// given a way to root. The others never get a password.
func (op ToolOp) AsRoot() bool {
	switch op {
	case ToolContainers, ToolContainerLogs, ToolContainerChange, ToolUnitChange, ToolJournal, ToolSystemCron, ToolSudoCheck,
		ToolCronRuns, ToolUpdateRefresh, ToolUpdateInstall, ToolReboot, ToolPoweroff, ToolLogFiles, ToolLogFile,
		ToolDnfPlan, ToolDnfRefresh, ToolDnfInstall, ToolZypperPlan, ToolZypperRefresh, ToolZypperInstall, ToolPacmanUpdates, ToolSecurity, ToolPacmanPlan, ToolPacmanInstall:
		return true
	}
	return false
}

// Bounds of one tool.
const (
	// MaxToolInput bounds what is sent: a crontab of 256 KiB and its hashes.
	MaxToolInput    = 256<<10 + 1024
	toolOutputLimit = 4 << 20
	toolJunkLimit   = 4 << 10
	// MaxSudoPassword is what sudo itself reads of a password.
	MaxSudoPassword = 255
	// minMasked: a shorter password is not looked for in an answer, since it
	// would match ordinary words.
	minMasked = 8
	// ToolTimeout is below the API's limit for one request, so that the
	// answer still says what happened.
	ToolTimeout = 25 * time.Second
)

// Errors of RunTool, besides exec's and the rechecks'.
var (
	ErrToolInput = errors.New("the tool's input is not valid")
	// ErrToolOutput: the answer has no begin or end mark: no POSIX shell, a
	// forced command, or an answer cut off.
	ErrToolOutput = errors.New("the tool's answer is not understood")
	// ErrSudoPassword: sudo refused the password. ErrSudoCounts is the same on
	// a host that counts failures to lock the account.
	ErrSudoPassword = errors.New("sudo did not accept the password")
	ErrSudoCounts   = fmt.Errorf("%w, and the host counts failures", ErrSudoPassword)
	// ErrSudoDenied: the login may not use sudo for everything.
	ErrSudoDenied = errors.New("the login may not use sudo")
	// ErrSudoTerminal: sudo or the shell of the host cannot take the password
	// this way.
	ErrSudoTerminal = errors.New("sudo cannot be used without a terminal")
	// ErrToolNotSent marks an error of RunTool from before anything, such as a
	// sudo password, went to the host.
	ErrToolNotSent = errors.New("nothing was sent to the host")
	// ErrLoginChanged: the host's address, jump hosts or login are not those
	// the connection was made with.
	ErrLoginChanged = errors.New("the host's address or login changed")
)

// Root is a tool's way to what needs root. The zero value has none: the script
// runs as the login. It never shows its password.
type Root struct {
	// Sudo: through "sudo -n", which works without a password.
	Sudo bool
	// Password is the sudo password the user typed, for "sudo -S". It stays
	// the caller's, who wipes it.
	Password []byte
}

// String and the rest keep the password out of logs and errors (T195).
func (r Root) String() string {
	return fmt.Sprintf("sshx.Root{Sudo:%t Password:%t}", r.Sudo, len(r.Password) > 0)
}

// GoString implements fmt.GoStringer for %#v.
func (r Root) GoString() string { return r.String() }

// Format writes the String form for every verb.
func (r Root) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, r.String()) }

// LogValue implements slog.LogValuer.
func (r Root) LogValue() slog.Value { return slog.StringValue(r.String()) }

// MarshalJSON writes the String form.
func (r Root) MarshalJSON() ([]byte, error) { return json.Marshal(r.String()) }

// ValidSudoPassword reports whether p can be sent as one line.
func ValidSudoPassword(p []byte) bool {
	return len(p) > 0 && len(p) <= MaxSudoPassword && !bytes.ContainsAny(p, "\n\r\x00")
}

// ToolResult is what a script printed between its marks, and its status.
type ToolResult struct {
	Output []byte
	Status int
}

// RunTool runs one of the fixed scripts on c, a connection that Connect opened
// for actorID in workspaceID. root is how it does what needs root. It checks
// the server tools' permission for op itself, then connect, the seal and every
// hop's pin again; with a sudo password also use_sudo, and that the host's
// address, jump hosts and login are still those of c (T196). args are the
// script's input lines; a line feed or NUL in one is refused, so that no value
// can pass for the next. body follows them as it is. The device's text is only
// ever in the result. Only internal/core/servertools may call it, and it audits
// (TestSessionCallers).
//
// done is closed once nothing of the script is left on the connection, which
// may be long after RunTool returned: a host that never closes the channel
// keeps its buffers, so the caller counts the script until then. The password
// is wiped from the script's input at that moment.
func (s *Service) RunTool(ctx context.Context, actorID, workspaceID string, c *Client, op ToolOp, root Root, args []string,
	body []byte, done chan<- struct{}) (_ ToolResult, failed error) {
	started := false
	defer func() {
		if !started && failed != nil {
			failed = notSent{failed}
		}
		if !started && done != nil {
			close(done)
		}
	}()
	toolCommand, ok := toolScripts[op]
	ask := len(root.Password) > 0
	if !ok || c == nil || c.client == nil || c.actorID != actorID || c.workspaceID != workspaceID ||
		(ask || root.Sudo) && !op.AsRoot() || ask && !ValidSudoPassword(root.Password) {
		return ToolResult{}, ErrToolInput
	}
	size := len("sudo\n") + len(root.Password) + 1 + len(body)
	for _, a := range args {
		if strings.ContainsAny(a, "\n\r\x00") {
			return ToolResult{}, ErrToolInput
		}
		size += len(a) + 1
	}
	if size > MaxToolInput {
		return ToolResult{}, ErrToolInput
	}
	perms := []rbac.Permission{rbac.PermViewServerTools}
	if op.Changes() {
		perms[0] = rbac.PermChangeServerTools
	}
	if ask {
		perms = append(perms, rbac.PermUseSudo)
	}
	for _, p := range perms {
		if err := s.authorizeHost(ctx, actorID, p, workspaceID, c.forHostID); err != nil {
			return ToolResult{}, err
		}
	}
	if err := s.recheck(ctx, actorID, workspaceID, c); err != nil {
		return ToolResult{}, err
	}
	if ask {
		if err := s.sameLogin(ctx, workspaceID, c); err != nil {
			return ToolResult{}, err
		}
	}
	// Of its full size at once, so that no smaller copy of the password stays
	// behind in memory.
	in := make([]byte, 0, size)
	switch {
	case ask:
		in = append(in, "ask\n"...)
		in = append(in, root.Password...)
	case root.Sudo:
		in = append(in, "sudo"...)
	}
	in = append(in, '\n')
	for _, a := range args {
		in = append(in, a...)
		in = append(in, '\n')
	}
	in = append(in, body...)
	var masked []byte
	if len(root.Password) >= minMasked {
		masked = bytes.Clone(root.Password)
		defer clear(masked)
	}
	started = true
	over := make(chan struct{})
	go func() {
		<-over
		clear(in)
		if done != nil {
			close(done)
		}
	}()
	res, err := exec(ctx, c, toolCommand, execLimits{Output: toolOutputLimit, Timeout: ToolTimeout, Input: in}, over)
	if err != nil {
		return ToolResult{}, err
	}
	// Nothing should echo the password. If something does, it goes no further;
	// the length stays, since answers count their parts.
	if masked != nil {
		res.Stdout = bytes.ReplaceAll(res.Stdout, masked, bytes.Repeat([]byte{'*'}, len(masked)))
	}
	out, err := parseTool(res.Stdout)
	if err != nil || !ask {
		return out, err
	}
	switch out.Status {
	case 51:
		return ToolResult{}, ErrSudoPassword
	case 52, 53:
		return ToolResult{}, ErrSudoTerminal
	case 54:
		return ToolResult{}, ErrSudoDenied
	case 55:
		return ToolResult{}, ErrSudoCounts
	}
	return out, nil
}

// notSent is an error that is ErrToolNotSent as well; its text stays.
type notSent struct{ error }

func (e notSent) Unwrap() error        { return e.error }
func (e notSent) Is(target error) bool { return target == ErrToolNotSent }

// CheckTools asks again for everything that lets actorID use a sudo password on
// c, without running anything (T195).
func (s *Service) CheckTools(ctx context.Context, actorID, workspaceID string, c *Client) error {
	for _, p := range []rbac.Permission{rbac.PermViewServerTools, rbac.PermUseSudo} {
		if err := s.authorizeHost(ctx, actorID, p, workspaceID, c.forHostID); err != nil {
			return err
		}
	}
	if err := s.recheck(ctx, actorID, workspaceID, c); err != nil {
		return err
	}
	return s.sameLogin(ctx, workspaceID, c)
}

var toolBegin, toolEnd = []byte("\n@@LRT:begin@@\n"), []byte("\n@@LRT:end:")

// parseTool cuts the answer out of a script's output.
func parseTool(out []byte) (ToolResult, error) {
	i := bytes.Index(out[:min(len(out), toolJunkLimit)], toolBegin)
	if i < 0 {
		return ToolResult{}, ErrToolOutput
	}
	// The begin mark's line feed may be the end mark's as well.
	out = out[i+len(toolBegin)-1:]
	j := bytes.LastIndex(out, toolEnd)
	if j < 0 {
		return ToolResult{}, ErrToolOutput
	}
	num, ok := bytes.CutSuffix(out[j+len(toolEnd):], []byte("@@\n"))
	status, err := strconv.Atoi(string(num))
	if !ok || err != nil || len(num) > 3 || status < 0 {
		return ToolResult{}, ErrToolOutput
	}
	return ToolResult{Output: out[min(1, j):j], Status: status}, nil
}
