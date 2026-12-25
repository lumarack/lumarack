package sshx

// Updates on hosts without apt (R0.17, T209): dnf (also under the name yum),
// zypper and pacman. The rules are those of the scripts in tools.go: constants
// without a single quote, values on standard input, used in double quotes.
//
// Three things differ from apt. These managers work out a plan only as root.
// The unit stays loaded after a good end, until the next start or restart of
// the server, since no history that every login may read tells how it ended.
// And zypper on Tumbleweed and pacman only update everything at once: a rolling
// system that is updated in part breaks.
const (
	// toolOtherUnit is toolUpdateUnit for a unit that stays after its end.
	toolOtherUnit = `U=lumarack-update.service; ` +
		`busy() { b=$(systemctl show -p ActiveState -p SubState -- "$U" </dev/null 2>/dev/null | tr "\n" " "); ` +
		`case "$b" in *SubState=exited*) return 1;; *=active*|*=activating*|*=deactivating*|*=reloading*) return 0;; esac; return 1; }; ` +
		`ready() { [ -d /run/systemd/system ] && command -v systemd-run >/dev/null || end 42; busy && end 45; }; ` +
		// Under one lock as root, since two starts can come at once: a unit that
		// is at work is never stopped, only one that is over makes room.
		`go() { d="$1"; shift; R /bin/sh -c "command -v flock >/dev/null || exit 42; exec 9</root; flock -n 9 || exit 45; ` +
		`case \"\$(systemctl show -p SubState -- \"\$1\" 2>/dev/null)\" in SubState=exited|SubState=failed|SubState=dead|\"\") ;; *) exit 45;; esac; ` +
		`systemctl --no-ask-password stop \"\$1\" >/dev/null 2>&1; systemctl --no-ask-password reset-failed \"\$1\" >/dev/null 2>&1; u=\"\$1\"; d=\"\$2\"; shift 2; ` +
		`systemd-run --quiet --no-ask-password --unit=\"\$u\" --description=\"\$d\" --remain-after-exit -p KillMode=process -p TimeoutStopSec=900 ` +
		`-p \"SuccessExitStatus=102 103\" --setenv=LC_ALL=C.UTF-8 -- \"\$@\" 9>&- || exit 49" sh "$U" "$d" "$@" >/dev/null 2>&1; r=$?; [ "$r" -eq 0 ] && end 0; gone; ` +
		`case "$r" in 42|45) end "$r";; esac; busy && end 45; end 49; }; gone() { :; }; `

	// toolOtherState is what every list begins with. Configuration files that
	// the package manager put beside the admin's are counted, too.
	toolOtherState = toolRestart +
		`p=no; [ -d /run/systemd/system ] && command -v systemd-run >/dev/null && p=yes; k units "$p"; ` +
		`echo "@@LRT:unit@@"; systemctl show --no-pager -p LoadState -p ActiveState -p SubState -p ExecMainStatus -p Description ` +
		`-p ExecMainStartTimestamp -p ExecMainExitTimestamp -- "$U" </dev/null 2>/dev/null | head -c 4000; ` +
		`echo "@@LRT:config@@"; find /etc -xdev -type f "(" -name "*.rpmnew" -o -name "*.rpmsave" -o -name "*.pacnew" -o -name "*.pacsave" ")" 2>/dev/null | head -n 50; `

	// toolSamePlan ends unless the plan in o is the one that was shown (h).
	toolSamePlan = `[ -n "$o" ] && [ "$(printf "%s" "$o" | sha256sum | head -c 64)" = "$h" ] || end 46; `

	// toolArgs reads the chosen lines up to an empty one.
	toolArgs = `set --; while IFS= read -r x && [ -n "$x" ]; do set -- "$@" "$x"; done; `

	// --- dnf ---

	// The lists are read from the system's own cache, which every login may
	// read, so that nothing is downloaded into a cache of the login's. T takes
	// the log that dnf insists on, and goes at the end. dnf 4 keeps a small
	// folder of its own for each login in /var/tmp, as whenever it is asked.
	toolDnf = toolOtherUnit + `command -v dnf >/dev/null || end 44; ` +
		`case "$(readlink -f "$(command -v dnf)")" in *dnf5) v=5; c=/var/cache/libdnf5;; *) v=4; c=/var/cache/dnf;; esac; ` +
		`L() { XDG_STATE_HOME="$T" XDG_CACHE_HOME="$T" dnf -q -C --setopt=cachedir="$c" --setopt=logdir="$T" "$@" 2>/dev/null </dev/null; }; ` +
		// The table of the transaction alone; the blanks between its columns
		// depend on the longest name.
		`P() { R /usr/bin/env LC_ALL=C dnf --setopt=metadata_expire=never --assumeno upgrade "$@" 2>/dev/null | ` +
		`sed -n -e "/^ *Package  *Arch/,/^Transaction Summary/p" | sed -e 1d -e "\$d" | tr -s " " | head -c 1000000; }; `

	toolDnfUpdates = toolOpen + toolDnf +
		`T=$(mktemp -d /tmp/lumarack.XXXXXXXX) || end 48; trap "rm -rf \"$T\"" EXIT; ` +
		`t=0; for f in "$c"/*/repodata; do x=$(stat -c %Y "$f" 2>/dev/null || echo 0); if [ "$x" -gt "$t" ]; then t=$x; fi; done; k listed "$t"; ` +
		`q="%{name}|%{evr}|%{arch}|%{repoid}"; if [ "$v" = 5 ]; then q="$q\n"; fi; ` +
		`o=$(L repoquery --upgrades --latest-limit=1 --qf "$q"); r=$?; p=no; [ "$r" -eq 0 ] && [ "$t" -gt 0 ] && p=yes; k known "$p"; ` +
		toolOtherState + `echo "@@LRT:list@@"; printf "%s\n" "$o" | head -n 5000; ` +
		`echo "@@LRT:security@@"; if [ "$v" = 5 ]; then A() { L advisory list "$@"; }; else A() { L updateinfo list "$@"; }; fi; ` +
		// Repositories without a single advisory do not say what is for security.
		`if o=$(A --security); then if [ -n "$o" ] || [ -n "$(A --all | head -n 1)" ]; then echo known; printf "%s\n" "$o" | head -n 20000 | head -c 1500000; fi; fi; ` +
		`echo "@@LRT:installed@@"; rpm -qa --qf "%{NAME}|%{ARCH}|%{EVR}\n" 2>/dev/null </dev/null | head -n 20000 | head -c 1500000; end 0` + toolClose

	toolDnfPlan = toolOpen + toolDnf + toolArgs + `[ "$#" -gt 0 ] || end 43; o=$(P "$@"); if [ -z "$o" ]; then ` +
		`part "$(R /usr/bin/env LC_ALL=C dnf --setopt=metadata_expire=never --assumeno upgrade "$@" 2>&1 | grep -E "^ +- |^ *Problem" | head -n 20)"; end 49; fi; ` +
		`part "$o"; end 0` + toolClose

	toolDnfRefresh = toolOpen + toolDnf + `ready; go "Lumarack: refresh the package list" dnf -q makecache --refresh` + toolClose

	toolDnfInstall = toolOpen + toolDnf + toolAtWork + `IFS= read -r h; ` + toolArgs + `[ "$#" -gt 0 ] || end 43; ` +
		`ready; atwork && end 45; o=$(P "$@"); ` + toolSamePlan +
		`go "Lumarack: install updates" dnf -y --setopt=metadata_expire=never upgrade "$@"` + toolClose

	// --- zypper ---

	// f is yes on the rolling releases, which take a full upgrade only.
	toolZypper = toolOtherUnit + `command -v zypper >/dev/null || end 44; f=no; ` +
		`case "$(sed -n "s/^ID=//p" /etc/os-release 2>/dev/null | tr -d "\"")" in *tumbleweed*|*slowroll*) f=yes;; esac; ` +
		`P() { if [ "$f" = yes ]; then set -- dup --dry-run; else set -- install --dry-run -t patch "$@"; fi; ` +
		`R /usr/bin/env LC_ALL=C.UTF-8 zypper -n --no-refresh -x "$@" 2>/dev/null; }; ` +
		`cutplan() { sed -n "/<install-summary/,/<.install-summary>/p" | grep -E "^</?to-|^<solvable " | head -c 1500000; }; `

	toolZypperUpdates = toolOpen + toolZypper +
		`t=0; for x in $(stat -c %Y /var/cache/zypp/raw/*/repodata 2>/dev/null </dev/null); do if [ "$x" -gt "$t" ]; then t=$x; fi; done; k listed "$t"; k full "$f"; ` +
		`if [ "$f" = yes ]; then set -- list-updates; else set -- list-patches; fi; ` +
		`o=$(LC_ALL=C.UTF-8 zypper -n --no-refresh -x "$@" 2>/dev/null </dev/null); r=$?; p=no; [ "$r" -eq 0 ] && [ "$t" -gt 0 ] && p=yes; k known "$p"; ` +
		toolOtherState + `echo "@@LRT:list@@"; printf "%s\n" "$o" | grep -E "^ *<update " | head -c 1500000; end 0` + toolClose

	toolZypperPlan = toolOpen + toolZypper + toolArgs + `[ "$#" -gt 0 ] || [ "$f" = yes ] || end 43; ` +
		`a=$(P "$@"); o=$(printf "%s\n" "$a" | cutplan); if [ -z "$o" ]; then ` +
		`part "$(printf "%s\n" "$a" | grep -E "roblem|onflict|nothing provides|not found" | head -n 20)"; end 49; fi; part "$o"; end 0` + toolClose

	toolZypperRefresh = toolOpen + toolZypper + `ready; go "Lumarack: refresh the package list" zypper -n refresh` + toolClose

	// Without a tty zypper takes its safe default for every question: it
	// refuses unknown keys, licences it was not told to accept, and conflicts.
	toolZypperInstall = toolOpen + toolZypper + toolAtWork + `IFS= read -r h; ` + toolArgs + `[ "$#" -gt 0 ] || [ "$f" = yes ] || end 43; ` +
		`ready; atwork && end 45; o=$(P "$@" | cutplan); ` + toolSamePlan +
		`if [ "$f" = yes ]; then set -- dup; else set -- install -t patch "$@"; fi; ` +
		`go "Lumarack: install updates" zypper -n --no-refresh "$@"` + toolClose

	// --- pacman ---

	// The fresh lists go into a folder of their own below /run, never into the
	// system's: a refreshed list without the upgrade is the trap that breaks a
	// rolling system with the next single package. F fills it as root and prints
	// its path, or nothing.
	toolPacman = toolOtherUnit + `command -v pacman >/dev/null || end 44; ` +
		`B=$(pacman-conf DBPath 2>/dev/null </dev/null); case "$B" in /*) ;; *) B=/var/lib/pacman/;; esac; B="${B%/}"; ` +
		`F() { R /bin/sh -c "umask 022; T=\$(mktemp -d /run/lumarack.XXXXXXXX) || exit 1; chmod 755 \$T; ln -s \"\$1/local\" \$T/local; ` +
		`find /run -maxdepth 1 -name \"lumarack.????????\" -type d -user root -mmin +60 -exec rm -rf {} +; if LC_ALL=C timeout 20 pacman -Sy --noconfirm --noprogressbar --dbpath \$T --logfile /dev/null >/dev/null 2>&1; then echo \$T; else rm -rf \$T; fi" sh "$B"; }; ` +
		`D() { case "$1" in /run/lumarack.????????) R rm -rf "$1";; esac; }; ` +
		// The questions pacman answers itself, such as a replaced package,
		// are lines of the plan, too.
		`P() { R /usr/bin/env LC_ALL=C pacman -Su --print --noconfirm --color never --dbpath "$1" --logfile /dev/null --print-format "@%n|%v|%r|%R" 2>&1 | ` +
		`grep -E "^@|^:: |^error|conflict" | grep -v -E "^:: (Starting full|Synchronizing)" | head -c 1000000; }; `

	// In: "fresh" to look for new updates, which needs root.
	toolPacmanUpdates = toolOpen + toolPacman + `IFS= read -r w; T=; t=$(stat -c %Y "$B/sync" 2>/dev/null || echo 0); ` +
		`if [ "$w" = fresh ]; then T=$(F); [ -n "$T" ] || end 49; t=$(date +%s); fi; k listed "$t"; k full yes; k known yes; ` +
		toolOtherState + `echo "@@LRT:list@@"; LC_ALL=C pacman -Qu --color never --dbpath "${T:-$B}" 2>/dev/null </dev/null | head -n 5000; D "$T"; end 0` + toolClose

	toolPacmanPlan = toolOpen + toolPacman + `T=$(F); [ -n "$T" ] || end 47; o=$(P "$T"); D "$T"; ` +
		`case "$o" in *@*) ;; *) part "$(printf "%s\n" "$o" | head -n 20)"; end 49;; esac; ` +
		`part "$o"; echo "@@LRT:installed@@"; pacman -Q --color never 2>/dev/null </dev/null | head -n 20000; end 0` + toolClose

	// The unit puts exactly the lists that were checked in place of the
	// system's and upgrades everything right after. The option at the end marks
	// Lumarack's runs in pacman's log and matches no file.
	toolPacmanInstall = toolOpen + toolPacman + toolAtWork + `IFS= read -r h; ready; atwork && end 45; [ -e "$B/db.lck" ] && end 45; ` +
		`T=$(F); [ -n "$T" ] || end 47; o=$(P "$T"); [ "$(printf "%s" "$o" | sha256sum | head -c 64)" = "$h" ] || { D "$T"; end 46; }; gone() { D "$T"; }; ` +
		`go "Lumarack: install updates" /bin/sh -c "r=1; [ -e \"\$2/db.lck\" ] || { cp -f \"\$1\"/sync/* \"\$2/sync/\"; r=\$?; }; rm -rf \"\$1\"; [ \$r -eq 0 ] || exit 1; ` +
		`exec pacman -Su --noconfirm --noprogressbar --color never --overwrite lumarack/none" sh "$T" "$B"` + toolClose
)
