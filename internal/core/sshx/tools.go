package sshx

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// The server tools (R0.15, G11, T184): Docker, cron, services and logs. Each
// script below is a constant. What varies, such as a container's ID, a search
// text or a crontab, is never part of a script: RunTool sends it on the
// script's standard input, where "read -r" puts it into a variable that is
// only ever used in double quotes. So no value can become a command, whatever
// it holds. The scripts hold no single quote, since each is one single-quoted
// word for the login's shell (POSIX shells, csh and fish read it the same).
//
// A script prints toolBegin, its answer, and toolEnd with a status. Its
// first input line is "sudo" to run what needs root through "sudo -n", which
// never asks for a password.
const (
	toolOpen = `env -i LRH="$HOME" LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/snap/bin sh -c '` +
		`end() { printf "\n@@LRT:end:%s@@\n" "$1"; exit 0; }; ` +
		`part() { printf "%s\n%s\n" "${#1}" "$1"; }; ` +
		`IFS= read -r m; if [ "$m" = sudo ]; then S="sudo -n"; else S=; fi; ` +
		`echo; echo "@@LRT:begin@@"; `
	toolClose = `'`

	// toolDocker is the Docker of the host itself: its own socket, and none
	// of the login's settings, which could name another machine.
	toolDocker = `D="docker -H unix:///var/run/docker.sock --config /nonexistent"; `

	toolProbe = toolOpen +
		`k() { printf "%s=%s\n" "$1" "$(printf "%s" "$2" | head -n 1 | head -c 200)"; }; ` +
		`k os "$(uname -s)"; k uid "$(id -u)"; k user "$(id -un)"; ` +
		`if [ "$(id -u)" = 0 ]; then r=root; ` +
		`elif command -v sudo >/dev/null && sudo -n true </dev/null >/dev/null 2>&1; then r=sudo; S="sudo -n"; else r=none; fi; k root "$r"; ` +
		`k now "$(date "+%s %z %Z")"; ` +
		`k zone "$(readlink -f /etc/localtime)"; k zonefile "$(cat /etc/timezone 2>/dev/null)"; ` +
		toolDocker +
		`d=absent; v=; if command -v docker >/dev/null; then v=$(docker --version 2>/dev/null </dev/null); ` +
		`if $D version </dev/null >/dev/null 2>&1; then d=direct; ` +
		`elif [ -n "$S" ] && $S $D version </dev/null >/dev/null 2>&1; then d=sudo; ` +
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
		`o=$($S $D ps -a --no-trunc --format "[{{json .ID}},{{json .Names}},{{json .Image}},{{json .Status}},{{json .Ports}},` +
		`{{json .CreatedAt}},{{json (.Label \"com.docker.compose.project\")}}]" </dev/null 2>/dev/null); r=$?; ` +
		`printf "%s\n" "$o" | head -n 501; end "$r"` + toolClose

	toolContainerCheck = `IFS= read -r i; ` + toolDocker +
		`h=$($S $D inspect --type container --format "{{.Id}}" "$i" </dev/null 2>/dev/null); [ -n "$i" ] && [ "$h" = "$i" ] || end 44; `

	toolContainerLogs = toolOpen + toolContainerCheck +
		`IFS= read -r n; IFS= read -r s; IFS= read -r q; ` +
		`set -- --timestamps; if [ -n "$s" ]; then set -- "$@" --since "$s"; fi; ` +
		`if [ -n "$q" ]; then $S $D logs "$@" --tail 20000 "$i" </dev/null 2>&1 | tr -d "\000" | grep -iF -e "$q" | tail -n "$n" | tail -c 1000000; ` +
		`else $S $D logs "$@" --tail "$n" "$i" </dev/null 2>&1 | tail -c 1000000; fi; end 0` + toolClose

	toolContainerChange = toolOpen + toolContainerCheck +
		`IFS= read -r a; case "$a" in start) $S $D start "$i" </dev/null >/dev/null 2>&1;; ` +
		`stop) $S $D stop -t 10 "$i" </dev/null >/dev/null 2>&1;; ` +
		`restart) $S $D restart -t 10 "$i" </dev/null >/dev/null 2>&1;; *) end 43;; esac; end "$?"` + toolClose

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
		`$S systemctl --no-ask-password --no-pager "$a" -- "$u" </dev/null >/dev/null 2>&1; end "$?"` + toolClose

	// The newest entries first; those after a cursor come oldest first, since
	// "-r" would turn "after" round. With a search text the last 50,000
	// entries are looked through. The journal writes a message with control
	// characters, colours for example, as a list of bytes, which a search
	// cannot match: those come along, and the caller looks into them.
	toolJournal = toolOpen +
		`IFS= read -r u; IFS= read -r a; IFS= read -r b; IFS= read -r p; IFS= read -r n; IFS= read -r c; IFS= read -r q; ` +
		`set -- --no-pager -q -o json -p "$p"; ` +
		`if journalctl --help 2>/dev/null </dev/null | grep -q -e --output-fields; then ` +
		`set -- "$@" --output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_COMM,_SYSTEMD_UNIT; fi; ` +
		`if [ -n "$u" ]; then set -- "$@" -u "$u"; fi; ` +
		`if [ -n "$a" ]; then set -- "$@" --since "@$a"; fi; ` +
		`if [ -n "$b" ]; then set -- "$@" --until "@$b"; fi; ` +
		`find() { if [ -n "$q" ]; then grep -iF -e "$q" -e "\"MESSAGE\":[" -e "\"MESSAGE\" : ["; else cat; fi; }; ` +
		`if [ -n "$q" ]; then n=50000; fi; ` +
		`if [ -n "$c" ]; then $S journalctl "$@" --after-cursor "$c" -n "$n" </dev/null 2>/dev/null | find | tail -c 3000000; ` +
		`else $S journalctl "$@" -r -n "$n" </dev/null 2>/dev/null | find | head -c 3000000; fi; end 0` + toolClose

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

	toolSystemCron = toolOpen +
		`for f in /etc/crontab /etc/cron.d/*; do [ -f "$f" ] || continue; part "$f"; ` +
		`if $S test -r "$f" </dev/null; then echo yes; c=$($S head -c 65537 "$f" </dev/null; echo x); part "${c%x}"; else echo no; part ""; fi; done | head -c 1000000; ` +
		`echo "@@LRT:dirs@@"; for d in hourly daily weekly monthly; do ` +
		`for f in "/etc/cron.$d"/*; do [ -f "$f" ] && part "$f"; done; done | head -c 200000; end 0` + toolClose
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
	ToolJournal         ToolOp = "journal"       // unit, since, until, priority, lines, cursor, search
	ToolCrontabRead     ToolOp = "crontab_read"  //
	ToolCrontabWrite    ToolOp = "crontab_write" // SHA-256 of old and new, then the new crontab
	ToolSystemCron      ToolOp = "system_cron"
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
}

// Changes reports whether op changes the host, which needs
// change_server_tools.
func (op ToolOp) Changes() bool {
	return op == ToolContainerChange || op == ToolUnitChange || op == ToolCrontabWrite
}

// Bounds of one tool.
const (
	// MaxToolInput bounds what is sent: a crontab of 256 KiB and its hashes.
	MaxToolInput    = 256<<10 + 1024
	toolOutputLimit = 4 << 20
	toolJunkLimit   = 4 << 10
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
)

// ToolResult is what a script printed between its marks, and its status.
type ToolResult struct {
	Output []byte
	Status int
}

// RunTool runs one of the fixed scripts on c, a connection that Connect opened
// for actorID in workspaceID. sudo runs what needs root through "sudo -n". It
// checks the server tools' permission for op itself, then connect, the seal
// and every hop's pin again. args are the script's input lines; a line feed or
// NUL in one is refused, so that no value can pass for the next. body follows
// them as it is. The device's text is only ever in the result. Only
// internal/core/servertools may call it, and it audits (TestSessionCallers).
//
// done is closed once nothing of the script is left on the connection, which
// may be long after RunTool returned: a host that never closes the channel
// keeps its buffers, so the caller counts the script until then.
func (s *Service) RunTool(ctx context.Context, actorID, workspaceID string, c *Client, op ToolOp, sudo bool, args []string,
	body []byte, done chan<- struct{}) (ToolResult, error) {
	started := false
	defer func() {
		if !started && done != nil {
			close(done)
		}
	}()
	toolCommand, ok := toolScripts[op]
	if !ok || c == nil || c.client == nil || c.actorID != actorID || c.workspaceID != workspaceID {
		return ToolResult{}, ErrToolInput
	}
	var in bytes.Buffer
	if sudo {
		in.WriteString("sudo")
	}
	in.WriteByte('\n')
	for _, a := range args {
		if bytes.ContainsAny([]byte(a), "\n\r\x00") {
			return ToolResult{}, ErrToolInput
		}
		in.WriteString(a)
		in.WriteByte('\n')
	}
	in.Write(body)
	if in.Len() > MaxToolInput {
		return ToolResult{}, ErrToolInput
	}
	perm := rbac.PermViewServerTools
	if op.Changes() {
		perm = rbac.PermChangeServerTools
	}
	if err := s.authorizeHost(ctx, actorID, perm, workspaceID, c.forHostID); err != nil {
		return ToolResult{}, err
	}
	if err := s.recheck(ctx, actorID, workspaceID, c); err != nil {
		return ToolResult{}, err
	}
	started = true
	res, err := exec(ctx, c, toolCommand, execLimits{Output: toolOutputLimit, Timeout: ToolTimeout, Input: in.Bytes()}, done)
	if err != nil {
		return ToolResult{}, err
	}
	return parseTool(res.Stdout)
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
