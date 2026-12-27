// Package shellprompt builds the Lumarack prompt for bash, zsh, PowerShell
// and cmd (R0.12). The scripts are constants plus values of two closed lists,
// the style and the environment: nothing a user or a host chose is ever part
// of a script. Names a prompt shows (user, host, directory, branch) are read
// by the shell at each prompt, with unprintable characters replaced, and are
// never expanded a second time (T135).
//
// Nothing here runs anything: sshx and localterm start the shells.
package shellprompt

import (
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
)

// Style is how the prompt looks. The zero value is off.
type Style string

// The styles. Powerline uses the separator and branch glyphs that the
// terminal draws itself; the others need no special glyph.
const (
	Off       Style = ""
	Powerline Style = "powerline"
	Blocks    Style = "blocks"
	Plain     Style = "plain"
)

// ParseStyle accepts the three styles; anything else is not a style.
func ParseStyle(s string) (Style, bool) {
	switch v := Style(s); v {
	case Powerline, Blocks, Plain:
		return v, true
	}
	return Off, false
}

// Look is one prompt: a style and the host's environment ("" for none).
type Look struct {
	Style Style
	Env   string
	// Root gives the root shells of "sudo -i", "sudo -s" and "sudo su -" the
	// prompt too (R0.19, T224). Only a bash on an SSH host can do that.
	Root bool
}

// env returns the environment's background colour and word. The colours are
// ANSI ones, so they follow the terminal's colour scheme; the word is shown
// too, so that colour never says it alone.
func (l Look) env() (bg int, word string) {
	switch l.Env {
	case "prod":
		return 41, "PROD"
	case "staging":
		return 43, "STAGING"
	case "lab":
		return 46, "LAB"
	}
	return 42, ""
}

// Probe is the fixed command that asks a host for its login shell before
// anything is set up (T134). A device that is no POSIX host does not answer
// in this form and gets a plain shell.
const Probe = `printf 'lumarack-shell:%s\n' "$SHELL"`

var probeLine = regexp.MustCompile(`^lumarack-shell:(/(?:[A-Za-z0-9._-]+/)*(bash|zsh))\r?$`)

// ProbedShell reads Probe's output: the absolute path of bash or zsh, and
// which of the two it is.
func ProbedShell(out []byte) (path, name string, ok bool) {
	for _, line := range strings.Split(string(out), "\n") {
		if m := probeLine.FindStringSubmatch(line); m != nil {
			return m[1], m[2], true
		}
	}
	return "", "", false
}

// quote makes s one word of a POSIX shell.
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Command is the exec command that starts the probed shell with the prompt.
// Nothing is written on the host: bash reads its setup from a pipe, zsh gets
// its prompt in the environment (T136). "" when there is nothing to do.
func Command(path, name string, l Look) string {
	if l.Style == Off {
		return ""
	}
	switch name {
	case "bash":
		return "exec " + path + " --rcfile <(printf '%s' " + quote(BashRC(l)) + ") -i"
	case "zsh":
		return "PS1=" + quote(ZshPrompt(l)) + " exec " + path + " -o promptsubst -l"
	}
	return ""
}

// sgr is an ANSI colour sequence as bash's $'...' writes it, inside the
// marks that tell readline it takes no room.
func sgr(params ...int) string {
	s := make([]string, len(params))
	for i, p := range params {
		s[i] = strconv.Itoa(p)
	}
	return `\[\e[` + strings.Join(s, ";") + `m\]`
}

const (
	sep    = "\ue0b0" // the powerline separator
	branch = "\ue0a0" // the powerline branch mark

	blueBG, yellowBG, redBG = 44, 43, 41
)

// filled is a segment in the colour of the background bg: reverse video, so
// that its text takes the terminal's background colour. A scheme's colours are
// readable on that; its black and white need not be readable on them.
func filled(bg int) string { return sgr(0, 7, bg-10) }

// BashRC is the file bash reads instead of ~/.bashrc: it reads the login
// files a login shell would, then sets the prompt, unless the user already
// runs a prompt framework.
func BashRC(l Look) string {
	if l.Root {
		return bashRC(l, loginFiles, sudoFunc(l))
	}
	return bashRC(l, loginFiles, "")
}

// loginFiles are what a login bash reads.
const loginFiles = `[ -r /etc/profile ] && . /etc/profile
for __lr_f in "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
  if [ -r "$__lr_f" ]; then . "$__lr_f"; break; fi
done
unset __lr_f
`

// rootFiles are loginFiles, or what "sudo -s" reads: the user's own .bashrc.
const rootFiles = `if [ -n "${__lr_nologin-}" ]; then
  [ -r "$HOME/.bashrc" ] && . "$HOME/.bashrc"
else
` + loginFiles + `fi
unset __lr_nologin
`

// sudoFunc is a function that starts the root shell of three exact commands
// with the prompt, and hands every other use of sudo on as it is (T224).
//
// The setup travels as an argument in base64: sudo puts a backslash before
// every other character, which would lose a new line, and leaves a $ to the
// next shell. Nothing is written on the host. sudo is asked first whether its
// rules allow the longer command; where they do not, or where this cannot be
// done, exactly what was typed runs. Its password is asked by sudo itself.
func sudoFunc(l Look) string {
	rc := base64.StdEncoding.EncodeToString([]byte(bashRC(Look{Style: l.Style, Env: l.Env}, rootFiles, "")))
	return `if ! declare -F sudo >/dev/null 2>&1; then
function sudo {
  local IFS=' '
  local sh= how="$#:$*" start why
  local -a run=() check=()
  if [ -t 0 ] && [ -t 1 ] && [ -t 2 ] && type -P base64 >/dev/null; then
    case $how in
      1:-i | '2:su -') sh=$(getent passwd root 2>/dev/null) sh=${sh##*:} ;;
      1:-s) sh=${SHELL-} ;;
    esac
  fi
  if [[ $sh =~ ^(/[A-Za-z0-9._-]+)*/bash$ ]]; then
    start="exec $sh --rcfile <(echo ` + rc + ` | base64 -d) -i"
    case $how in
      1:-i) run=(-i "$sh" -c "$start") check=("$sh" -c "$start") ;;
      1:-s) run=(-s "$sh" -c "__lr_nologin=1 $start") check=("$sh" -c "__lr_nologin=1 $start") ;;
      *)
        case $(su --help 2>&1) in
          *--session-command*) run=(su - --session-command "$start") check=("${run[@]}") ;;
        esac ;;
    esac
  fi
  if [ "${#run[@]}" -gt 0 ]; then
    if ! why=$(LC_ALL=C command sudo -n -l "${check[@]}" 2>&1 >/dev/null); then
      case $why in
        *password*required* | *authentication*required*)
          command sudo -v || return
          command sudo -n -l "${check[@]}" >/dev/null 2>&1 || run=() ;;
        *) run=() ;;
      esac
    fi
  fi
  if [ "${#run[@]}" -gt 0 ]; then command sudo "${run[@]}"; else command sudo "$@"; fi
}
fi
`
}

// bashRC reads files, sets the prompt and then runs more, unless the user
// already runs a prompt framework.
func bashRC(l Look, files, more string) string {
	bg, word := l.env()
	who := "${__lr_who}"
	if word != "" {
		who = word + " " + who
	}
	var ps1 strings.Builder
	switch l.Style {
	case Plain:
		ps1.WriteString(sgr(1, bg-10) + who + sgr(0) + ":" + sgr(34) + "${__lr_dir}" + sgr(0) +
			"${__lr_git:+ (}${__lr_git}${__lr_git:+)}${__lr_code:+ " + sgr(31) + "exit }${__lr_code}" + sgr(0) +
			" ${__lr_sign} ")
	default:
		// A segment's colour, its text and, for the powerline style, the
		// separator into the next one.
		next := func(from, to int) string {
			if l.Style == Powerline {
				return "${__lr_sep:+" + sgr(0, from-10, to) + "}${__lr_sep}"
			}
			return ""
		}
		end := func(from int) string {
			if l.Style == Powerline {
				return sgr(0) + sgr(from-10) + "${__lr_sep}" + sgr(0)
			}
			return sgr(0)
		}
		// Root stands out whatever the environment is.
		ps1.WriteString(`\[\e[${__lr_whocolor}m\] ` + who + " ")
		if l.Style == Powerline {
			ps1.WriteString(`\[\e[0;${__lr_whoedge};44m\]${__lr_sep}`)
		}
		ps1.WriteString(filled(blueBG) + " ${__lr_dir} ")
		ps1.WriteString("${__lr_git:+" + next(blueBG, yellowBG) + filled(yellowBG) + " }${__lr_git:+${__lr_mark}}${__lr_git}${__lr_git:+ }")
		ps1.WriteString("${__lr_git:+" + end(yellowBG) + "}${__lr_nogit:+" + end(blueBG) + "}")
		ps1.WriteString("${__lr_code:+ " + filled(redBG) + " exit }${__lr_code}${__lr_code:+ " + sgr(0) + "}")
		ps1.WriteString(" ${__lr_sign} ")
	}
	whoColor, whoEdge := "0;7;"+strconv.Itoa(bg-10), strconv.Itoa(bg-10)
	// The glyphs need a UTF-8 locale, else readline counts their bytes.
	glyphs := ""
	if l.Style == Powerline {
		glyphs = `case ${LC_ALL:-${LC_CTYPE:-${LANG-}}} in *[Uu][Tt][Ff]*) __lr_sep=$'\xee\x82\xb0' __lr_mark=$'\xee\x82\xa0 ';; esac` + "\n"
	}
	return files + `__lr_sep= __lr_mark=
__lr_user=${USER:-${LOGNAME:-${USERNAME:-$(id -un 2>/dev/null)}}}
` + glyphs + `__lr_clean() { printf -v "$1" '%s' "${2//[^[:print:]]/?}"; }
__lr_gitinfo() {
  __lr_git=
  local d=$PWD g= h= s= i=0
  while [ -n "$d" ] && [ "$i" -lt 40 ]; do
    if [ -d "$d/.git" ]; then g=$d/.git; break; fi
    if [ -f "$d/.git" ]; then
      IFS= read -r -n 4096 g < "$d/.git"
      g=${g#gitdir: }
      case $g in *\?* | \\* | /[/\\]*) return 0 ;; /* | ?:*) ;; *) g=$d/$g ;; esac
      break
    fi
    d=${d%/*}; i=$((i+1))
  done
  [ -n "$g" ] && [ -f "$g/HEAD" ] || return 0
  IFS= read -r -n 256 h < "$g/HEAD"
  case $h in
    'ref: refs/heads/'*) h=${h#ref: refs/heads/} ;;
    *) h=${h:0:8} s=detached ;;
  esac
  if [ -d "$g/rebase-merge" ] || [ -d "$g/rebase-apply" ]; then s=rebase; fi
  [ -f "$g/MERGE_HEAD" ] && s=merge
  [ -f "$g/CHERRY_PICK_HEAD" ] && s=cherry-pick
  [ -f "$g/BISECT_LOG" ] && s=bisect
  __lr_clean __lr_git "${h:0:80}${s:+ [$s]}"
}
__lr_osc7() {
  local LC_ALL=C p=$PWD o= c i=0
  [ "${#p}" -le 1024 ] || return 0
  while [ "$i" -lt "${#p}" ]; do
    c=${p:i:1}
    case $c in
      [A-Za-z0-9/._~-]) o+=$c ;;
      *) printf -v c '%%%02X' "'$c"; o+=${c: -3} ;;
    esac
    i=$((i+1))
  done
  printf '\e]7;file://%s\a' "$o"
}
__lr_prompt() {
  local code=$?
  __lr_code= __lr_sign='$' __lr_whocolor=` + quote(whoColor) + ` __lr_whoedge=` + whoEdge + `
  [ "$code" -eq 0 ] || __lr_code=$code
  if [ "${EUID:-1}" -eq 0 ]; then __lr_sign='#' __lr_whocolor='0;7;31' __lr_whoedge=31; fi
  __lr_clean __lr_who "${__lr_user}@${HOSTNAME%%.*}"
  __lr_clean __lr_dir "${PWD/#$HOME/\~}"
  __lr_gitinfo
  __lr_nogit=; [ -n "$__lr_git" ] || __lr_nogit=1
  __lr_osc7
  return "$code"
}
if [ -z "${STARSHIP_SHELL-}" ] && [ -z "${OSH-}" ] && ! declare -F starship_precmd _omp_hook p10k >/dev/null 2>&1; then
  shopt -s promptvars
  PS1=` + quote(ps1.String()) + `
  PROMPT_COMMAND="__lr_prompt${PROMPT_COMMAND:+;$PROMPT_COMMAND}"
` + more + `fi
`
}

// ZshPrompt is the PS1 given to zsh in its environment. A prompt the user's
// own start files set replaces it.
func ZshPrompt(l Look) string {
	bg, word := l.env()
	color := map[int]string{41: "red", 42: "green", 43: "yellow", 46: "cyan"}[bg]
	who := "%n@%m"
	if word != "" {
		who = word + " " + who
	}
	dir := `${${${PWD/#$HOME/~}//[^[:print:]]/?}//\%/%%}`
	// The branch is read from .git without running git; the loop is one
	// command substitution, whose output is not expanded again.
	mark := ""
	if l.Style == Powerline {
		mark = branch + " "
	}
	git := `$(d=$PWD; while [ -n "$d" ] && [ ! -e "$d/.git" ]; do d=${d%/*}; done; g=$d/.git; ` +
		`if [ -f "$g" ]; then read -r -u0 -k 4096 g < "$g"; g=${g%%$'\n'*}; g=${g#gitdir: }; ` +
		`case $g in *\?* | \\* | /[/\\]*) d= ;; /*) ;; *) g=$d/$g ;; esac; fi; ` +
		`if [ -n "$d" ] && [ -f "$g/HEAD" ]; then read -r -u0 -k 256 h < "$g/HEAD"; h=${h%%$'\n'*}; h=${h#ref: refs/heads/}; ` +
		`h=${h//[^[:print:]]/?}; print -rn -- " ` + mark + `${h//\%/%%} "; fi)`
	switch l.Style {
	case Plain:
		return "%B%F{" + color + "}" + who + "%f%b:%F{blue}" + dir + "%f" + git + "%(?.. %F{red}exit %?%f) %# "
	case Powerline:
		return "%(!.%F{red}.%F{" + color + "})%S " + who + " %s%K{blue}" + sep + "%k%F{blue}%S " + dir + " %s" + sep + "%f" +
			"%F{yellow}" + git + "%f%(?.. %F{red}%S exit %? %s%f) %# "
	}
	return "%(!.%F{red}.%F{" + color + "})%S " + who + " %s%F{blue}%S " + dir + " %s%f%F{yellow}" +
		git + "%f%(?.. %F{red}%S exit %? %s%f) %# "
}

// PowerShell is the command PowerShell runs after the user's profile. It
// replaces only the built-in prompt.
func PowerShell(l Look) string {
	if l.Style == Off {
		return ""
	}
	bg, word := l.env()
	who := `"$([Environment]::UserName)@$([Environment]::MachineName)"`
	if word != "" {
		who = `"` + word + ` $([Environment]::UserName)@$([Environment]::MachineName)"`
	}
	whoColor := "0;7;" + strconv.Itoa(bg-10)
	sepExpr, markExpr := "''", "''"
	if l.Style == Powerline {
		sepExpr, markExpr = "[string][char]0xE0B0", "[string][char]0xE0A0 + ' '"
	}
	plain := "$false"
	if l.Style == Plain {
		plain = "$true"
	}
	return `if ((Get-Command prompt -ErrorAction SilentlyContinue).Definition -like '*PS $($executionContext.SessionState.Path.CurrentLocation)*' -and -not $env:STARSHIP_SHELL -and -not $env:POSH_SHELL_VERSION) {
function global:prompt {
  $ok = $?; $code = $global:LASTEXITCODE
  $e = [string][char]27; $sep = ` + sepExpr + `; $mark = ` + markExpr + `
  function head($f) { if ([IO.File]::Exists($f) -and ([IO.FileInfo]$f).Length -le 4096) { [IO.File]::ReadAllText($f).Trim() } }
  function clean($s) { ([string]$s) -replace '[\p{C}]', '?' }
  $loc = $executionContext.SessionState.Path.CurrentLocation
  $dir = clean $loc.Path
  if ($HOME -and $dir.StartsWith($HOME, [StringComparison]::OrdinalIgnoreCase)) { $dir = '~' + $dir.Substring($HOME.Length) }
  $git = ''
  if ($loc.Provider.Name -eq 'FileSystem' -and -not $loc.ProviderPath.StartsWith('\\')) {
    $d = $loc.ProviderPath
    for ($i = 0; $d -and $i -lt 40; $i++) {
      $g = [IO.Path]::Combine($d, '.git')
      if ([IO.File]::Exists($g)) {
        $l = [string](head $g) -replace '^gitdir: ', ''
        # Nothing that Windows could read as a network or device path.
        if ($l.Contains('?') -or $l -match '^(\\|/[\\/])') { break }
        $g = [IO.Path]::Combine($d, $l)
      }
      $h = [string](head ([IO.Path]::Combine($g, 'HEAD')))
      if ($h) {
        if ($h.StartsWith('ref: refs/heads/')) { $git = $h.Substring(16) } elseif ($h.Length -ge 8) { $git = $h.Substring(0, 8) + ' [detached]' }
        if ([IO.File]::Exists([IO.Path]::Combine($g, 'MERGE_HEAD'))) { $git += ' [merge]' }
        if ([IO.Directory]::Exists([IO.Path]::Combine($g, 'rebase-merge'))) { $git += ' [rebase]' }
        break
      }
      $d = [IO.Path]::GetDirectoryName($d)
    }
  }
  $git = clean $git
  $who = clean ` + who + `
  $sign = '>' * ($nestedPromptLevel + 1)
  $out = ''
  if ($loc.Provider.Name -eq 'FileSystem') { $out += "$e]7;file:///" + [Uri]::EscapeDataString($loc.ProviderPath.Replace('\', '/')).Replace('%2F', '/').Replace('%3A', ':') + "$([char]7)" }
  if (` + plain + `) {
    $out += "$e[1;` + strconv.Itoa(bg-10) + `m$who$e[0m:$e[34m$dir$e[0m"
    if ($git) { $out += " ($git)" }
    if (-not $ok) { $out += " $e[31mfailed$e[0m" }
  } else {
    $out += "$e[` + whoColor + `m $who "
    if ($sep) { $out += "$e[0;` + strconv.Itoa(bg-10) + `;44m$sep" }
    $out += "$e[0;7;34m $dir "
    $last = 34
    if ($git) {
      if ($sep) { $out += "$e[0;34;43m$sep" }
      $out += "$e[0;7;33m $mark$git "; $last = 33
    }
    $out += "$e[0m"
    if ($sep) { $out += "$e[$($last)m$sep$e[0m" }
    if (-not $ok) { $out += " $e[0;7;31m failed $e[0m" }
  }
  $global:LASTEXITCODE = $code
  "$out $sign "
}
}`
}

// CmdPrompt is cmd.exe's PROMPT variable: colours and the directory.
func CmdPrompt(l Look) string {
	if l.Style == Off {
		return ""
	}
	return `$E[34m$P$E[0m$G$S`
}

// WSLScript is the sh command that starts a distribution's login shell with
// the prompt. bash's setup travels as an argument and reaches it through a
// pipe.
func WSLScript(l Look) string {
	return `s=$(getent passwd "$(id -u)" | cut -d: -f7); case ${s##*/} in ` +
		`bash) exec "$s" -c 'exec "$0" --rcfile <(printf %s "$1") -i' "$s" ` + quote(BashRC(l)) + ` ;; ` +
		`zsh) PS1=` + quote(ZshPrompt(l)) + ` exec "$s" -o promptsubst -l ;; ` +
		`"") exec sh -l ;; *) exec "$s" -l ;; esac`
}
