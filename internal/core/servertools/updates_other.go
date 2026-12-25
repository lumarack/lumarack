package servertools

import (
	"encoding/xml"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/sshx"
)

// Updates with dnf, zypper and pacman (R0.17, T209).

// UpdateMode is what a host's package manager lets the user choose.
type UpdateMode string

// Modes. A rolling release is updated as a whole or not at all: single
// packages would break it.
const (
	ModePackages UpdateMode = "packages"
	ModePatches  UpdateMode = "patches"
	ModeFull     UpdateMode = "full"
)

// manager is how one package manager is asked.
type manager struct {
	updates, plan, refresh, install sshx.ToolOp
	// arg turns a choice into the script's line, or "".
	arg func(Choice) string
	// parse reads the plan's text; chosen are the choices it holds.
	parse func(text, installed string) (pkgs []Package, chosen []Choice, ok bool)
}

var managers = map[string]manager{
	"dnf": {sshx.ToolDnfUpdates, sshx.ToolDnfPlan, sshx.ToolDnfRefresh, sshx.ToolDnfInstall, dnfArg,
		func(text, _ string) ([]Package, []Choice, bool) { return parseDnfPlan(text) }},
	"zypper": {sshx.ToolZypperUpdates, sshx.ToolZypperPlan, sshx.ToolZypperRefresh, sshx.ToolZypperInstall, zypperArg,
		func(text, _ string) ([]Package, []Choice, bool) { return parseZypperPlan(text) }},
	"pacman": {sshx.ToolPacmanUpdates, sshx.ToolPacmanPlan, "", sshx.ToolPacmanInstall, func(Choice) string { return "" },
		func(text, installed string) ([]Package, []Choice, bool) { return parsePacmanPlan(text, installed) }},
}

var (
	rpmName    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]{0,126}$`)
	rpmArch    = regexp.MustCompile(`^[a-z0-9_]{1,16}$`)
	rpmVersion = regexp.MustCompile(`^([0-9]{1,9}:)?[A-Za-z0-9][A-Za-z0-9._+~^-]{0,198}$`)
	patchName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+:-]{0,126}$`)
	archName   = regexp.MustCompile(`^[a-z0-9@_+][a-z0-9@._+-]{0,126}$`)
	archVer    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._+~-]{0,198}$`)
)

// dnfArg names a package as name-epoch:version-release.arch, which fits one
// package only.
func dnfArg(c Choice) string {
	i := strings.LastIndexByte(c.Name, '.')
	if i < 1 || !rpmName.MatchString(c.Name[:i]) || !rpmArch.MatchString(c.Name[i+1:]) || !rpmVersion.MatchString(c.Version) {
		return ""
	}
	return c.Name[:i] + "-" + c.Version + c.Name[i:]
}

func zypperArg(c Choice) string {
	if !patchName.MatchString(c.Name) || !rpmVersion.MatchString(c.Version) {
		return ""
	}
	return c.Name + "=" + c.Version
}

// parseOther reads the list of a manager other than apt.
func parseOther(name, text string, now time.Time) (Updates, bool) {
	marks := map[string][]string{"dnf": {"unit", "config", "list", "security", "installed"}}[name]
	if marks == nil {
		marks = []string{"unit", "config", "list"}
	}
	sec, ok := sections(text, marks...)
	if !ok {
		return Updates{}, false
	}
	kv := values(sec[0])
	out := Updates{Supported: true, Manager: name, Mode: ModePackages, RootPlan: true, Packages: []Package{}, Known: kv["known"] == "yes",
		CanInstall: kv["units"] == "yes", ConfigFiles: []string{}}
	out.Restart, out.RestartFor = parseRestart(kv)
	out.Listed = listed(kv["listed"], now)
	out.Run = parseKeptRun(values(sec[1]))
	for line := range strings.Lines(sec[2]) {
		if f := short(strings.TrimSpace(line)); f != "" {
			out.ConfigFiles = append(out.ConfigFiles, f)
		}
	}
	switch name {
	case "dnf":
		var advisories string
		advisories, out.HasSecurity = strings.CutPrefix(strings.TrimLeft(sec[4], "\n"), "known\n")
		out.Packages = parseDnfList(sec[3], advisories, sec[5])
	case "zypper":
		if kv["full"] == "yes" {
			out.Mode = ModeFull
		} else {
			out.Mode, out.HasSecurity = ModePatches, true
		}
		out.Packages = parseZypperList(sec[3])
	default:
		out.Mode = ModeFull
		out.Packages = parsePacmanList(sec[3])
	}
	sortPackages(out.Packages)
	return out, true
}

// parseKeptRun reads the unit, which stays loaded after its end.
func parseKeptRun(unit map[string]string) UpdateRun {
	run := UpdateRun{Exit: -1}
	if !strings.HasPrefix(unit["Description"], "Lumarack: ") || unit["LoadState"] != "loaded" {
		return run
	}
	run.Kind, run.Started = "install", short(unit["ExecMainStartTimestamp"])
	if strings.Contains(unit["Description"], "refresh") {
		run.Kind = "refresh"
	}
	switch {
	case unit["ActiveState"] == "failed":
		run.State, run.Exit = "failed", number(unit["ExecMainStatus"])
	case unit["SubState"] == "exited":
		run.State, run.Ended = "done", short(unit["ExecMainExitTimestamp"])
		// zypper updated itself first and wants to be asked again.
		run.Again = unit["ExecMainStatus"] == "103"
	case unit["ActiveState"] != "inactive":
		run.State = "running"
	}
	return run
}

func parseDnfList(list, security, installed string) []Package {
	old := map[string]string{}
	for line := range strings.Lines(installed) {
		if f := strings.Split(strings.TrimSpace(line), "|"); len(f) == 3 {
			// Several may be installed, kernels for example: the last one named.
			old[f[0]+"."+f[1]] = f[2]
		}
	}
	// By name and architecture: a later update can hold a fix that an advisory
	// names for an earlier one, which the list does not show any more.
	sec := map[string]bool{}
	for line := range strings.Lines(security) {
		for _, w := range strings.Fields(line) {
			arch := strings.LastIndexByte(w, '.')
			if strings.Count(w, "-") < 2 || arch < 0 {
				continue
			}
			name := w[:strings.LastIndexByte(w, '-')]
			sec[name[:strings.LastIndexByte(name, '-')]+w[arch:]] = true
		}
	}
	out := []Package{}
	for line := range strings.Lines(list) {
		f := strings.Split(strings.TrimSpace(line), "|")
		if len(f) != 4 || len(out) == maxPackages {
			continue
		}
		c := Choice{f[0] + "." + f[2], f[1]}
		if dnfArg(c) == "" {
			continue
		}
		out = append(out, Package{Name: c.Name, Old: short(old[c.Name]), New: c.Version, Origin: short(f[3]),
			Security: sec[c.Name]})
	}
	return out
}

// dnfSections are the headings of dnf's table whose packages come, and those
// whose packages go.
var dnfSections = map[string]bool{"Upgrading": true, "Installing": true, "Installing dependencies": true,
	"Installing weak dependencies": true, "Installing group/module packages": true, "Downgrading": true, "Reinstalling": true,
	"Removing": false, "Removing dependent packages": false, "Removing unused dependencies": false}

// parseDnfPlan reads the table of dnf 4 and 5: under headings, a name,
// architecture, version, repository and size, where a long name may end its
// line. "replacing" names what a package takes the place of: in dnf 5 also its
// own old version. A word that does not fit spoils the plan.
func parseDnfPlan(text string) (list []Package, chosen []Choice, ok bool) {
	coming, known := false, false
	var words []string
	index := map[string]int{}
	flush := func() bool {
		for len(words) > 0 {
			if words[0] == "replacing" {
				if len(words) >= 3 && !rpmArch.MatchString(words[2]) {
					// dnf 4: "replacing name.arch version"; a version has a dash.
					list = append(list, Package{Name: words[1], Old: short(words[2])})
					words = words[3:]
					continue
				}
				if len(words) < 7 {
					return false
				}
				name := words[1] + "." + words[2]
				if i, same := index[name]; same {
					list[i].Old = short(words[3])
				} else if j, other := otherArch(list, words[1]); other {
					list[j].Old = short(words[3]) // another architecture took over
				} else {
					list = append(list, Package{Name: name, Old: short(words[3])})
				}
				words = words[7:]
				continue
			}
			if len(words) < 6 || !rpmName.MatchString(words[0]) || !rpmArch.MatchString(words[1]) || !rpmVersion.MatchString(words[2]) {
				return false
			}
			p := Package{Name: words[0] + "." + words[1], Origin: short(words[3])}
			if coming {
				p.New = words[2]
				chosen = append(chosen, Choice{p.Name, p.New})
				index[p.Name] = len(list)
			} else {
				p.Old = words[2]
			}
			list = append(list, p)
			words = words[6:]
		}
		return true
	}
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" || strings.Trim(line, "=") == "" {
			continue
		}
		if h, isHead := strings.CutSuffix(line, ":"); isHead {
			if !flush() {
				return nil, nil, false
			}
			if coming, known = dnfSections[h]; !known {
				return nil, nil, false
			}
			continue
		}
		if !known {
			return nil, nil, false
		}
		words = append(words, strings.Fields(line)...)
	}
	return list, chosen, flush() && len(list) > 0 && len(list) <= maxPackages
}

// otherArch finds a coming package of that name, whatever its architecture.
func otherArch(list []Package, name string) (int, bool) {
	i := slices.IndexFunc(list, func(p Package) bool {
		return p.New != "" && strings.HasPrefix(p.Name, name+".") && !strings.Contains(p.Name[len(name)+1:], ".")
	})
	return i, i >= 0
}

type zypperItem struct {
	Kind     string `xml:"kind,attr"`
	Type     string `xml:"type,attr"`
	Name     string `xml:"name,attr"`
	Edition  string `xml:"edition,attr"`
	Old      string `xml:"edition-old,attr"`
	Category string `xml:"category,attr"`
	Repo     string `xml:"repository,attr"`
	Summary  string `xml:"summary"`
}

// readTag reads the attributes of one XML start tag, and a summary behind it.
func readTag(line, name string) (zypperItem, bool) {
	var it zypperItem
	end := strings.IndexByte(line, '>')
	if end < 0 {
		return it, false
	}
	tag, rest := strings.TrimSuffix(line[:end], "/"), line[end+1:]
	summary := ""
	if i := strings.Index(rest, "<summary>"); i >= 0 {
		if j := strings.Index(rest, "</summary>"); j > i {
			summary = rest[i:j] + "</summary>"
		}
	}
	return it, xml.Unmarshal([]byte(tag+">"+summary+"</"+name+">"), &it) == nil
}

func parseZypperList(text string) []Package {
	out := []Package{}
	for line := range strings.Lines(text) {
		it, ok := readTag(strings.TrimSpace(line), "update")
		if !ok || len(out) == maxPackages {
			continue
		}
		p := Package{Name: short(it.Name), Old: short(it.Old), New: short(it.Edition)}
		if it.Kind == "patch" {
			if zypperArg(Choice{it.Name, it.Edition}) == "" {
				continue
			}
			p.Security, p.Origin = it.Category == "security", short(it.Summary)
		}
		out = append(out, p)
	}
	return out
}

// parseZypperPlan reads the tags of zypper's install summary. Patches are no
// packages of their own: they are what was chosen.
func parseZypperPlan(text string) (list []Package, chosen []Choice, ok bool) {
	section := ""
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case strings.HasPrefix(line, "<solvable "):
			it, good := readTag(line, "solvable")
			if !good || section == "" || it.Name == "" || len(list) == maxPackages {
				return nil, nil, false
			}
			if it.Type == "patch" {
				chosen = append(chosen, Choice{it.Name, it.Edition})
				continue
			}
			p := Package{Name: short(it.Name), Origin: short(it.Repo), Old: short(it.Old), New: short(it.Edition)}
			if it.Type != "package" {
				p.Name = short(it.Type + ":" + it.Name)
			}
			if section == "to-remove" {
				p.Old, p.New = p.New, ""
			}
			list = append(list, p)
		case strings.HasPrefix(line, "</to-") && section != "":
			section = ""
		case strings.HasPrefix(line, "<to-") && strings.HasSuffix(line, ">") && section == "":
			section, _, _ = strings.Cut(strings.Trim(line, "<>"), " ")
		default:
			return nil, nil, false
		}
	}
	return list, chosen, section == "" && len(list)+len(chosen) > 0
}

var pacmanLine = regexp.MustCompile(`^(\S+) (\S+) -> (\S+)( \[ignored\])?$`)

func parsePacmanList(text string) []Package {
	out := []Package{}
	for line := range strings.Lines(text) {
		m := pacmanLine.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil || m[4] != "" || !archName.MatchString(m[1]) || len(out) == maxPackages {
			continue
		}
		out = append(out, Package{Name: m[1], Old: short(m[2]), New: short(m[3])})
	}
	return out
}

// parsePacmanPlan reads "@name|version|repository|replaces" lines. pacman
// prints only what comes, so what goes is found here: an installed package
// that one of them replaces. Whatever else pacman says, such as a conflict,
// spoils the plan.
func parsePacmanPlan(text, installed string) (list []Package, chosen []Choice, ok bool) {
	old := map[string]string{}
	for line := range strings.Lines(installed) {
		if f := strings.Fields(line); len(f) == 2 {
			old[f[0]] = f[1]
		}
	}
	gone := map[string]bool{}
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		f := strings.Split(line, "|")
		if len(f) != 4 || !strings.HasPrefix(f[0], "@") || !archName.MatchString(f[0][1:]) || !archVer.MatchString(f[1]) || len(list) == maxPackages {
			return nil, nil, false
		}
		name := f[0][1:]
		list = append(list, Package{Name: name, Old: short(old[name]), New: f[1], Origin: short(f[2])})
		for _, r := range strings.Fields(f[3]) {
			if i := strings.IndexAny(r, "<>="); i >= 0 {
				r = r[:i]
			}
			if old[r] != "" && r != name {
				gone[r] = true
			}
		}
	}
	for _, p := range list {
		delete(gone, p.Name) // replaced by one of the same name after all
	}
	names := make([]string, 0, len(gone))
	for n := range gone {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		list = append(list, Package{Name: n, Old: short(old[n])})
	}
	return list, nil, len(list) > 0
}
