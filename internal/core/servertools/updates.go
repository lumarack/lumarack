package servertools

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/termtext"
)

// Package is one package of a list or a plan.
type Package struct {
	// Name is the package's, with ":arch" for a foreign one.
	Name string
	// Old is the installed version, New the one to come; one of them is empty
	// for a new or a removed package.
	Old, New string
	Security bool
	Origin   string
}

// UpdateRun is an update Lumarack started on the host.
type UpdateRun struct {
	// State is "" (none known), "running", "done" or "failed".
	State string
	// Kind is "refresh" or "install".
	Kind string
	// Exit is the exit code of a failed one, or -1.
	Exit int64
	// Started and Ended are as the host writes them.
	Started, Ended string
	// Error is apt's own line, Packages what a finished one changed.
	Error    string
	Packages int
	// Again: the package manager updated itself first; more is waiting.
	Again bool
}

// Updates are the host's waiting updates.
type Updates struct {
	// Supported: Lumarack can install updates with the host's Manager.
	Supported bool
	Manager   string
	Mode      UpdateMode
	// RootPlan: the manager works out a plan only as root.
	RootPlan bool
	// Known: the list could be read. HasSecurity: it tells security updates.
	Known, HasSecurity bool
	// ConfigFiles are new versions of configuration files that the package
	// manager put beside the admin's, or the admin's put aside.
	ConfigFiles []string
	Packages    []Package
	// New and Removed count what installing everything would add and remove.
	New, Removed int
	// Listed is when the package list was last refreshed; zero when unknown.
	Listed     time.Time
	Restart    Restart
	RestartFor []string
	// CanInstall: the host has systemd, which an installation needs.
	CanInstall bool
	// Broken: an earlier installation was interrupted.
	Broken bool
	Run    UpdateRun
}

// Plan is everything an installation would change.
type Plan struct {
	Packages []Package
	// Hash names the plan; the installation gives it back. It is empty when
	// apt cannot install the choice by itself; Conflicts are its reasons then.
	Hash      string
	Conflicts []string
}

const (
	maxPackages = 2000
	// maxEventNames bounds the names in an event, in bytes.
	maxEventNames = 2 << 10
)

var (
	// packageName and version are what dpkg allows, without the signs that apt
	// reads as a request of another kind at their ends.
	packageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,126}(:[a-z0-9]{1,16})?$`)
	version     = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+:~-]{0,198}[0-9A-Za-z.~]$|^[0-9A-Za-z]$`)

	planLine = regexp.MustCompile(`^(Inst|Remv|Purg) (\S+)(?: \[([^\]\s]+)\])?(?: \((\S+) (.*?) \[[a-z0-9]+\]\))?`)
)

// parsePlan reads apt's "Inst" and "Remv" lines. A line that is not understood
// spoils a plan: nobody confirms what they were not shown.
func parsePlan(text string) (list []Package, ok bool) {
	ok = true
	list = []Package{}
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\n")
		if !strings.HasPrefix(line, "Inst ") && !strings.HasPrefix(line, "Remv ") && !strings.HasPrefix(line, "Purg ") {
			continue
		}
		m := planLine.FindStringSubmatch(line)
		if m == nil || !packageName.MatchString(m[2]) || m[1] == "Inst" && m[4] == "" || len(list) == maxPackages {
			ok = false
			continue
		}
		p := Package{Name: m[2], Old: short(m[3])}
		if m[1] == "Inst" {
			p.New, p.Origin = short(m[4]), short(m[5])
			p.Security = isSecurity(m[5])
		}
		list = append(list, p)
	}
	return list, ok
}

// isSecurity looks for a security archive among the origins, such as
// "Ubuntu:24.04/noble-security" or "Debian-Security:12/stable-security".
func isSecurity(origins string) bool {
	for o := range strings.SplitSeq(origins, ",") {
		label, suite, _ := strings.Cut(strings.TrimSpace(o), "/")
		if strings.HasSuffix(suite, "-security") || strings.HasPrefix(label, "Debian-Security:") {
			return true
		}
	}
	return false
}

// Updates lists what waits. It needs no root, except for fresh, which asks the
// servers of pacman without touching the system's own list.
func (s *Service) Updates(ctx context.Context, who Caller, fresh bool) (Updates, error) {
	var out Updates
	err := s.with(ctx, who, false, func(c *conn) error {
		if err := s.viewed(ctx, c, "updates"); err != nil {
			return err
		}
		other, isOther := managers[c.probe.packages]
		if c.probe.packages != "apt-get" && !isOther {
			out = Updates{Manager: c.probe.packages, Packages: []Package{}, Restart: RestartUnknown, RestartFor: []string{}, ConfigFiles: []string{}}
			return nil
		}
		var res sshx.ToolResult
		var err error
		switch {
		case !isOther:
			res, err = s.run(ctx, c, sshx.ToolUpdates, nil, nil)
		case fresh && c.probe.packages == "pacman":
			if !s.canRoot(c) {
				return ErrNeedsRoot
			}
			res, err = s.root(ctx, c, other.updates, true, []string{"fresh"}, nil)
		default:
			res, err = s.run(ctx, c, other.updates, []string{""}, nil)
		}
		if err != nil {
			return err
		}
		if res.Status == 49 {
			return ErrFailed
		}
		if res.Status != 0 {
			return ErrUnavailable
		}
		var ok bool
		if isOther {
			out, ok = parseOther(c.probe.packages, string(res.Output), s.hostNow(c))
		} else {
			out, ok = parseUpdates(string(res.Output), s.hostNow(c))
		}
		if !ok {
			return sshx.ErrToolOutput
		}
		return nil
	})
	return out, err
}

func parseUpdates(text string, now time.Time) (Updates, bool) {
	p := parts{s: text, ok: true}
	plan := p.part()
	sec, ok := sections(p.s, "unit", "history")
	if !p.ok || !ok {
		return Updates{}, false
	}
	all, understood := parsePlan(plan)
	out := Updates{Supported: true, Manager: "apt-get", Mode: ModePackages, Known: understood, HasSecurity: true, Packages: []Package{}, ConfigFiles: []string{}}
	for _, x := range all {
		switch {
		case x.New == "":
			out.Removed++
		case x.Old == "":
			out.New++
		default:
			out.Packages = append(out.Packages, x)
		}
	}
	sortPackages(out.Packages)
	kv := values(sec[0])
	out.Known = out.Known && kv["known"] != "no" // apt could not work it out
	out.Restart, out.RestartFor = parseRestart(kv)
	out.Listed = listed(kv["listed"], now)
	out.CanInstall, out.Broken = kv["units"] == "yes", kv["broken"] != ""
	out.Run = parseRun(values(sec[1]), sec[2], kv["atwork"] == "yes")
	return out, true
}

// sortPackages puts security updates first.
func sortPackages(list []Package) {
	slices.SortStableFunc(list, func(a, b Package) int {
		if a.Security != b.Security {
			if a.Security {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
}

// listed is when the package list was refreshed, or zero.
func listed(v string, now time.Time) time.Time {
	if at := number(v); at > 0 && at < 1<<40 && !time.Unix(at, 0).After(now.Add(time.Minute)) {
		return time.Unix(at, 0).UTC()
	}
	return time.Time{}
}

// parseRun reads the unit, or once it is gone apt's own history, which knows
// Lumarack's runs by an option in their command. A run without an end is under
// way while a package manager works, and was cut off otherwise.
func parseRun(unit map[string]string, history string, atWork bool) UpdateRun {
	run := UpdateRun{Exit: -1, Started: short(unit["ExecMainStartTimestamp"])}
	if strings.HasPrefix(unit["Description"], "Lumarack: ") && unit["LoadState"] == "loaded" {
		run.Kind = "install"
		if strings.Contains(unit["Description"], "refresh") {
			run.Kind = "refresh"
		}
		switch unit["ActiveState"] {
		case "active", "activating", "deactivating", "reloading":
			run.State = "running"
			return run
		case "failed":
			run.State, run.Exit = "failed", number(unit["ExecMainStatus"])
			return run
		}
	}
	entries := strings.Split(history, "\n\n")
	for _, e := range slices.Backward(entries) {
		kv := map[string]string{}
		for line := range strings.Lines(e) {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), ": "); ok {
				kv[k] = v
			}
		}
		if !strings.Contains(kv["Commandline"], " Lumarack::Update=1 ") {
			continue
		}
		run = UpdateRun{State: "done", Kind: "install", Exit: -1, Started: short(kv["Start-Date"]), Ended: short(kv["End-Date"]),
			Error: cut(termtext.Line(kv["Error"]), 300)}
		for _, k := range []string{"Upgrade", "Install", "Remove", "Purge"} {
			if kv[k] != "" {
				run.Packages += strings.Count(kv[k], "), ") + 1
			}
		}
		switch {
		case run.Error == "" && run.Ended == "" && atWork:
			run.State = "running"
		case run.Error != "" || run.Ended == "":
			run.State = "failed"
		}
		return run
	}
	return UpdateRun{Exit: -1}
}

// Choice is a package and the version the user was shown.
type Choice struct{ Name, Version string }

// chosen turns the choices into the script's lines, ended by an empty one. A
// manager that only updates everything takes none.
func chosen(manager string, list []Choice) ([]string, error) {
	arg := func(c Choice) string {
		if !packageName.MatchString(c.Name) || !version.MatchString(c.Version) {
			return ""
		}
		return c.Name + "=" + c.Version
	}
	if m, ok := managers[manager]; ok {
		arg = m.arg
		if len(list) == 0 { // the script refuses it where single ones are chosen
			return []string{""}, nil
		}
	}
	if len(list) == 0 || len(list) > maxPackages {
		return nil, ErrInput
	}
	args := make([]string, 0, len(list)+1)
	seen := map[string]bool{}
	for _, c := range list {
		a := arg(c)
		if a == "" || seen[c.Name] {
			return nil, ErrInput
		}
		seen[c.Name] = true
		args = append(args, a)
	}
	return append(args, ""), nil
}

// plan asks the host what installing list would change. Every choice must be in
// it as it was shown.
func (s *Service) plan(ctx context.Context, c *conn, list []Choice) (Plan, error) {
	args, err := chosen(c.probe.packages, list)
	if err != nil {
		return Plan{}, err
	}
	other, isOther := managers[c.probe.packages]
	var res sshx.ToolResult
	if isOther {
		if !s.canRoot(c) {
			return Plan{}, ErrNeedsRoot
		}
		res, err = s.root(ctx, c, other.plan, true, args, nil)
	} else {
		res, err = s.run(ctx, c, sshx.ToolUpdatePlan, args, nil)
	}
	if err != nil {
		return Plan{}, err
	}
	switch res.Status {
	case 0:
	case 49:
	case 43:
		return Plan{}, ErrInput
	case 47: // the lists could not be fetched
		return Plan{}, ErrFailed
	default:
		return Plan{}, ErrUnavailable
	}
	p := parts{s: string(res.Output) + "\n", ok: true}
	text := p.part()
	if !p.ok {
		return Plan{}, sshx.ErrToolOutput
	}
	if res.Status == 49 {
		out := Plan{Packages: []Package{}, Conflicts: []string{}}
		for line := range strings.Lines(text) {
			out.Conflicts = append(out.Conflicts, short(strings.Join(strings.Fields(line), " ")))
		}
		if len(out.Conflicts) == 0 { // the versions are gone from the list
			return Plan{}, ErrPlanChanged
		}
		return out, nil
	}
	planned := map[Choice]bool{}
	var pkgs []Package
	var ok bool
	if isOther {
		var picked []Choice
		_, installed, _ := strings.Cut(p.s, "@@LRT:installed@@\n")
		if pkgs, picked, ok = other.parse(text, installed); !ok {
			if c.probe.packages == "pacman" { // it asks something, or refuses
				return Plan{Packages: []Package{}, Conflicts: pacmanSays(text)}, nil
			}
			return Plan{}, sshx.ErrToolOutput
		}
		for _, x := range picked {
			planned[x] = true
		}
	} else {
		if pkgs, ok = parsePlan(text); !ok {
			return Plan{}, sshx.ErrToolOutput
		}
		for _, x := range pkgs {
			planned[Choice{x.Name, x.New}] = true
		}
	}
	for _, x := range list {
		if !planned[x] {
			return Plan{}, ErrPlanChanged
		}
	}
	return Plan{Packages: pkgs, Hash: sum(text)}, nil
}

// pacmanSays are the lines of a plan that are no packages.
func pacmanSays(text string) []string {
	out := []string{}
	for line := range strings.Lines(text) {
		if !strings.HasPrefix(line, "@") && strings.TrimSpace(line) != "" && len(out) < 20 {
			out = append(out, short(strings.TrimSpace(line)))
		}
	}
	return out
}

// PlanUpdates says what installing list would change. With apt it needs no
// root.
func (s *Service) PlanUpdates(ctx context.Context, who Caller, list []Choice) (Plan, error) {
	var out Plan
	err := s.with(ctx, who, false, func(c *conn) error {
		if !updatable(c) {
			return ErrUnavailable
		}
		if err := s.viewed(ctx, c, "updates"); err != nil {
			return err
		}
		var err error
		out, err = s.plan(ctx, c, list)
		return err
	})
	return out, err
}

// updateStatus names the status of a script that starts or needs the package
// manager.
func updateStatus(status int) error {
	switch status {
	case 0:
		return nil
	case 42, 44:
		return ErrUnavailable
	case 43:
		return ErrInput
	case 47:
		return ErrFailed
	case 45:
		return ErrBusy
	case 46:
		return ErrPlanChanged
	}
	return ErrFailed
}

// RefreshUpdates starts reading the package lists again on the host.
func (s *Service) RefreshUpdates(ctx context.Context, who Caller, confirm Confirm) error {
	return s.asRoot(ctx, who, confirm, map[string]any{"tool": "updates", "action": "refresh", "object": "package lists"},
		true, func(c *conn, _ map[string]any) (sshx.ToolOp, []string, error) {
			if m, ok := managers[c.probe.packages]; ok {
				if m.refresh == "" { // pacman: a list without the upgrade breaks the next package
					return "", nil, ErrUnavailable
				}
				return m.refresh, nil, nil
			}
			return sshx.ToolUpdateRefresh, nil, nil
		})
}

// InstallUpdates starts the installation of list, which must still be the plan
// hash names. removals: the user confirmed that packages go away. It returns
// once the host has started it; Updates tells how it goes on.
func (s *Service) InstallUpdates(ctx context.Context, who Caller, list []Choice, hash string, removals bool, confirm Confirm) error {
	details := map[string]any{"tool": "updates", "action": "install", "object": "packages"}
	return s.asRoot(ctx, who, confirm, details, true, func(c *conn, details map[string]any) (sshx.ToolOp, []string, error) {
		args, err := chosen(c.probe.packages, list)
		if err != nil {
			return "", nil, err
		}
		p, err := s.plan(ctx, c, list)
		if err != nil {
			return "", nil, err
		}
		if hash == "" || p.Hash != hash {
			return "", nil, ErrPlanChanged
		}
		size := 0
		word, counts := "", map[string]int{"upgraded": 0, "new": 0, "removed": 0}
		names := []string{}
		for _, x := range p.Packages {
			switch {
			case x.New == "":
				counts["removed"]++
				word = "remove"
			case x.Old == "":
				counts["new"]++
			default:
				counts["upgraded"]++
			}
			// An event holds 4 KiB. The counts and the plan's hash name the rest.
			if n := auditText(x.Name + " " + x.New); size+len(n) <= maxEventNames {
				size += len(n) + 3
				names = append(names, n)
			}
		}
		if word != "" && !removals {
			return "", nil, ErrRemovals
		}
		details["counts"], details["packages"], details["plan"] = counts, names, hash
		if more := len(p.Packages) - len(names); more > 0 {
			details["packages_more"] = more
		}
		details["manager"] = c.probe.packages
		if m, ok := managers[c.probe.packages]; ok {
			return m.install, append([]string{hash}, args...), nil
		}
		return sshx.ToolUpdateInstall, append([]string{hash, word}, args...), nil
	})
}

// PowerHost restarts the server or, with off, shuts it down.
func (s *Service) PowerHost(ctx context.Context, who Caller, off bool, confirm Confirm) error {
	op, action := sshx.ToolReboot, "restart_server"
	if off {
		op, action = sshx.ToolPoweroff, "shut_down_server"
	}
	return s.asRoot(ctx, who, confirm, map[string]any{"tool": "power", "action": action, "object": "server"},
		false, func(*conn, map[string]any) (sshx.ToolOp, []string, error) {
			if !confirm.Critical {
				return "", nil, ErrCritical
			}
			return op, nil, nil
		})
}

// updatable reports whether Lumarack knows the host's package manager.
func updatable(c *conn) bool {
	_, ok := managers[c.probe.packages]
	return ok || c.probe.packages == "apt-get"
}

// asRoot runs a change of the whole system: prepare names the script and its
// input, or refuses.
func (s *Service) asRoot(ctx context.Context, who Caller, confirm Confirm, details map[string]any, packages bool,
	prepare func(*conn, map[string]any) (sshx.ToolOp, []string, error)) error {
	return s.changing(ctx, who, details, func(c *conn) error {
		if !c.probe.linux || packages && !updatable(c) {
			return ErrUnavailable
		}
		if !s.canRoot(c) {
			return ErrNeedsRoot
		}
		details["root"] = s.how(c)
		op, args, err := prepare(c, details)
		if err != nil {
			return err
		}
		return s.change(ctx, c, confirm, details, func(ctx context.Context) error {
			res, err := s.root(ctx, c, op, true, args, nil)
			if err == nil {
				err = updateStatus(res.Status)
			}
			return err
		})
	})
}
