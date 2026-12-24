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
}

// Updates are the host's waiting updates.
type Updates struct {
	// Supported: the host uses apt. Manager names what it uses instead.
	Supported bool
	Manager   string
	Packages  []Package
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

// Updates lists what waits. It needs no root.
func (s *Service) Updates(ctx context.Context, who Caller) (Updates, error) {
	var out Updates
	err := s.with(ctx, who, false, func(c *conn) error {
		if err := s.viewed(ctx, c, "updates"); err != nil {
			return err
		}
		if c.probe.packages != "apt-get" {
			out = Updates{Manager: c.probe.packages, Packages: []Package{}, Restart: RestartUnknown, RestartFor: []string{}}
			return nil
		}
		res, err := s.run(ctx, c, sshx.ToolUpdates, nil, nil)
		if err != nil {
			return err
		}
		if res.Status != 0 {
			return ErrUnavailable
		}
		var ok bool
		if out, ok = parseUpdates(string(res.Output), s.hostNow(c)); !ok {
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
	all, _ := parsePlan(plan)
	out := Updates{Supported: true, Manager: "apt-get", Packages: []Package{}}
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
	slices.SortStableFunc(out.Packages, func(a, b Package) int {
		if a.Security != b.Security {
			if a.Security {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	kv := values(sec[0])
	out.Restart, out.RestartFor = parseRestart(kv)
	if at := number(kv["listed"]); at > 0 && at < 1<<40 && !time.Unix(at, 0).After(now.Add(time.Minute)) {
		out.Listed = time.Unix(at, 0).UTC()
	}
	out.CanInstall, out.Broken = kv["units"] == "yes", kv["broken"] != ""
	out.Run = parseRun(values(sec[1]), sec[2])
	return out, true
}

// parseRun reads the unit, or once it is gone apt's own history, which knows
// Lumarack's runs by an option in their command.
func parseRun(unit map[string]string, history string) UpdateRun {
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
		if run.Error != "" || run.Ended == "" {
			run.State = "failed"
		}
		return run
	}
	return UpdateRun{Exit: -1}
}

// Choice is a package and the version the user was shown.
type Choice struct{ Name, Version string }

// chosen turns the choices into the script's lines, ended by an empty one.
func chosen(list []Choice) ([]string, error) {
	if len(list) == 0 || len(list) > maxPackages {
		return nil, ErrInput
	}
	args := make([]string, 0, len(list)+1)
	seen := map[string]bool{}
	for _, c := range list {
		if !packageName.MatchString(c.Name) || !version.MatchString(c.Version) || seen[c.Name] {
			return nil, ErrInput
		}
		seen[c.Name] = true
		args = append(args, c.Name+"="+c.Version)
	}
	return append(args, ""), nil
}

// plan asks the host what installing list would change. Every choice must be in
// it as it was shown.
func (s *Service) plan(ctx context.Context, c *conn, list []Choice) (Plan, error) {
	args, err := chosen(list)
	if err != nil {
		return Plan{}, err
	}
	res, err := s.run(ctx, c, sshx.ToolUpdatePlan, args, nil)
	if err != nil {
		return Plan{}, err
	}
	switch res.Status {
	case 0:
	case 49:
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
	pkgs, ok := parsePlan(text)
	if !ok {
		return Plan{}, sshx.ErrToolOutput
	}
	planned := map[Choice]bool{}
	for _, x := range pkgs {
		planned[Choice{x.Name, x.New}] = true
	}
	for _, x := range list {
		if !planned[x] {
			return Plan{}, ErrPlanChanged
		}
	}
	return Plan{Packages: pkgs, Hash: sum(text)}, nil
}

// PlanUpdates says what installing list would change. It needs no root.
func (s *Service) PlanUpdates(ctx context.Context, who Caller, list []Choice) (Plan, error) {
	if _, err := chosen(list); err != nil {
		return Plan{}, err
	}
	var out Plan
	err := s.with(ctx, who, false, func(c *conn) error {
		if c.probe.packages != "apt-get" {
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
		true, func(*conn, map[string]any) (sshx.ToolOp, []string, error) { return sshx.ToolUpdateRefresh, nil, nil })
}

// InstallUpdates starts the installation of list, which must still be the plan
// hash names. removals: the user confirmed that packages go away. It returns
// once the host has started it; Updates tells how it goes on.
func (s *Service) InstallUpdates(ctx context.Context, who Caller, list []Choice, hash string, removals bool, confirm Confirm) error {
	args, err := chosen(list)
	if err != nil {
		return err
	}
	details := map[string]any{"tool": "updates", "action": "install", "object": "packages"}
	return s.asRoot(ctx, who, confirm, details, true, func(c *conn, details map[string]any) (sshx.ToolOp, []string, error) {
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

// asRoot runs a change of the whole system: prepare names the script and its
// input, or refuses.
func (s *Service) asRoot(ctx context.Context, who Caller, confirm Confirm, details map[string]any, apt bool,
	prepare func(*conn, map[string]any) (sshx.ToolOp, []string, error)) error {
	return s.changing(ctx, who, details, func(c *conn) error {
		if !c.probe.linux || apt && c.probe.packages != "apt-get" {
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
