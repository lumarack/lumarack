package fleet

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"

	"github.com/lumarack/lumarack/internal/core/runbook"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// Frozen is a run that a user confirmed to be repeated without them (R0.17,
// T207): exactly what they saw in a preview. It holds the command and the
// parameters, which can be secret: whoever keeps it encrypts them.
type Frozen struct {
	Command string
	Options Options
	Hosts   []Target
	Prod    bool
	// Destructive: the command or a step matches a destructive pattern.
	Destructive bool
	// Runbook is set for a runbook; Command is then empty.
	Runbook *FrozenRunbook
}

// FrozenRunbook names a runbook at a revision, with its parameters.
type FrozenRunbook struct {
	ID, Name, ManifestSHA256 string
	Revision                 int
	Params                   map[string]string
}

// ErrFrozenChanged means that what would run now is not what was confirmed.
var ErrFrozenChanged = errors.New("the hosts, their addresses, keys and logins or the runbook are not those that were confirmed")

// Freeze uses up the preview named previewID as Start would, with the same
// questions, but runs nothing: it returns what a schedule repeats.
func (s *Service) Freeze(ctx context.Context, c Caller, workspaceID, previewID string, cf Confirm) (Frozen, error) {
	ev := newEvent(ActionRun, c.UserID, workspaceID, "workspace:"+auditID(workspaceID))
	ev.Details["phase"] = "freeze"
	p, expired := s.takePreview(previewID, s.cfg.Now())
	if p == nil || expired || p.userID != c.UserID || p.sessionKey != c.SessionKey || p.workspaceID != workspaceID {
		return Frozen{}, s.refuse(ctx, ev, "preview_unknown", ErrPreviewNotFound)
	}
	if p.prod && cf.Environment != envProd {
		return Frozen{}, s.refuse(ctx, ev, "confirm_environment", ErrConfirmProd)
	}
	if p.destructive && !cf.Destructive {
		return Frozen{}, s.refuse(ctx, ev, "confirm_destructive", ErrConfirmDestruct)
	}
	f := Frozen{Options: cloneOptions(p.opts), Hosts: slices.Clone(p.hosts), Prod: p.prod, Destructive: p.destructive}
	f.Options.RerunOf = ""
	for i, h := range f.Hosts {
		way, err := s.cfg.SSH.Way(ctx, workspaceID, h.HostID, h.EndpointID)
		if err != nil {
			return Frozen{}, s.refuse(ctx, ev, "targets_changed", errors.Join(ErrTargetsChanged, err))
		}
		f.Hosts[i].Way = way
	}
	if p.rb != nil {
		f.Runbook = &FrozenRunbook{ID: p.rb.id, Name: p.rb.name, ManifestSHA256: p.rb.manifest, Revision: p.rb.revision, Params: maps.Clone(p.rb.params)}
	} else {
		f.Command = p.command
	}
	return f, nil
}

// StartFrozen runs f for c, whose ScheduleID names the schedule. It previews it
// again, with every check of a preview and a start, and refuses with
// ErrFrozenChanged unless that gives exactly what was confirmed: each host with
// its endpoint, address, port, host key and login, the same runbook, and no host that has moved
// to prod since. Only internal/core/schedule may call it (TestFrozenCallers).
func (s *Service) StartFrozen(ctx context.Context, c Caller, workspaceID string, f Frozen) (string, error) {
	if c.ScheduleID == "" {
		return "", ErrPreviewNotFound
	}
	ids := make([]string, 0, len(f.Hosts))
	for _, h := range f.Hosts {
		ids = append(ids, h.HostID)
	}
	t := Targets{HostIDs: ids}
	var id string
	var hosts, skipped []Target
	var prod, destructive bool
	if rb := f.Runbook; rb != nil {
		res, err := s.PreviewRunbook(ctx, c, workspaceID, RunbookPreviewRequest{RunbookID: rb.ID, Revision: rb.Revision, Params: rb.Params, Targets: &t,
			Concurrency: f.Options.Concurrency})
		if errors.Is(err, ErrRunbookChanged) || errors.Is(err, ErrRunbookFiles) || errors.Is(err, runbook.ErrNotFound) || errors.Is(err, ErrNoRunnableHosts) {
			return "", errors.Join(ErrFrozenChanged, err)
		}
		if err != nil {
			return "", err
		}
		id, hosts, skipped, prod, destructive = res.ID, res.Hosts, res.Skipped, res.Prod, res.Destructive
		if res.ManifestSHA256 != rb.ManifestSHA256 {
			return "", ErrFrozenChanged
		}
	} else {
		res, err := s.Preview(ctx, c, workspaceID, f.Command, t, f.Options)
		if errors.Is(err, ErrNoRunnableHosts) {
			return "", errors.Join(ErrFrozenChanged, err)
		}
		if err != nil {
			return "", err
		}
		id, hosts, skipped, prod, destructive = res.ID, res.Hosts, res.Skipped, res.Prod, res.Destructive
	}
	c.ways = make(map[string]string, len(f.Hosts))
	for _, h := range f.Hosts {
		c.ways[h.HostID] = h.Way
	}
	for i, h := range hosts {
		way, err := s.cfg.SSH.Way(ctx, workspaceID, h.HostID, h.EndpointID)
		if err != nil {
			s.takePreview(id, s.cfg.Now())
			if errors.Is(err, sshx.ErrNoCredential) || errors.Is(err, sshx.ErrJumpChain) || errors.Is(err, sshx.ErrHostKeyUnconfirmed) || errors.Is(err, sshx.ErrNotFound) {
				return "", errors.Join(ErrFrozenChanged, err)
			}
			return "", err
		}
		hosts[i].Way = way
	}
	if len(skipped) > 0 || prod && !f.Prod || destructive && !f.Destructive || !slices.Equal(places(hosts), places(f.Hosts)) {
		s.takePreview(id, s.cfg.Now())
		return "", ErrFrozenChanged
	}
	cf := Confirm{Destructive: f.Destructive}
	if f.Prod {
		cf.Environment = envProd
	}
	run, err := s.start(ctx, c, workspaceID, id, cf, f.Runbook != nil)
	if errors.Is(err, ErrTargetsChanged) || errors.Is(err, ErrRunbookChanged) || errors.Is(err, ErrRunbookFiles) || errors.Is(err, ErrConfirmProd) {
		return "", errors.Join(ErrFrozenChanged, err)
	}
	return run, err
}

// places names each host with where it is reached, sorted.
func places(hosts []Target) []string {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, h.HostID+"\x00"+h.EndpointID+"\x00"+h.Address+"\x00"+strconv.Itoa(h.Port)+"\x00"+h.Way)
	}
	slices.Sort(out)
	return out
}

// Ended is a scheduled run that is over.
type Ended struct {
	WorkspaceID, ScheduleID, RunID string
	// Status is the run's; Bad counts the hosts where it failed, of Hosts.
	Status     string
	Hosts, Bad int
}

// OnEnd has fn called after each scheduled run. Set it before anything runs.
func (s *Service) OnEnd(fn func(context.Context, Ended)) { s.onEnd = fn }
