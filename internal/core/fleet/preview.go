package fleet

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// Reasons a target cannot run, constant texts the preview shows.
const (
	ReasonNotFound       = "not_found"
	ReasonNoSSHEndpoint  = "no_ssh_endpoint"
	ReasonSeveralSSH     = "several_ssh_endpoints"
	ReasonKeyUnconfirmed = "host_key_unconfirmed"
	ReasonNoProfile      = "no_profile"
	// ReasonNotPermitted: the caller may not run commands on the host. It
	// is the answer for a host outside the caller's grants or a missing one
	// alike (T10.1b2c), so it tells nothing about the host.
	ReasonNotPermitted = "not_permitted"
)

// envProd is the environment that needs a typed confirmation.
const envProd = "prod"

// Targets selects the hosts of a run: exactly one of HostIDs (at most
// MaxHosts), SmartFolderID or Filter.
type Targets struct {
	HostIDs       []string
	SmartFolderID string
	Filter        *inventory.Filter
}

// Options are a run's options. Zero values take the defaults.
type Options struct {
	Concurrency int
	Timeout     time.Duration
	// RerunOf is the run this one re-runs (T9.3 Decision 8), or "".
	RerunOf string
	// Macro is the macro the command was expanded from (T9.5 Decision
	// 4), or nil. The HTTP layer checks that the user can see it at that
	// revision; the run's start event records it next to the command.
	Macro *MacroRef
}

// MacroRef names a macro at a revision.
type MacroRef struct {
	ID       string
	Revision int
}

// maxMacroRevision bounds a macro revision.
const maxMacroRevision = 1<<31 - 1

func (m *MacroRef) valid() bool {
	return m == nil || (validID(m.ID) && m.Revision >= 1 && m.Revision <= maxMacroRevision)
}

// Caller is who asks: the user and their app session. SessionKey names the
// session; Session reports whether it is still valid, and is checked
// before each host starts.
type Caller struct {
	UserID, Username, SessionKey string
	Session                      func(ctx context.Context) error
	// ScheduleID is set for a schedule, which runs without the user being
	// there (R0.17): Session then asks whether it still may.
	ScheduleID string
	// ByHand: a person started the schedule's run, which counts as theirs.
	ByHand bool
	// ways is how each host was reached when a schedule was confirmed.
	ways map[string]string
}

// Target is one resolved host. Reason is "" for a host that can run, else
// one of the Reason constants.
type Target struct {
	HostID, HostName, Environment string
	// FolderID is the host's folder, "" if none; it orders a runbook run.
	FolderID            string
	EndpointID, Address string
	Port                int
	Reason              string
	// Way is set for a schedule only (SSH.Way).
	Way string
}

// PreviewResult is what a preview answers.
type PreviewResult struct {
	ID          string
	ExpiresAt   time.Time
	Hosts       []Target // can run, in run order
	Skipped     []Target // cannot run, each with its reason
	Prod        bool
	Destructive bool
	Options     Options
}

// preview is a stored preview. Only the SHA-256 of its ID is kept.
type preview struct {
	userID, sessionKey, workspaceID string
	command                         string
	targets                         Targets
	hosts                           []Target
	opts                            Options
	prod, destructive               bool
	created, expires                time.Time
	// seq orders previews by creation; created can tie at clock resolution.
	seq uint64
	// rb is set for the preview of a runbook (T10.2b); command then holds
	// its one-line description.
	rb *runbookPreview
}

// destructive are the patterns that need a second confirmation (T9.3
// Decision 3). They are a guard, not a boundary.
var destructive = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|-r\s+-f|-f\s+-r|--recursive)`),
	regexp.MustCompile(`(?i)\bmkfs`),
	regexp.MustCompile(`(?i)(^|[^a-z0-9_.-])dd\s`),
	regexp.MustCompile(`(?i)\b(shutdown|reboot|halt|poweroff)\b`),
	regexp.MustCompile(`(?i)\b(drop|truncate)\s`),
	regexp.MustCompile(`:\s*\(\s*\)\s*\{`),
	regexp.MustCompile(`>\s*/dev/(sd|nvme|vd|hd|xvd)`),
}

// Destructive reports whether command matches a destructive pattern.
func Destructive(command string) bool {
	for _, re := range destructive {
		if re.MatchString(command) {
			return true
		}
	}
	return false
}

// options checks o and fills in the defaults.
func (s *Service) options(o Options) (Options, error) {
	if o.Concurrency == 0 {
		o.Concurrency = DefaultConcurrency
	}
	if o.Timeout == 0 {
		o.Timeout = DefaultTimeout
	}
	if o.Concurrency < 1 || o.Concurrency > MaxConcurrency || o.Timeout < s.cfg.MinTimeout ||
		o.Timeout > sshx.MaxRunTimeout || !o.Macro.valid() {
		return Options{}, ErrInvalidOptions
	}
	return o, nil
}

// Preview resolves targets in workspaceID on the server and stores a
// single-use preview of command on them for the caller (T9.3 Decision 2).
// It needs run_fleet. Refusals are audited as fleet.run with phase
// preview, at most once per user, workspace and reason a minute.
func (s *Service) Preview(ctx context.Context, c Caller, workspaceID, command string, t Targets, o Options) (PreviewResult, error) {
	ev := newEvent(ActionRun, c.UserID, workspaceID, "workspace:"+auditID(workspaceID))
	ev.Details["phase"] = "preview"
	// A folder-scoped member passes here and is checked per host in resolve.
	if err := rbac.AuthorizePerHost(ctx, s.cfg.Authz, c.UserID, rbac.PermRunFleet, workspaceID); err != nil {
		return PreviewResult{}, s.refuse(ctx, ev, "forbidden", err)
	}
	if !sshx.ValidCommand(command) {
		return PreviewResult{}, s.refuse(ctx, ev, "invalid_command", ErrInvalidCommand)
	}
	o, err := s.options(o)
	if err != nil {
		return PreviewResult{}, s.refuse(ctx, ev, "invalid_options", err)
	}
	if o.RerunOf != "" {
		if err := s.checkRerunOf(ctx, c.UserID, workspaceID, o.RerunOf); err != nil {
			return PreviewResult{}, s.refuse(ctx, ev, "invalid_rerun_of", err)
		}
	}
	all, err := s.resolve(ctx, c.UserID, workspaceID, t)
	if err != nil {
		if errors.Is(err, ErrInvalidTargets) || errors.Is(err, ErrTooManyTargets) || errors.Is(err, inventory.ErrInvalidFilter) ||
			errors.Is(err, inventory.ErrNotFound) {
			return PreviewResult{}, s.refuse(ctx, ev, "invalid_targets", err)
		}
		return PreviewResult{}, err
	}
	res := PreviewResult{Hosts: []Target{}, Skipped: []Target{}, Options: o, Destructive: Destructive(command)}
	for _, h := range all {
		if h.Reason != "" {
			res.Skipped = append(res.Skipped, h)
			continue
		}
		res.Hosts = append(res.Hosts, h)
		res.Prod = res.Prod || h.Environment == envProd
	}
	if len(res.Hosts) == 0 {
		return PreviewResult{}, s.refuse(ctx, ev, "no_runnable_hosts", ErrNoRunnableHosts)
	}
	var raw [32]byte
	_, _ = rand.Read(raw[:]) // never fails; see crypto/rand
	res.ID = base64.RawURLEncoding.EncodeToString(raw[:])
	now := s.cfg.Now()
	res.ExpiresAt = now.Add(PreviewTTL)
	p := &preview{userID: c.UserID, sessionKey: c.SessionKey, workspaceID: workspaceID, command: command,
		targets: cloneTargets(t), hosts: res.Hosts, opts: cloneOptions(o), prod: res.Prod, destructive: res.Destructive,
		created: now, expires: res.ExpiresAt}
	s.storePreview(sha256.Sum256([]byte(res.ID)), p, now)
	return res, nil
}

func cloneOptions(o Options) Options {
	if o.Macro != nil {
		m := *o.Macro
		o.Macro = &m
	}
	return o
}

func cloneTargets(t Targets) Targets {
	t.HostIDs = slices.Clone(t.HostIDs)
	return t
}

// storePreview keeps p under its ID's hash, after dropping expired
// previews and, past MaxPreviewsPerUser, the user's oldest.
func (s *Service) storePreview(key [32]byte, p *preview, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.previewSeq++
	p.seq = s.previewSeq
	var mine [][32]byte
	for k, q := range s.previews {
		if !now.Before(q.expires) {
			delete(s.previews, k)
			continue
		}
		if q.userID == p.userID {
			mine = append(mine, k)
		}
	}
	for len(mine) >= MaxPreviewsPerUser {
		oldest := 0
		for i, k := range mine {
			if s.previews[k].seq < s.previews[mine[oldest]].seq {
				oldest = i
			}
		}
		delete(s.previews, mine[oldest])
		mine = slices.Delete(mine, oldest, oldest+1)
	}
	s.previews[key] = p
}

// takePreview removes and returns the preview named id, whoever asks: a
// preview is used up by the first attempt that names it, refused or not.
// It returns nil for an unknown ID, and the preview with expired true
// once it expired.
func (s *Service) takePreview(id string, now time.Time) (p *preview, expired bool) {
	if id == "" || len(id) > 64 {
		return nil, false
	}
	key := sha256.Sum256([]byte(id))
	s.mu.Lock()
	defer s.mu.Unlock()
	p = s.previews[key]
	delete(s.previews, key)
	if p == nil {
		return nil, false
	}
	return p, !now.Before(p.expires)
}

// resolve returns every host t selects in workspaceID, each with the
// reason it cannot run, or "". More than MaxHosts is ErrTooManyTargets. A
// smart folder or filter lists through what userID may list (rbac.Visible).
func (s *Service) resolve(ctx context.Context, userID, workspaceID string, t Targets) ([]Target, error) {
	set := 0
	if len(t.HostIDs) > 0 {
		set++
	}
	if t.SmartFolderID != "" {
		set++
	}
	if t.Filter != nil {
		set++
	}
	if set != 1 {
		return nil, ErrInvalidTargets
	}
	if len(t.HostIDs) > 0 {
		if len(t.HostIDs) > MaxHosts {
			return nil, ErrTooManyTargets
		}
		out := make([]Target, 0, len(t.HostIDs))
		seen := map[string]bool{}
		for _, id := range t.HostIDs {
			if !validID(id) {
				return nil, ErrInvalidTargets
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			// A host the caller may not run on, hidden or missing, is
			// not_permitted before anything is read about it (T10.1b2c).
			switch err := rbac.CheckHost(ctx, s.cfg.Authz, userID, rbac.PermRunFleet, workspaceID, id); {
			case errors.Is(err, rbac.ErrForbidden):
				out = append(out, Target{HostID: id, Reason: ReasonNotPermitted})
				continue
			case err != nil:
				return nil, fmt.Errorf("checking host: %w", err)
			}
			hv, eps, err := s.cfg.Inventory.Host(ctx, workspaceID, id)
			if errors.Is(err, inventory.ErrNotFound) {
				out = append(out, Target{HostID: id, Reason: ReasonNotFound})
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("reading host: %w", err)
			}
			tg, err := s.target(ctx, workspaceID, hv, eps)
			if err != nil {
				return nil, err
			}
			out = append(out, tg)
		}
		return out, nil
	}
	var views []inventory.HostView
	q := inventory.HostQuery{Limit: MaxHosts + 1}
	if t.SmartFolderID != "" && !validID(t.SmartFolderID) {
		return nil, ErrInvalidTargets
	}
	vis, err := s.cfg.Authz.Visible(ctx, userID, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("reading visible hosts: %w", err)
	}
	var page inventory.HostPage
	if t.SmartFolderID != "" {
		page, err = s.cfg.Inventory.SmartFolderHosts(ctx, vis, t.SmartFolderID, q)
	} else {
		page, err = s.cfg.Inventory.FilterHosts(ctx, vis, *t.Filter, q)
	}
	if err != nil {
		return nil, err
	}
	views = page.Hosts
	if len(views) > MaxHosts || page.Next != "" {
		return nil, ErrTooManyTargets
	}
	out := make([]Target, 0, len(views))
	for _, v := range views {
		hv, eps, err := s.cfg.Inventory.Host(ctx, workspaceID, v.ID)
		if errors.Is(err, inventory.ErrNotFound) {
			continue // deleted since the list was read
		}
		if err != nil {
			return nil, fmt.Errorf("reading host: %w", err)
		}
		tg, err := s.target(ctx, workspaceID, hv, eps)
		if err != nil {
			return nil, err
		}
		// A listed host the member may view but not run on is skipped
		// with not_permitted (T10.1b2c). Workspace members all pass.
		if vis.Scoped() {
			switch err := rbac.CheckHost(ctx, s.cfg.Authz, userID, rbac.PermRunFleet, workspaceID, v.ID); {
			case errors.Is(err, rbac.ErrForbidden):
				tg.Reason = ReasonNotPermitted
			case err != nil:
				return nil, fmt.Errorf("checking host: %w", err)
			}
		}
		out = append(out, tg)
	}
	return out, nil
}

// target describes one host and why it cannot run, if it cannot.
func (s *Service) target(ctx context.Context, workspaceID string, hv inventory.HostView, eps []inventory.Endpoint) (Target, error) {
	tg := Target{HostID: hv.ID, HostName: hv.Name, FolderID: hv.FolderID}
	if hv.Environment.Value != nil {
		tg.Environment = *hv.Environment.Value
	}
	n := 0
	for _, e := range eps {
		if e.Kind == "ssh" {
			n++
			tg.EndpointID, tg.Address, tg.Port = e.ID, e.Address, e.Port
		}
	}
	switch {
	case n == 0:
		tg.Reason = ReasonNoSSHEndpoint
		return tg, nil
	case n > 1:
		tg.EndpointID, tg.Address, tg.Port = "", "", 0
		tg.Reason = ReasonSeveralSSH
		return tg, nil
	}
	pinned, err := s.cfg.SSH.HostKeyPinned(ctx, workspaceID, tg.EndpointID)
	if err != nil {
		return Target{}, fmt.Errorf("reading host key: %w", err)
	}
	if !pinned {
		tg.Reason = ReasonKeyUnconfirmed
		return tg, nil
	}
	_, r, err := s.cfg.Inventory.HostSettings(ctx, workspaceID, hv.ID)
	if err != nil {
		return Target{}, fmt.Errorf("resolving settings: %w", err)
	}
	if r.SSHCredentialProfile.Value == nil {
		tg.Reason = ReasonNoProfile
	}
	return tg, nil
}

// targetKey is the list of host and endpoint pairs a run reaches, sorted,
// for comparing two resolutions and for the targets hash.
func targetKey(hosts []Target) []string {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, h.HostID+":"+h.EndpointID)
	}
	slices.Sort(out)
	return out
}

// targetsHash is the SHA-256 of the sorted host:endpoint list, one per
// line.
func targetsHash(hosts []Target) string {
	sum := sha256.Sum256([]byte(strings.Join(targetKey(hosts), "\n")))
	return hex.EncodeToString(sum[:])
}

// refusal is one key of the refusal gate.
type refusal struct {
	at         time.Time
	suppressed int
}

const (
	refusalWindow  = time.Minute
	maxRefusalKeys = 10000
)

// pass reports whether a refusal event for key is written now: one per key
// and refusalWindow. held is the number held back since the key's last
// event.
func (s *Service) pass(key string, now time.Time) (ok bool, held int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, r := range s.refusals {
		if age := now.Sub(r.at); age >= 10*refusalWindow || (age >= refusalWindow && r.suppressed == 0) {
			delete(s.refusals, k)
		}
	}
	if _, ok := s.refusals[key]; !ok && len(s.refusals) >= maxRefusalKeys {
		key = "\x00overflow"
	}
	r := s.refusals[key]
	if r != nil && now.Sub(r.at) < refusalWindow {
		r.suppressed++
		return false, 0
	}
	if r != nil {
		held = r.suppressed
	}
	s.refusals[key] = &refusal{at: now}
	return true, held
}

// refuse audits a refusal through the gate (at most once per user,
// workspace and reason a minute, with the count held back) and returns
// err.
func (s *Service) refuse(ctx context.Context, ev audit.Event, reason string, err error) error {
	ok, held := s.pass(ev.UserID+"\x00"+ev.WorkspaceID+"\x00"+reason, s.cfg.Now())
	if !ok {
		return err
	}
	if held > 0 {
		ev.Details["suppressed"] = held
	}
	return s.failure(ctx, ev, reason, err)
}
