package discovery

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Audit actions (T5.3 item 12). No event holds device text.
const (
	ActionScan        = "discovery.scan"
	ActionScanEnd     = "discovery.scan.end"
	ActionCancel      = "discovery.cancel"
	ActionRangeAdd    = "discovery.range.add"
	ActionRangeRemove = "discovery.range.remove"
	ActionAdd         = "discovery.add"
)

// Service errors. Their texts are constant and hold no device text.
var (
	ErrNotFound      = errors.New("discovery run or range not found")
	ErrBusy          = errors.New("a scan is already running in this workspace")
	ErrRateLimited   = errors.New("too many scans; try again later")
	ErrNotRunning    = errors.New("the run is not running")
	ErrRunning       = errors.New("the run has not finished")
	ErrInvalidRange  = errors.New("the range must be a canonical CIDR that discovery may scan")
	ErrRangeExists   = errors.New("the range is already allowed")
	ErrTooManyRanges = errors.New("the workspace already allows the maximum number of ranges")
	ErrInvalidAdd    = errors.New("an add holds 1 to 256 items")
	ErrNotAudited    = errors.New("the discovery action could not be audited")
	ErrClosing       = errors.New("the server is shutting down")
)

// Bounds of the service (T5.3 Decisions 3, 4 and 6).
const (
	MaxRanges     = 32
	MaxAddItems   = 256
	maxResults    = 1 << 20
	keepRuns      = 20
	keepFor       = 30 * 24 * time.Hour
	instanceScans = 2
	userStarts    = 10
	userWindow    = time.Hour
	instanceRate  = 200
	auditTimeout  = 5 * time.Second
	// refusalWindow spaces refusal events per user, workspace, action
	// and reason; maxRefusalKeys bounds the gate.
	refusalWindow  = time.Minute
	maxRefusalKeys = 10000
	maxID          = 64
)

// Authorizer decides permissions. *rbac.Service implements it.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// Inventory is what discovery needs from the inventory service: the
// addresses already in it, and the writes of a one-click add, which check
// addresses, drivers and MaxHosts and write their own events.
type Inventory interface {
	EndpointAddresses(ctx context.Context, workspaceID string) (map[netip.Addr]bool, error)
	CreateHost(ctx context.Context, actorID, workspaceID string, in inventory.NewHost) (inventory.Host, error)
	CreateEndpoint(ctx context.Context, actorID, workspaceID, hostID string, in inventory.NewEndpoint) (inventory.Endpoint, error)
}

// Config holds a Service's dependencies.
type Config struct {
	DB        *sql.DB
	Audit     *audit.Log
	Authz     Authorizer
	Inventory Inventory
	Prober    Prober
	// Own returns the server's interface addresses with their prefix
	// lengths, read at each scan start. An error refuses the scan.
	Own func() ([]netip.Prefix, error)
	// Limits bound each scan; zero fields take the defaults.
	Limits Limits
	// Shared is the instance-wide rate; nil means 200 attempts a second.
	Shared Gate
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Ready gates the scheduler's ticks; nil means always. The desktop
	// passes "the vault is unsealed" (T9.8 Decision 7).
	Ready func(context.Context) bool
	// Jitter returns each scheduled run's offset; nil means a random one
	// within five minutes either way (T9.8 Decision 3).
	Jitter func() time.Duration
	Logger *slog.Logger
}

// Service runs discovery for users (T5.3b): allowed ranges, scans and the
// one-click add. Every method checks its permission through
// rbac.Authorize and is audited, refusals included (T18, T33). Scans run
// on a context tied to the service, not the request.
type Service struct {
	cfg    Config
	base   context.Context
	stop   context.CancelFunc
	wg     sync.WaitGroup
	tasks  sync.WaitGroup
	mu     sync.Mutex
	closed bool
	live   map[string]*liveRun // by run ID
	starts map[string][]time.Time
	refuse map[string]time.Time
	// The scheduler's state (T9.8): scheduled starts by workspace,
	// schedules waiting on a busy slot, and the last audited skip by
	// schedule and reason.
	scheduled  map[string][]time.Time
	waits      map[string]string // schedule ID → the next_run_at it waits for
	skips      map[string]time.Time
	scheduling bool
	// adding serializes one-click adds, so two adds of one address cannot
	// both see it free.
	adding sync.Mutex
}

// New returns a Service and starts its daily retention sweep.
func New(cfg Config) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Own == nil {
		cfg.Own = func() ([]netip.Prefix, error) { return nil, nil }
	}
	if cfg.Shared == nil {
		cfg.Shared = NewBucket(instanceRate, nil, nil)
	}
	if cfg.Jitter == nil {
		cfg.Jitter = jitter
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	base, stop := context.WithCancel(context.Background())
	s := &Service{cfg: cfg, base: base, stop: stop, live: map[string]*liveRun{}, starts: map[string][]time.Time{},
		refuse: map[string]time.Time{}, scheduled: map[string][]time.Time{}, waits: map[string]string{},
		skips: map[string]time.Time{}}
	s.tasks.Go(func() {
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-base.Done():
				return
			case <-t.C:
				if err := s.prune(base, ""); err != nil {
					cfg.Logger.Error("pruning discovery runs", "err", err)
				}
			}
		}
	})
	return s
}

// Close cancels every scan and waits, until ctx ends, for their final
// rows and events, so none outlives the database.
func (s *Service) Close(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.stop()
	done := make(chan struct{})
	go func() { s.wg.Wait(); s.tasks.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("waiting for discovery scans: %w", ctx.Err())
	}
}

// CloseTimeout bounds Close: the probes in flight end within a second of
// cancellation, then the final write and event.
const CloseTimeout = 10 * time.Second

// MarkInterrupted marks runs left running by an earlier process as
// interrupted. It runs at startup, before any scan.
func (s *Service) MarkInterrupted(ctx context.Context) (int64, error) {
	res, err := s.cfg.DB.ExecContext(ctx, `UPDATE discovery_runs SET status = 'interrupted', finished_at = ?
		WHERE status = 'running'`, stamp(s.cfg.Now()))
	if err != nil {
		return 0, fmt.Errorf("marking interrupted runs: %w", err)
	}
	return res.RowsAffected()
}

// authorize checks perm and returns the refusal reason for ev.
func (s *Service) authorize(ctx context.Context, actorID, workspaceID string, perm rbac.Permission, ev *audit.Event) (string, error) {
	err := s.cfg.Authz.Authorize(ctx, actorID, perm, workspaceID)
	switch {
	case err == nil:
		return "", nil
	case errors.Is(err, rbac.ErrForbidden):
		return "forbidden", err
	case errors.Is(err, rbac.ErrNotMember):
		// Membership unverified: the workspace is only a detail.
		ev.WorkspaceID = ""
		if validID(workspaceID) {
			ev.Details["requested_workspace"] = workspaceID
		}
		return "not_member", err
	}
	return "error", err
}

// event returns a failure event; callers set Result on success.
func event(action, actorID, workspaceID, target string) audit.Event {
	return audit.Event{UserID: actorID, WorkspaceID: workspaceID, Target: target, Action: action, Result: "failure",
		Details: map[string]any{}}
}

// refused records a refusal through the gate, at most one per user,
// workspace, action and reason a minute, and returns err.
func (s *Service) refused(ctx context.Context, ev audit.Event, reason string, err error) error {
	key := ev.UserID + "\x00" + ev.WorkspaceID + "\x00" + ev.Action + "\x00" + reason
	now := s.cfg.Now()
	s.mu.Lock()
	for k, at := range s.refuse {
		if now.Sub(at) >= refusalWindow {
			delete(s.refuse, k)
		}
	}
	at, seen := s.refuse[key]
	pass := (!seen || now.Sub(at) >= refusalWindow) && len(s.refuse) < maxRefusalKeys
	if pass {
		s.refuse[key] = now
	}
	s.mu.Unlock()
	if !pass {
		return err
	}
	return s.record(ctx, ev, reason, err)
}

// record writes ev with reason and returns err, or ErrNotAudited wrapping
// it when the write fails. The write outlives a cancelled request.
func (s *Service) record(ctx context.Context, ev audit.Event, reason string, err error) error {
	if reason != "" {
		ev.Details["reason"] = reason
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if werr := s.cfg.Audit.Append(actx, ev); werr != nil {
		if err == nil {
			return fmt.Errorf("%w: %w", ErrNotAudited, werr)
		}
		return fmt.Errorf("%w (%w: %w)", err, ErrNotAudited, werr)
	}
	return err
}

// commit appends ev in tx and commits it.
func (s *Service) commit(ctx context.Context, tx *sql.Tx, ev audit.Event) error {
	if err := s.cfg.Audit.AppendTx(ctx, tx, ev); err != nil {
		return fmt.Errorf("%w: %w", ErrNotAudited, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// validID reports whether s can be a run, folder or workspace ID worth
// recording: IDs are ASCII letters, digits, dots, underscores and
// hyphens, which keeps bidi and control characters out of the log.
func validID(s string) bool {
	if s == "" || len(s) > maxID {
		return false
	}
	return strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == ""
}

// stampLayout has a fixed width, so stamps sort as text.
const stampLayout = "2006-01-02T15:04:05.000000000Z"

func stamp(t time.Time) string { return t.UTC().Format(stampLayout) }

func parseStamp(s sql.NullString) time.Time {
	t, _ := time.Parse(stampLayout, s.String)
	return t
}
