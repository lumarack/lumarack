package fleet

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/id"
)

// Run and host statuses.
const (
	StatusRunning     = "running"
	StatusComplete    = "complete"
	StatusCancelled   = "cancelled"
	StatusRevoked     = "revoked"
	StatusInterrupted = "interrupted"

	HostPending    = "pending"
	HostConnecting = "connecting"
	HostRunning    = "running"
	HostDone       = "done"
	HostFailed     = "failed"
	HostTimeout    = "timeout"
)

// recheckTimeout bounds the checks before each host.
const recheckTimeout = 10 * time.Second

// Confirm holds the confirmations a run was given (T9.3 Decision 3).
type Confirm struct {
	// Environment must be "prod", typed by the user, when a target is
	// in prod.
	Environment string
	// Destructive must be true when the command matches a destructive
	// pattern.
	Destructive bool
}

// run is one running run.
type run struct {
	id, workspaceID string
	caller          Caller
	command         string
	opts            Options
	hosts           []Target
	prodConfirmed   bool
	ctx             context.Context
	cancel          context.CancelCauseFunc
	started         time.Time
	total           atomic.Int64
	// rb is set for a runbook run (T10.2b).
	rb *runbookRun

	mu     sync.Mutex
	counts map[string]int
	// good counts the hosts where everything ended with exit code 0.
	good int
	// done marks the hosts whose results are written (guarded by mu).
	done map[int]bool
}

// Start runs the command and targets of the preview named previewID, for
// the caller who made it, in the workspace it was made in (T9.3 Decisions
// 2 to 4). The preview is used up by this attempt, refused or not. The
// targets are resolved again and must be the previewed ones; a prod target
// needs Confirm.Environment "prod" and a destructive command
// Confirm.Destructive. The run goes on detached from ctx; Start returns
// its ID once the run row and its fleet.run start event are committed.
// Refusals are audited as fleet.run phase start, at most once per user,
// workspace and reason a minute.
func (s *Service) Start(ctx context.Context, c Caller, workspaceID, previewID string, cf Confirm) (string, error) {
	return s.start(ctx, c, workspaceID, previewID, cf, false)
}

// StartRunbook runs the runbook preview named previewID (T10.2 Decision 6),
// as Start runs a command: for the caller who made it, in its workspace,
// once. Besides Start's checks it reloads the runbook and refuses
// ErrRunbookChanged unless its revision and manifest SHA-256 are the
// previewed ones, and ErrRunbookFiles while a file is missing. The steps run
// as previewed, never expanded again. Only the HTTP handler of the
// start request may call it (TestRunbookStartCallers): nothing else starts a
// runbook.
func (s *Service) StartRunbook(ctx context.Context, c Caller, workspaceID, previewID string, cf Confirm) (string, error) {
	return s.start(ctx, c, workspaceID, previewID, cf, true)
}

func (s *Service) start(ctx context.Context, c Caller, workspaceID, previewID string, cf Confirm, isRunbook bool) (string, error) {
	ev := newEvent(ActionRun, c.UserID, workspaceID, "workspace:"+auditID(workspaceID))
	ev.Details["phase"] = "start"
	if isRunbook {
		ev.Details["kind"] = "runbook"
	}
	now := s.cfg.Now()
	p, expired := s.takePreview(previewID, now)
	switch {
	case p == nil:
		return "", s.refuse(ctx, ev, "preview_unknown", ErrPreviewNotFound)
	case p.userID != c.UserID || p.sessionKey != c.SessionKey || p.workspaceID != workspaceID:
		return "", s.refuse(ctx, ev, "preview_not_yours", ErrPreviewNotFound)
	case expired:
		return "", s.refuse(ctx, ev, "preview_expired", ErrPreviewNotFound)
	case (p.rb != nil) != isRunbook:
		// A command preview is not a runbook's and the other way round; it
		// is used up all the same.
		return "", s.refuse(ctx, ev, "preview_kind", ErrPreviewNotFound)
	}
	// A folder-scoped member passes here; resolve checks each host, and the
	// engine checks each host again before it runs (T10.1b2c).
	if err := rbac.AuthorizePerHost(ctx, s.cfg.Authz, c.UserID, rbac.PermRunFleet, workspaceID); err != nil {
		return "", s.refuse(ctx, ev, "forbidden", err)
	}
	if err := s.unsealed(ctx); err != nil {
		return "", s.refuse(ctx, ev, "sealed", err)
	}
	var rr *runbookRun
	if isRunbook {
		// The revision and manifest first, then the hosts (Decision 6).
		var err error
		if rr, err = s.loadRunbook(ctx, workspaceID, p.rb); err != nil {
			reason := "runbook_changed"
			if errors.Is(err, ErrRunbookFiles) {
				reason = "files_missing"
			} else if !errors.Is(err, ErrRunbookChanged) {
				reason = "storage_error"
			}
			return "", s.refuse(ctx, ev, reason, err)
		}
	}
	all, err := s.resolve(ctx, c.UserID, workspaceID, p.targets)
	if err != nil && !errors.Is(err, ErrTooManyTargets) {
		return "", err
	}
	var hosts []Target
	prod := false
	for _, h := range all {
		if h.Reason == "" {
			hosts = append(hosts, h)
			prod = prod || h.Environment == envProd
		}
	}
	if err != nil || !slices.Equal(targetKey(hosts), targetKey(p.hosts)) {
		return "", s.refuse(ctx, ev, "targets_changed", ErrTargetsChanged)
	}
	if isRunbook {
		// Run in the previewed order, with the environments as they are now.
		fresh := make(map[string]Target, len(hosts))
		for _, h := range hosts {
			fresh[h.HostID] = h
		}
		hosts = hosts[:0:0]
		for _, h := range p.hosts {
			hosts = append(hosts, fresh[h.HostID])
		}
	}
	if (prod || p.prod) && cf.Environment != envProd {
		return "", s.refuse(ctx, ev, "confirm_environment", ErrConfirmProd)
	}
	if p.destructive && !cf.Destructive {
		return "", s.refuse(ctx, ev, "confirm_destructive", ErrConfirmDestruct)
	}
	if p.opts.RerunOf != "" {
		if err := s.checkRerunOf(ctx, c.UserID, workspaceID, p.opts.RerunOf); err != nil {
			return "", s.refuse(ctx, ev, "invalid_rerun_of", err)
		}
	}
	r := &run{id: id.New(), workspaceID: workspaceID, caller: c, command: p.command, opts: p.opts, hosts: hosts,
		prodConfirmed: cf.Environment == envProd, started: now, counts: map[string]int{}, done: map[int]bool{}, rb: rr}
	// The run outlives the request: its context is its own (T9.3
	// Decision 4). It exists before the slot, so Close can end it.
	// The run may use the SSH keys that its starter's session has open.
	r.ctx, r.cancel = context.WithCancelCause(credential.KeepKeySession(context.Background(), ctx))
	if err := s.admit(r, now); err != nil {
		r.cancel(nil)
		reason := "running_limit"
		if errors.Is(err, ErrRateLimited) {
			reason = "rate_limit"
		} else if errors.Is(err, ErrClosing) {
			reason = "closing"
		}
		return "", s.refuse(ctx, ev, reason, err)
	}
	if reason := s.spaceProblem(ctx); reason != "" {
		s.release(r)
		r.cancel(nil)
		s.wg.Done()
		return "", s.refuse(ctx, ev, reason, ErrNoSpace)
	}
	if err := s.create(ctx, r, cf, prod || p.prod, p.destructive, &ev); err != nil {
		s.release(r)
		r.cancel(nil)
		s.wg.Done()
		return "", err
	}
	if r.rb != nil {
		// The preview's copy of the text is gone; the vault holds the run's.
		r.rb.specJSON = nil
		go s.engineRunbook(r)
	} else {
		go s.engine(r)
	}
	return r.id, nil
}

// unsealed refuses with vault.ErrSealed unless the vault is unsealed (G9).
func (s *Service) unsealed(ctx context.Context) error {
	st, err := s.cfg.Vault.Status(ctx)
	if err != nil {
		return fmt.Errorf("reading vault status: %w", err)
	}
	if st.State != vault.StateUnsealed {
		return vault.ErrSealed
	}
	return nil
}

// checkRerunOf checks that runID is a run of workspaceID that actorID may
// read.
func (s *Service) checkRerunOf(ctx context.Context, actorID, workspaceID, runID string) error {
	if !validID(runID) {
		return ErrInvalidRerunOf
	}
	var owner string
	err := s.db.QueryRowContext(ctx, `SELECT user_id FROM fleet_runs WHERE id = ? AND workspace_id = ?`,
		runID, workspaceID).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidRerunOf
	}
	if err != nil {
		return fmt.Errorf("reading run: %w", err)
	}
	if owner != actorID && s.cfg.Authz.Authorize(ctx, actorID, rbac.PermViewRecordings, workspaceID) != nil {
		return ErrInvalidRerunOf
	}
	return nil
}

// admit takes a running slot for r, counted in s.wg until the engine or
// Start gives it back: one per user, MaxRunningPerWorkspace
// per workspace, MaxRunningTotal on the server and MaxRunsPerHour per
// user.
func (s *Service) admit(r *run, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return ErrClosing
	}
	user, ws := 0, 0
	for _, o := range s.running {
		// What a user starts and what their schedules start do not block each
		// other.
		if o.caller.UserID == r.caller.UserID && (o.caller.ScheduleID == "") == (r.caller.ScheduleID == "") {
			user++
		}
		if o.workspaceID == r.workspaceID {
			ws++
		}
	}
	if user >= MaxRunningPerUser || ws >= MaxRunningPerWorkspace || len(s.running) >= MaxRunningTotal {
		return ErrRunning
	}
	for u, ts := range s.started {
		i := 0
		for i < len(ts) && now.Sub(ts[i]) >= time.Hour {
			i++
		}
		if i == len(ts) {
			delete(s.started, u)
		} else {
			s.started[u] = ts[i:]
		}
	}
	// A schedule has its own least time between two runs.
	if r.caller.ScheduleID == "" || r.caller.ByHand {
		if len(s.started[r.caller.UserID]) >= MaxRunsPerHour {
			return ErrRateLimited
		}
		s.started[r.caller.UserID] = append(s.started[r.caller.UserID], now)
	}
	s.running[r.id] = r
	// Counted under the lock that Close takes, so Close waits for it.
	s.wg.Add(1)
	return nil
}

// release frees r's running slot.
func (s *Service) release(r *run) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.running, r.id)
}

// commandHead is the start of command that a fleet.run event carries: at
// most maxCommandHead bytes, cut on a rune boundary and shortened further
// so that its JSON encoding stays within maxCommandHead*3/2 bytes.
func commandHead(command string) (string, bool) {
	cost, n := 0, 0
	for n < len(command) {
		r, size := utf8.DecodeRuneInString(command[n:])
		c := size
		switch {
		case r == '"' || r == '\\' || r == '\n' || r == '\r' || r == '\t':
			c = 2
		case r < 0x20 || r == '<' || r == '>' || r == '&' || r == 0x2028 || r == 0x2029 || r == utf8.RuneError:
			c = 6
		}
		if n+size > maxCommandHead || cost+c > maxCommandHead*3/2 {
			break
		}
		cost, n = cost+c, n+size
	}
	return command[:n], n < len(command)
}

// create stores the run's key, its row, its hosts and the start event in
// one transaction, after creating its output directory.
func (s *Service) create(ctx context.Context, r *run, cf Confirm, prod, destructive bool, ev *audit.Event) error {
	sum := sha256.Sum256([]byte(r.command))
	head, truncated := commandHead(r.command)
	ev.Target = "run:" + r.id
	ev.Details["run"], ev.Details["command_sha256"] = r.id, hex.EncodeToString(sum[:])
	ev.Details["command_head"], ev.Details["text_truncated"] = head, truncated
	ev.Details["command_bytes"], ev.Details["target_count"] = len(r.command), len(r.hosts)
	ev.Details["targets_sha256"] = targetsHash(r.hosts)
	ev.Details["concurrency"], ev.Details["timeout_ms"] = r.opts.Concurrency, r.opts.Timeout.Milliseconds()
	ev.Details["prod"], ev.Details["destructive"] = prod, destructive
	ev.Details["confirmed_environment"], ev.Details["confirmed_destructive"] = cf.Environment == envProd, cf.Destructive
	if r.opts.RerunOf != "" {
		ev.Details["rerun_of"] = r.opts.RerunOf
	}
	if r.caller.ScheduleID != "" {
		ev.Details["schedule"] = r.caller.ScheduleID
	}
	if m := r.opts.Macro; m != nil {
		ev.Details["macro"], ev.Details["macro_revision"] = m.ID, m.Revision
	}
	if r.rb != nil {
		runbookEvent(ev, r.rb, r.opts.Concurrency)
	}
	if err := os.Mkdir(s.runDir(r.id), 0o700); err != nil {
		s.cfg.Logger.Error("creating run directory", "err", err)
		return s.failure(ctx, *ev, "storage_error", ErrStorage)
	}
	now := s.now()
	err := s.write(ctx, func(tx *sql.Tx) error {
		commandID, err := s.cfg.Vault.PutBoundSecretTx(ctx, tx, commandBinding(r.workspaceID, r.id), []byte(r.command))
		if err != nil {
			return err
		}
		var rerun any
		if r.opts.RerunOf != "" {
			rerun = r.opts.RerunOf
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO fleet_runs (id, workspace_id, user_id, username,
			command_secret, command_sha256, command_bytes, targets_sha256, host_count, concurrency, timeout_ms,
			confirmed_environment, confirmed_destructive, rerun_of, started_at, status, schedule_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', nullif(?, ''))`,
			r.id, r.workspaceID, r.caller.UserID, clip(r.caller.Username, 64), commandID,
			ev.Details["command_sha256"], len(r.command), ev.Details["targets_sha256"], len(r.hosts),
			r.opts.Concurrency, r.opts.Timeout.Milliseconds(), cf.Environment == envProd, cf.Destructive, rerun,
			now, r.caller.ScheduleID); err != nil {
			return fmt.Errorf("writing run: %w", err)
		}
		for i, h := range r.hosts {
			if _, err := tx.ExecContext(ctx, `INSERT INTO fleet_run_hosts (run_id, seq, host_id, host_name,
				environment, endpoint_id, status) VALUES (?, ?, ?, ?, ?, ?, 'pending')`,
				r.id, i, h.HostID, clip(h.HostName, 255), clip(h.Environment, 64), h.EndpointID); err != nil {
				return fmt.Errorf("writing run host: %w", err)
			}
		}
		if r.rb != nil {
			if err := s.putRunbookRun(ctx, tx, r); err != nil {
				return err
			}
		}
		return s.audit.AppendTx(ctx, tx, *ev)
	})
	if err != nil {
		_ = os.RemoveAll(s.runDir(r.id))
		s.cfg.Logger.Error("starting run", "err", err)
		return s.failure(ctx, *ev, reasonOf(err), errors.Join(ErrStorage, err))
	}
	return nil
}

// engine runs r's hosts, at most its concurrency at once, checking the
// caller's rights before each host, then ends the run.
func (s *Service) engine(r *run) {
	defer s.wg.Done()
	defer s.startRecheck(r)()
	sem := make(chan struct{}, r.opts.Concurrency)
	var wg sync.WaitGroup
	next := 0
	for ; next < len(r.hosts); next++ {
		select {
		case sem <- struct{}{}:
		case <-r.ctx.Done():
		}
		if r.ctx.Err() != nil {
			break
		}
		if err := s.recheck(r); err != nil {
			<-sem
			r.cancel(errRevoked)
			break
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			s.runHost(r, i)
		}(next)
	}
	wg.Wait()
	s.finishRest(r, next)
	s.endRun(r)
}

// startRecheck checks the caller's rights again every RecheckInterval while
// hosts run, so a seal, logout or lost grant ends commands in flight too
// (T14, G9). The returned function stops it and waits.
func (s *Service) startRecheck(r *run) func() {
	stopRecheck := make(chan struct{})
	rechecked := make(chan struct{})
	go func() {
		defer close(rechecked)
		t := time.NewTicker(s.cfg.RecheckInterval)
		defer t.Stop()
		for {
			select {
			case <-stopRecheck:
				return
			case <-r.ctx.Done():
				return
			case <-t.C:
				if err := s.recheck(r); err != nil && r.ctx.Err() == nil {
					r.cancel(errRevoked)
				}
			}
		}
	}()
	return func() {
		close(stopRecheck)
		<-rechecked
	}
}

// recheck checks again, before a host starts, that the caller still holds
// run_fleet and connect, that their session is valid and that the vault
// is unsealed (T9.3 Decision 4, T14). Any failure, an error included,
// stops the run as revoked.
func (s *Service) recheck(r *run) error {
	ctx, cancel := context.WithTimeout(r.ctx, recheckTimeout)
	defer cancel()
	for _, perm := range []rbac.Permission{rbac.PermRunFleet, rbac.PermConnect} {
		err := s.cfg.Authz.Authorize(ctx, r.caller.UserID, perm, r.workspaceID)
		if !errors.Is(err, rbac.ErrScoped) {
			if err != nil {
				return err
			}
			continue
		}
		// A folder-scoped member: every host not yet finished must still
		// allow perm, so a grant revoked on one of them ends the run
		// (T10.1b2c). Finished hosts are not checked: their result stands.
		r.mu.Lock()
		var open []string
		for i, h := range r.hosts {
			if !r.done[i] {
				open = append(open, h.HostID)
			}
		}
		r.mu.Unlock()
		for _, hostID := range open {
			if err := rbac.CheckHost(ctx, s.cfg.Authz, r.caller.UserID, perm, r.workspaceID, hostID); err != nil {
				return err
			}
		}
	}
	if r.caller.Session == nil {
		return errSessionEnded
	}
	if err := r.caller.Session(ctx); err != nil {
		return errSessionEnded
	}
	return s.unsealed(ctx)
}

// causeStatus is the status of hosts and the run that ended for r's
// cancellation cause.
func causeStatus(cause error) string {
	switch {
	case errors.Is(cause, errCancelled), errors.Is(cause, errRunTimeout):
		return StatusCancelled
	case errors.Is(cause, errShutdown):
		return StatusInterrupted
	}
	return StatusRevoked
}

// hostResult is one host's end.
type hostResult struct {
	status, reason, connection string
	exit                       *int
	started                    string
	duration                   time.Duration
	out                        sinkResult
	// steps and stepsSHA are a runbook host's steps and the SHA-256 of
	// their result lines; nil and "" otherwise.
	steps    []stepResult
	stepsSHA string
}

// runHost connects to one host and runs the command, then records the
// result and its fleet.run.host event.
func (s *Service) runHost(r *run, i int) {
	h := r.hosts[i]
	start := s.cfg.Now()
	res := hostResult{started: start.UTC().Format(timeFormat)}
	s.setHost(r, i, HostConnecting, "", res.started)
	var exit int
	err := s.hostStillTarget(r, h)
	var key []byte
	if err == nil {
		key, err = s.outputKey(r, i)
	}
	var snk *sink
	if err == nil {
		full := s.lowDisk()
		snk, err = newSink(s.outputPath(r.id, i), key, outputAAD(r.workspaceID, r.id, h.HostID),
			s.cfg.MaxHostOutput, &r.total, s.cfg.MaxRunOutput, full)
		clear(key)
		if err != nil {
			s.cfg.Logger.Error("creating run output", "run", r.id, "err", err)
			err = ErrStorage
		}
	}
	if err == nil {
		connected := func(connID string) {
			res.connection = connID
			s.setHost(r, i, HostRunning, connID, res.started)
		}
		exit, err = s.cfg.execute(r.ctx, r.caller.UserID, r.workspaceID, h.HostID, h.EndpointID, r.command,
			r.opts.Timeout, snk, connected)
		out, cerr := snk.close()
		res.out = out
		if cerr != nil && err == nil {
			s.cfg.Logger.Error("writing run output", "run", r.id, "err", cerr)
			err = ErrStorage
		}
	}
	res.duration = s.cfg.Now().Sub(start)
	switch {
	case err == nil:
		res.status, res.exit = HostDone, &exit
	case r.ctx.Err() != nil:
		res.status = causeStatus(context.Cause(r.ctx))
		res.reason = res.status
	case errors.Is(err, sshx.ErrExecTimeout):
		res.status, res.reason = HostTimeout, "timeout"
	case errors.Is(err, errEnvironmentChanged):
		res.status, res.reason = HostFailed, "environment_changed"
	case errors.Is(err, errWayChanged):
		res.status, res.reason = HostFailed, "way_changed"
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember), errors.Is(err, vault.ErrSealed),
		errors.Is(err, sshx.ErrPinRevoked):
		res.status, res.reason = StatusRevoked, failReason(err)
		r.cancel(errRevoked)
	default:
		res.status, res.reason = HostFailed, failReason(err)
	}
	if len(res.out.head) > 0 {
		s.storeHead(r, i, res.out.head)
		clear(res.out.head)
		res.out.head = nil
	}
	s.finishHosts(r, map[int]hostResult{i: res})
}

// errEnvironmentChanged: the host moved to prod after a run that was not
// confirmed for prod started (T73).
var errEnvironmentChanged = errors.New("the host is now in prod")

// hostStillTarget checks, right before a host runs, that it is still in
// the workspace and, unless the run was confirmed for prod, not in prod.
func (s *Service) hostStillTarget(r *run, h Target) error {
	ctx, cancel := context.WithTimeout(r.ctx, recheckTimeout)
	defer cancel()
	// run_fleet on this host, for a folder-scoped member (T10.1b2c); a
	// revoked host ends the run as revoked, as a revoked role does.
	if err := rbac.CheckHost(ctx, s.cfg.Authz, r.caller.UserID, rbac.PermRunFleet, r.workspaceID, h.HostID); err != nil {
		return err
	}
	hv, _, err := s.cfg.Inventory.Host(ctx, r.workspaceID, h.HostID)
	if err != nil {
		return sshx.ErrNotFound
	}
	if !r.prodConfirmed && hv.Environment.Value != nil && *hv.Environment.Value == envProd {
		return errEnvironmentChanged
	}
	if r.caller.ScheduleID != "" {
		way, err := s.cfg.SSH.Way(ctx, r.workspaceID, h.HostID, h.EndpointID)
		if err != nil || way != r.caller.ways[h.HostID] {
			return errWayChanged
		}
	}
	return nil
}

// errWayChanged: a scheduled run reaches a host by another address, key or
// login than its owner confirmed (T207).
var errWayChanged = errors.New("the host is not reached as it was confirmed")

// outputKey makes the host's own random output key, a vault secret bound
// to the workspace, run and host, and records it in the host's row. The
// caller clears it.
func (s *Service) outputKey(r *run, i int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()
	var key []byte
	err := s.write(ctx, func(tx *sql.Tx) error {
		keyID, k, err := s.cfg.Vault.NewBoundKeyTx(ctx, tx, outputKeyBinding(r.workspaceID, r.id, r.hosts[i].HostID))
		if err != nil {
			return err
		}
		key = k
		_, err = tx.ExecContext(ctx, `UPDATE fleet_run_hosts SET key_secret = ? WHERE run_id = ? AND seq = ?`,
			keyID, r.id, i)
		return err
	})
	if err != nil {
		clear(key)
		if errors.Is(err, vault.ErrSealed) {
			return nil, err
		}
		s.cfg.Logger.Error("creating run output key", "run", r.id, "err", err)
		return nil, ErrStorage
	}
	return key, nil
}

// storeHead keeps the start of a host's output as a vault secret bound to
// the workspace, run and host. A failure leaves the grid without it.
func (s *Service) storeHead(r *run, i int, head []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()
	err := s.write(ctx, func(tx *sql.Tx) error {
		headID, err := s.cfg.Vault.PutBoundSecretTx(ctx, tx, headBinding(r.workspaceID, r.id, r.hosts[i].HostID), head)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE fleet_run_hosts SET head_secret = ? WHERE run_id = ? AND seq = ?`,
			headID, r.id, i)
		return err
	})
	if err != nil {
		s.cfg.Logger.Error("storing run output head", "run", r.id, "err", err)
	}
}

// failReason names a host's failure with a constant text; the device's
// text never reaches it.
func failReason(err error) string {
	for _, c := range []struct {
		err    error
		reason string
	}{
		{sshx.ErrHostKeyUnconfirmed, "host_key_unconfirmed"}, {sshx.ErrHostKeyChanged, "host_key_changed"},
		{sshx.ErrHostKeyType, "host_key_type"}, {sshx.ErrAuthFailed, "auth_failed"},
		{sshx.ErrKeyLocked, "key_locked"}, {sshx.ErrPasswordNeeded, "second_password"}, {sshx.ErrNoCredential, "no_profile"}, {credential.ErrNewAddress, "new_address"}, {sshx.ErrJumpChain, "jump_chain"},
		{sshx.ErrDeniedAddress, "denied_address"}, {sshx.ErrUnreachable, "unreachable"},
		{sshx.ErrNoPassword, "auth_method"}, {sshx.ErrNoKeyLogin, "auth_method"}, {sshx.ErrAlgorithms, "algorithms"}, {sshx.ErrHandshake, "handshake"}, {sshx.ErrEndpointChanged, "endpoint_changed"},
		{sshx.ErrChainChanged, "chain_changed"}, {sshx.ErrNotFound, "not_found"},
		{sshx.ErrExecRefused, "exec_refused"}, {sshx.ErrPinRevoked, "pin_revoked"},
		{vault.ErrSealed, "sealed"}, {rbac.ErrForbidden, "forbidden"}, {rbac.ErrNotMember, "forbidden"},
		{ErrStorage, "storage_error"}, {sshx.ErrCopyFailed, "copy_failed"}, {sshx.ErrSFTPRefused, "sftp_refused"},
		{sshx.ErrRemoteFailure, "remote_failure"}, {sshx.ErrPermissionDenied, "permission_denied"},
		{sshx.ErrNoSuchFile, "no_such_file"}, {sshx.ErrBadPath, "bad_path"}, {sshx.ErrInvalidCopy, "invalid_copy"},
	} {
		if errors.Is(err, c.err) {
			return c.reason
		}
	}
	return "error"
}

// setHost records a host's progress; it is not audited.
func (s *Service) setHost(r *run, i int, status, connection, started string) {
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()
	if _, err := s.db.ExecContext(ctx, `UPDATE fleet_run_hosts SET status = ?, connection_id = ?, started_at = ?
		WHERE run_id = ? AND seq = ?`, status, connection, started, r.id, i); err != nil {
		s.cfg.Logger.Error("updating run host", "run", r.id, "err", err)
	}
}

// finishRest ends the hosts from next on, which never started, with the
// status of the run's cancellation cause.
func (s *Service) finishRest(r *run, next int) {
	if next >= len(r.hosts) {
		return
	}
	status := causeStatus(context.Cause(r.ctx))
	rest := map[int]hostResult{}
	for i := next; i < len(r.hosts); i++ {
		rest[i] = hostResult{status: status, reason: status}
	}
	s.finishHosts(r, rest)
}

// finishHosts writes the results' rows and fleet.run.host events in
// transactions of at most hostBatch hosts: each host's row and event commit
// together. Output never goes into an event.
func (s *Service) finishHosts(r *run, results map[int]hostResult) {
	// In batches: one transaction for 500 hosts holds the write lock for
	// seconds under load, long enough to starve every other audit write
	// past SQLite's busy timeout.
	seqs := make([]int, 0, len(results))
	for i := range results {
		seqs = append(seqs, i)
	}
	slices.Sort(seqs)
	// A database that stays locked must not hold the run for minutes: past
	// this bound the rest are closed without events, as when both tries fail.
	giveUp := time.Now().Add(4 * auditTimeout)
	for first := true; len(seqs) > 0; first = false {
		if !first {
			// Let other writers in: SQLite's busy handler polls, so
			// back-to-back batches would look like one long lock hold.
			time.Sleep(batchPause)
		}
		n := min(len(seqs), hostBatch)
		late := time.Now().After(giveUp)
		if late {
			n = len(seqs)
			s.cfg.Logger.Error("recording run hosts took too long; closing the rest without events", "run", r.id)
		}
		batch := make(map[int]hostResult, n)
		for _, i := range seqs[:n] {
			batch[i] = results[i]
		}
		seqs = seqs[n:]
		s.finishBatch(r, batch, late)
	}
}

// hostBatch is how many hosts finishHosts ends in one transaction.
const hostBatch = 25

// batchPause separates finishHosts' batches, longer than SQLite's busy
// handler's longest poll interval.
const batchPause = 120 * time.Millisecond

// finishBatch writes one batch of finishHosts.
func (s *Service) finishBatch(r *run, results map[int]hostResult, direct bool) {
	// Tried twice: a busy database must not leave a host without its
	// event. If both fail, the rows are still closed, without events.
	err := errors.New("not tried")
	if !direct {
		err = s.writeHosts(r, results)
	}
	if err != nil && !direct {
		s.cfg.Logger.Error("recording run hosts; trying again", "run", r.id, "err", err)
		err = s.writeHosts(r, results)
	}
	if err != nil {
		s.cfg.Logger.Error("recording run hosts", "run", r.id, "err", err)
		ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
		defer cancel()
		for i := range results {
			if _, err := s.db.ExecContext(ctx, `UPDATE fleet_run_hosts SET status = 'failed', reason = 'storage_error',
				ended_at = ? WHERE run_id = ? AND seq = ?`, s.now(), r.id, i); err != nil {
				s.cfg.Logger.Error("closing run host", "run", r.id, "err", err)
			}
		}
	}
	r.mu.Lock()
	for i, res := range results {
		r.counts[res.status]++
		if res.status == HostDone && (res.exit == nil || *res.exit == 0) {
			r.good++
		}
		r.done[i] = true
	}
	r.mu.Unlock()
}

// writeHosts writes the results' rows and events in one transaction.
func (s *Service) writeHosts(r *run, results map[int]hostResult) error {
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout+time.Duration(len(results))*10*time.Millisecond)
	defer cancel()
	ended := s.now()
	seqs := make([]int, 0, len(results))
	for i := range results {
		seqs = append(seqs, i)
	}
	slices.Sort(seqs)
	return s.write(ctx, func(tx *sql.Tx) error {
		for _, i := range seqs {
			res, h := results[i], r.hosts[i]
			var started any
			if res.started != "" {
				started = res.started
			}
			if _, err := tx.ExecContext(ctx, `UPDATE fleet_run_hosts SET status = ?, exit_code = ?, reason = ?,
				connection_id = ?, started_at = COALESCE(?, started_at), ended_at = ?, output_bytes = ?,
				output_truncated = ?, output_sha256 = ? WHERE run_id = ? AND seq = ?`,
				res.status, res.exit, res.reason, res.connection, started, ended, res.out.size, res.out.truncated,
				res.out.sha256, r.id, i); err != nil {
				return fmt.Errorf("finishing run host: %w", err)
			}
			ev := newEvent(ActionRunHost, r.caller.UserID, r.workspaceID, "run:"+r.id)
			ev.Details["run"], ev.Details["seq"], ev.Details["status"] = r.id, i, res.status
			ev.Details["host"], ev.Details["endpoint"] = auditID(h.HostID), auditID(h.EndpointID)
			if res.connection != "" {
				ev.Details["connection"] = auditID(res.connection)
			}
			if res.exit != nil {
				ev.Details["exit_code"] = *res.exit
			} else {
				ev.Details["reason"] = res.reason
			}
			ev.Details["duration_ms"] = res.duration.Milliseconds()
			ev.Details["output_bytes"], ev.Details["output_sha256"] = res.out.size, res.out.sha256
			ev.Details["output_truncated"] = res.out.truncated
			if r.rb != nil {
				if err := s.writeSteps(ctx, tx, r, i, res, &ev); err != nil {
					return err
				}
			}
			if res.status != HostDone {
				ev.Result = "failure"
			}
			if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
				return err
			}
		}
		return nil
	})
}

// endRun closes r's row with its fleet.run end event, frees its slot and
// clears its key.
func (s *Service) endRun(r *run) {
	cause := context.Cause(r.ctx)
	status := StatusComplete
	if r.ctx.Err() != nil {
		status = causeStatus(cause)
	}
	r.cancel(nil)
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()
	ev := newEvent(ActionRun, r.caller.UserID, r.workspaceID, "run:"+r.id)
	r.mu.Lock()
	counts := map[string]int{}
	for k, v := range r.counts {
		counts[k] = v
	}
	r.mu.Unlock()
	evStatus := status
	stopped, failing := false, 0
	if r.rb != nil {
		r.mu.Lock()
		stopped, failing = r.rb.stopped, r.rb.failingBatch
		r.mu.Unlock()
		ev.Details["kind"] = "runbook"
		if stopped {
			evStatus = "stopped_threshold"
			ev.Details["stopped_threshold"], ev.Details["failing_batch"] = true, failing
		}
		if errors.Is(cause, errRunTimeout) {
			ev.Details["reason"] = "run_timeout"
		}
	}
	ev.Details["phase"], ev.Details["run"], ev.Details["status"] = "end", r.id, evStatus
	ev.Details["counts"] = counts
	ev.Details["duration_ms"] = s.cfg.Now().Sub(r.started).Milliseconds()
	ev.Details["output_bytes"] = r.total.Load()
	err := s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE fleet_runs SET status = ?, ended_at = ?, output_bytes = ?
			WHERE id = ?`, status, s.now(), r.total.Load(), r.id); err != nil {
			return fmt.Errorf("ending run: %w", err)
		}
		if r.rb != nil {
			var batch any
			if failing > 0 {
				batch = failing
			}
			if _, err := tx.ExecContext(ctx, `UPDATE fleet_runbook_runs SET stopped_threshold = ?, failing_batch = ?
				WHERE run_id = ?`, stopped, batch, r.id); err != nil {
				return fmt.Errorf("ending runbook run: %w", err)
			}
		}
		return s.audit.AppendTx(ctx, tx, ev)
	})
	if err != nil {
		s.cfg.Logger.Error("ending run", "run", r.id, "err", err)
	}
	s.release(r)
	if r.caller.ScheduleID != "" && s.onEnd != nil {
		e := Ended{WorkspaceID: r.workspaceID, ScheduleID: r.caller.ScheduleID, RunID: r.id, Status: status, Hosts: len(r.hosts)}
		if stopped {
			e.Status = evStatus
		}
		r.mu.Lock()
		e.Bad = e.Hosts - r.good
		r.mu.Unlock()
		s.onEnd(ctx, e)
	}
	if _, err := s.purgeWorkspaceIfUnsealed(ctx, r.workspaceID); err != nil {
		s.cfg.Logger.Warn("purging runs", "err", err)
	}
}

// Cancel stops a running run (T9.3 Decision 4): every open channel and
// connection closes, and hosts not yet connected end as cancelled. The
// run's own user and view_recordings holders may cancel it; to anyone
// else it does not exist. Audited as fleet.run.cancel.
func (s *Service) Cancel(ctx context.Context, actorID, workspaceID, runID string) error {
	ev := newEvent(ActionCancel, actorID, workspaceID, "run:"+auditID(runID))
	ev.Details["run"] = auditID(runID)
	if err := rbac.AuthorizePerHost(ctx, s.cfg.Authz, actorID, rbac.PermView, workspaceID); err != nil {
		return s.refuse(ctx, ev, "forbidden", err)
	}
	if !validID(runID) {
		return s.refuse(ctx, ev, "not_found", ErrNotFound)
	}
	owner, _, err := s.runOwner(ctx, workspaceID, runID)
	if errors.Is(err, ErrNotFound) {
		return s.refuse(ctx, ev, "not_found", err)
	}
	if err != nil {
		return s.failure(ctx, ev, "storage_error", err)
	}
	if owner != actorID && s.cfg.Authz.Authorize(ctx, actorID, rbac.PermViewRecordings, workspaceID) != nil {
		return s.refuse(ctx, ev, "not_found", ErrNotFound)
	}
	s.mu.Lock()
	r := s.running[runID]
	s.mu.Unlock()
	if r == nil || r.workspaceID != workspaceID {
		return s.refuse(ctx, ev, "not_running", ErrNotRunning)
	}
	r.cancel(errCancelled)
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if err := s.audit.Append(actx, ev); err != nil {
		return fmt.Errorf("%w: %w", ErrNotAudited, err)
	}
	return nil
}

// runOwner returns the user and status of a run of workspaceID, or
// ErrNotFound.
func (s *Service) runOwner(ctx context.Context, workspaceID, runID string) (owner, status string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT user_id, status FROM fleet_runs WHERE id = ? AND workspace_id = ?`,
		runID, workspaceID).Scan(&owner, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", fmt.Errorf("reading run: %w", err)
	}
	return owner, status, nil
}

// Close refuses new runs, ends every running run as interrupted (its
// hosts too) and waits for them until ctx ends (T9.3 Decision 4).
func (s *Service) Close(ctx context.Context) error {
	s.mu.Lock()
	s.closing = true
	for _, r := range s.running {
		r.cancel(errShutdown)
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("waiting for runs: %w", ctx.Err())
	}
}

// Recover marks the runs a previous process left running as interrupted,
// with their unfinished hosts, and writes each one's fleet.run end event.
// Call it once at startup, before any run starts. It returns how many it
// closed.
func (s *Service) Recover(ctx context.Context) (int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, workspace_id, user_id FROM fleet_runs WHERE status = 'running'`)
	if err != nil {
		return 0, fmt.Errorf("listing interrupted runs: %w", err)
	}
	type open struct{ id, ws, user string }
	var all []open
	for rows.Next() {
		var o open
		if err := rows.Scan(&o.id, &o.ws, &o.user); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("listing interrupted runs: %w", err)
		}
		all = append(all, o)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, fmt.Errorf("listing interrupted runs: %w", err)
	}
	// Hosts left open under runs that ended (their rows could not be
	// written) are closed too, without events.
	if _, err := s.db.ExecContext(ctx, `UPDATE fleet_run_hosts SET status = 'interrupted', reason = 'interrupted',
		ended_at = ? WHERE status IN ('pending', 'connecting', 'running') AND run_id IN
		(SELECT id FROM fleet_runs WHERE status <> 'running')`, s.now()); err != nil {
		return 0, fmt.Errorf("closing stale run hosts: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE fleet_runbook_steps SET status = 'interrupted', reason = 'interrupted',
		ended_at = ? WHERE status IN ('pending', 'running') AND run_id IN
		(SELECT id FROM fleet_runs WHERE status <> 'running')`, s.now()); err != nil {
		return 0, fmt.Errorf("closing stale run steps: %w", err)
	}
	for n, o := range all {
		err := s.write(ctx, func(tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `UPDATE fleet_run_hosts SET status = 'interrupted', reason = 'interrupted',
				ended_at = ? WHERE run_id = ? AND status IN ('pending', 'connecting', 'running')`, s.now(), o.id)
			if err != nil {
				return fmt.Errorf("interrupting run hosts: %w", err)
			}
			hosts, _ := res.RowsAffected()
			if _, err := tx.ExecContext(ctx, `UPDATE fleet_runbook_steps SET status = 'interrupted', reason = 'interrupted',
				ended_at = ? WHERE run_id = ? AND status IN ('pending', 'running')`, s.now(), o.id); err != nil {
				return fmt.Errorf("interrupting run steps: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE fleet_runs SET status = 'interrupted', ended_at = ?,
				output_bytes = (SELECT COALESCE(SUM(output_bytes), 0) FROM fleet_run_hosts WHERE run_id = ?)
				WHERE id = ?`, s.now(), o.id, o.id); err != nil {
				return fmt.Errorf("interrupting run: %w", err)
			}
			ev := newEvent(ActionRun, o.user, o.ws, "run:"+o.id)
			ev.Details["phase"], ev.Details["run"], ev.Details["status"] = "end", o.id, StatusInterrupted
			ev.Details["recovered"], ev.Details["hosts_interrupted"] = true, hosts
			return s.audit.AppendTx(ctx, tx, ev)
		})
		if err != nil {
			return n, err
		}
	}
	return len(all), nil
}
