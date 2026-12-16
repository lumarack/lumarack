package fleet

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Step statuses and result codes. A code is what a fleet.run.host event
// carries for a step; at most 11 bytes so that 50 steps fit the 4 KiB bound.
const (
	StepDone    = "done"
	StepFailed  = "failed"
	StepTimeout = "timeout"
	StepSkipped = "skipped"

	codeOK, codeExit, codeTimeout, codeError = "ok", "exit", "timeout", "error"
	codeSkipped                              = "skipped"
)

// errStepFailed: a run step exited non-zero. The step's own result has the
// exit status.
var errStepFailed = errors.New("a step failed")

// shaPrefix is how much of a SHA-256 a step entry of an event carries; the
// full hashes are in the rows and covered by steps_sha256.
const shaPrefix = 16

// stepResult is one step's end on one host.
type stepResult struct {
	status, reason, code string
	exit                 *int
	started              string
	duration             time.Duration
	out                  sinkResult
	fileSHA              string
}

// putRunbookRun stores a runbook run's spec as a vault secret bound to the
// workspace and run, and the row that pins the runbook revision and manifest,
// in the run's start transaction.
func (s *Service) putRunbookRun(ctx context.Context, tx *sql.Tx, r *run) error {
	rb := r.rb
	specID, err := s.cfg.Vault.PutBoundSecretTx(ctx, tx, runbookBinding(r.workspaceID, r.id), rb.specJSON)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO fleet_runbook_runs (run_id, workspace_id, runbook_id, runbook_name,
		revision, manifest_sha256, params_sha256, spec_sha256, spec_secret, step_count, batch_size, max_fail_percent,
		run_timeout_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.id, r.workspaceID, rb.id, clip(rb.name, 64), rb.revision, rb.manifest, rb.paramsSHA, rb.specSHA, specID,
		len(rb.steps), rb.strategy.BatchSize, rb.strategy.MaxFailPercent, rb.timeout.Milliseconds()); err != nil {
		return fmt.Errorf("writing runbook run: %w", err)
	}
	return nil
}

// engineRunbook runs r's hosts in batches (T10.2 Decision 7): the hosts of a
// batch run with the run's concurrency, each through every step on one
// connection; after each batch the failed hosts are counted over those
// finished, and above max_fail_percent the remaining batches are skipped.
// The caller's rights are checked before each host, before each step and
// every RecheckInterval.
func (s *Service) engineRunbook(r *run) {
	defer s.wg.Done()
	defer s.startRecheck(r)()
	timeout := r.rb.timeout
	if s.cfg.runTimeout > 0 {
		timeout = s.cfg.runTimeout
	}
	timer := time.AfterFunc(timeout, func() { r.cancel(errRunTimeout) })
	defer timer.Stop()
	bs := r.rb.strategy.BatchSize
	next, stopped := 0, false
	for b := 0; next < len(r.hosts) && r.ctx.Err() == nil; b++ {
		end := min(next+bs, len(r.hosts))
		sem := make(chan struct{}, r.opts.Concurrency)
		var wg sync.WaitGroup
		for ; next < end; next++ {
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
				s.runHostRunbook(r, i)
			}(next)
		}
		wg.Wait()
		if r.ctx.Err() != nil || next >= len(r.hosts) {
			break
		}
		if s.overThreshold(r) {
			r.mu.Lock()
			r.rb.stopped, r.rb.failingBatch = true, b+1
			r.mu.Unlock()
			stopped = true
			break
		}
	}
	s.finishRestRunbook(r, next, stopped)
	s.endRun(r)
}

// overThreshold reports whether the failed hosts are above max_fail_percent
// of those finished so far. Zero stops after the first failure.
func (s *Service) overThreshold(r *run) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	failed := r.counts[HostFailed] + r.counts[HostTimeout]
	finished := failed + r.counts[HostDone]
	return finished > 0 && failed*100 > r.rb.strategy.MaxFailPercent*finished
}

// finishRestRunbook ends the hosts from next on, which never started: as
// cancelled with the reason stopped_threshold after the threshold stopped the
// run, else with the status of the run's cancellation cause.
func (s *Service) finishRestRunbook(r *run, next int, stopped bool) {
	if next >= len(r.hosts) {
		return
	}
	status := causeStatus(context.Cause(r.ctx))
	reason := status
	switch {
	case stopped:
		status, reason = StatusCancelled, "stopped_threshold"
	case errors.Is(context.Cause(r.ctx), errRunTimeout):
		reason = "run_timeout"
	}
	rest := map[int]hostResult{}
	for i := next; i < len(r.hosts); i++ {
		steps := make([]stepResult, len(r.rb.steps))
		for k := range steps {
			steps[k] = stepResult{status: StepSkipped, code: codeSkipped, reason: reason}
		}
		rest[i] = hostResult{status: status, reason: reason, steps: steps}
	}
	s.finishHosts(r, rest)
}

// recheckStep checks, before a host and before each of its steps, that the
// caller still holds run_fleet and connect (on this host, for a folder-scoped
// member), that their session is valid, that the vault is unsealed, and that
// the host is still a target (T73).
func (s *Service) recheckStep(r *run, h Target) error {
	ctx, cancel := context.WithTimeout(r.ctx, recheckTimeout)
	defer cancel()
	for _, perm := range []rbac.Permission{rbac.PermRunFleet, rbac.PermConnect} {
		err := s.cfg.Authz.Authorize(ctx, r.caller.UserID, perm, r.workspaceID)
		if errors.Is(err, rbac.ErrScoped) {
			err = rbac.CheckHost(ctx, s.cfg.Authz, r.caller.UserID, perm, r.workspaceID, h.HostID)
		}
		if err != nil {
			return err
		}
	}
	if r.caller.Session == nil {
		return errSessionEnded
	}
	if err := r.caller.Session(ctx); err != nil {
		return errSessionEnded
	}
	if err := s.unsealed(ctx); err != nil {
		return err
	}
	return s.hostStillTarget(r, h)
}

// revokedErr reports whether err means the caller's rights or the pin ended.
func revokedErr(err error) bool {
	return errors.Is(err, rbac.ErrForbidden) || errors.Is(err, rbac.ErrNotMember) || errors.Is(err, vault.ErrSealed) ||
		errors.Is(err, sshx.ErrPinRevoked) || errors.Is(err, errSessionEnded)
}

// runHostRunbook connects to one host and runs the steps in order on that
// connection. The first failing step ends the host and the rest are skipped.
// It records the host's result and its fleet.run.host event.
func (s *Service) runHostRunbook(r *run, i int) {
	h := r.hosts[i]
	start := s.cfg.Now()
	started := start.UTC().Format(timeFormat)
	s.setHost(r, i, HostConnecting, "", started)
	n := len(r.rb.steps)
	steps := make([]stepResult, n)
	var conn hostConn
	var connID string
	hostErr := s.recheckStep(r, h)
	if hostErr == nil {
		conn, connID, hostErr = s.cfg.connect(r.ctx, r.caller.UserID, r.workspaceID, h.HostID, h.EndpointID)
	}
	if hostErr == nil {
		defer conn.Close()
		s.setHost(r, i, HostRunning, connID, started)
	}
	ran := 0
	var hostBytes int64
	for k := 0; hostErr == nil && k < n; k++ {
		if k > 0 {
			if hostErr = s.recheckStep(r, h); hostErr != nil {
				break
			}
		}
		steps[k], hostErr = s.runStep(r, i, k, conn, &hostBytes)
		ran = k + 1
	}
	res := hostResult{started: started, connection: connID, duration: s.cfg.Now().Sub(start), steps: steps}
	var failedExit *int
	if ran > 0 && hostErr != nil {
		failedExit = steps[ran-1].exit
	}
	switch {
	case hostErr == nil:
		zero := 0
		res.status, res.exit = HostDone, &zero
	case r.ctx.Err() != nil:
		res.status = causeStatus(context.Cause(r.ctx))
		res.reason = res.status
		if errors.Is(context.Cause(r.ctx), errRunTimeout) {
			res.reason = "run_timeout"
		}
	case errors.Is(hostErr, errStepFailed):
		res.status, res.reason, res.exit = HostFailed, "step_failed", failedExit
	case errors.Is(hostErr, sshx.ErrExecTimeout):
		res.status, res.reason = HostTimeout, "timeout"
	case errors.Is(hostErr, errEnvironmentChanged):
		res.status, res.reason = HostFailed, "environment_changed"
	case revokedErr(hostErr):
		res.status, res.reason = StatusRevoked, failReason(hostErr)
		if errors.Is(hostErr, errSessionEnded) {
			res.reason = "session_ended"
		}
		r.cancel(errRevoked)
	default:
		res.status, res.reason = HostFailed, failReason(hostErr)
	}
	skip := res.reason
	if skip == "" || skip == "step_failed" {
		skip = "previous_step_failed"
	}
	for k := ran; k < n; k++ {
		steps[k] = stepResult{status: StepSkipped, code: codeSkipped, reason: skip}
	}
	for _, st := range steps {
		res.out.size += st.out.size
		res.out.truncated = res.out.truncated || st.out.truncated
	}
	res.stepsSHA = stepsDigest(steps)
	res.out.sha256 = res.stepsSHA
	s.finishHosts(r, map[int]hostResult{i: res})
}

// runStep runs step k on conn and records its row. The returned error is nil
// for a step that succeeded and errStepFailed for one that exited non-zero.
func (s *Service) runStep(r *run, i, k int, conn hostConn, hostBytes *int64) (stepResult, error) {
	st := r.rb.steps[k]
	h := r.hosts[i]
	start := s.cfg.Now()
	res := stepResult{started: start.UTC().Format(timeFormat)}
	isRun := st.File == ""
	key, err := s.stepStart(r, i, k, res.started, isRun)
	var snk *sink
	if err == nil && isRun {
		full := s.lowDisk()
		snk, err = newSink(s.stepPath(r.id, i, k), key, stepAAD(r.workspaceID, r.id, h.HostID, k),
			max(0, s.cfg.MaxHostOutput-*hostBytes), &r.total, s.cfg.MaxRunOutput, full)
		if err != nil {
			s.cfg.Logger.Error("creating step output", "run", r.id, "err", err)
			err = ErrStorage
		}
	}
	clear(key)
	exit := 0
	if err == nil {
		if isRun {
			exit, err = conn.Run(r.ctx, st.Command, st.Timeout, snk)
			out, cerr := snk.close()
			res.out = out
			*hostBytes += out.size
			if cerr != nil && err == nil {
				s.cfg.Logger.Error("writing step output", "run", r.id, "err", cerr)
				err = ErrStorage
			}
		} else {
			res.fileSHA = r.rb.fileSHA[st.File]
			err = conn.Copy(r.ctx, st.Dest, st.Mode, st.Sudo, r.rb.files[st.File], st.Timeout)
		}
	}
	res.duration = s.cfg.Now().Sub(start)
	switch {
	case err == nil && exit == 0:
		res.status, res.code = StepDone, codeOK
	case err == nil:
		res.status, res.reason, res.code = StepFailed, "exit_code", codeExit
		res.exit = &exit
		err = errStepFailed
	case r.ctx.Err() != nil:
		res.status = causeStatus(context.Cause(r.ctx))
		res.reason, res.code = res.status, res.status
		if errors.Is(context.Cause(r.ctx), errRunTimeout) {
			res.reason = "run_timeout"
		}
	case errors.Is(err, sshx.ErrExecTimeout):
		res.status, res.reason, res.code = StepTimeout, "timeout", codeTimeout
	case revokedErr(err):
		res.status, res.reason, res.code = StatusRevoked, failReason(err), StatusRevoked
	default:
		res.status, res.reason, res.code = StepFailed, failReason(err), codeError
	}
	if len(res.out.head) > 0 {
		s.storeStepHead(r, i, k, res.out.head)
		clear(res.out.head)
		res.out.head = nil
	}
	return res, err
}

// stepPath is one step's output file under the run's directory.
func (s *Service) stepPath(runID string, seq, step int) string {
	return filepath.Join(s.runDir(runID), strconv.Itoa(seq)+"-"+strconv.Itoa(step)+fileSuffix)
}

// stepStart records that step k of host i started, with a fresh output key of
// its own for a run step (a vault secret bound to the workspace, run, host
// and step). The caller clears the key.
func (s *Service) stepStart(r *run, i, k int, started string, withKey bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()
	var key []byte
	err := s.write(ctx, func(tx *sql.Tx) error {
		var keyID any
		if withKey {
			id, kb, err := s.cfg.Vault.NewBoundKeyTx(ctx, tx, stepKeyBinding(r.workspaceID, r.id, r.hosts[i].HostID, k))
			if err != nil {
				return err
			}
			key, keyID = kb, id
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO fleet_runbook_steps (run_id, host_seq, step, status, started_at,
			key_secret) VALUES (?, ?, ?, 'running', ?, ?)`, r.id, i, k, started, keyID)
		return err
	})
	if err != nil {
		clear(key)
		if errors.Is(err, vault.ErrSealed) {
			return nil, err
		}
		s.cfg.Logger.Error("creating step output key", "run", r.id, "err", err)
		return nil, ErrStorage
	}
	return key, nil
}

// storeStepHead keeps the start of a step's output as a vault secret. A
// failure leaves the grid without it.
func (s *Service) storeStepHead(r *run, i, k int, head []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()
	err := s.write(ctx, func(tx *sql.Tx) error {
		id, err := s.cfg.Vault.PutBoundSecretTx(ctx, tx, stepHeadBinding(r.workspaceID, r.id, r.hosts[i].HostID, k), head)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE fleet_runbook_steps SET head_secret = ? WHERE run_id = ? AND host_seq = ?
			AND step = ?`, id, r.id, i, k)
		return err
	})
	if err != nil {
		s.cfg.Logger.Error("storing step output head", "run", r.id, "err", err)
	}
}

// stepLine is one step's canonical line: what steps_sha256 covers.
func stepLine(k int, st stepResult) string {
	exit := -1
	if st.exit != nil {
		exit = *st.exit
	}
	return fmt.Sprintf("%d|%s|%d|%d|%s|%s\n", k, st.code, exit, st.duration.Milliseconds(), st.out.sha256, st.fileSHA)
}

// stepsDigest is the SHA-256 of the steps' canonical lines: it commits the
// event to every step's full output and file hash.
func stepsDigest(steps []stepResult) string {
	var b strings.Builder
	for k, st := range steps {
		b.WriteString(stepLine(k, st))
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// compactSteps is the steps' list of a fleet.run.host event: index, code,
// exit status (-1 for none), duration in ms and the first bytes of the output
// hash, or of the file's hash for a copy.
func compactSteps(steps []stepResult) [][]any {
	out := make([][]any, 0, len(steps))
	for k, st := range steps {
		exit := -1
		if st.exit != nil {
			exit = *st.exit
		}
		sha := st.out.sha256
		if st.fileSHA != "" {
			sha = st.fileSHA
		}
		out = append(out, []any{k, st.code, exit, st.duration.Milliseconds(), clip(sha, shaPrefix)})
	}
	return out
}

// writeSteps writes host i's step rows, in the transaction that closes the
// host, and adds the steps to its fleet.run.host event (T10.2 Decision 8).
// A step that started has its row already, with its output key.
func (s *Service) writeSteps(ctx context.Context, tx *sql.Tx, r *run, i int, res hostResult, ev *audit.Event) error {
	ended := s.now()
	for k, st := range res.steps {
		var exit, startedAt any
		if st.exit != nil {
			exit = *st.exit
		}
		if st.started != "" {
			startedAt = st.started
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO fleet_runbook_steps (run_id, host_seq, step, status, exit_code,
			reason, started_at, ended_at, duration_ms, output_bytes, output_truncated, output_sha256, file_sha256)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (run_id, host_seq, step) DO UPDATE SET status = excluded.status, exit_code = excluded.exit_code,
			reason = excluded.reason, ended_at = excluded.ended_at, duration_ms = excluded.duration_ms,
			output_bytes = excluded.output_bytes, output_truncated = excluded.output_truncated,
			output_sha256 = excluded.output_sha256, file_sha256 = excluded.file_sha256`,
			r.id, i, k, st.status, exit, st.reason, startedAt, ended, st.duration.Milliseconds(), st.out.size,
			st.out.truncated, st.out.sha256, st.fileSHA); err != nil {
			return fmt.Errorf("finishing run step: %w", err)
		}
	}
	digest := res.stepsSHA
	if digest == "" {
		digest = stepsDigest(res.steps)
	}
	ev.Details["steps"], ev.Details["steps_sha256"] = compactSteps(res.steps), digest
	return nil
}
