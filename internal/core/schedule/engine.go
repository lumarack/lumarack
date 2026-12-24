package schedule

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/lumarack/lumarack/internal/core/fleet"
	"github.com/lumarack/lumarack/internal/core/notify"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Start runs due schedules until Close.
func (s *Service) Start(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return
	}
	s.started = true
	ctx, s.stop = context.WithCancel(context.WithoutCancel(ctx))
	s.wg.Go(func() {
		t := time.NewTicker(tickEvery)
		defer t.Stop()
		for {
			s.Tick(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	})
}

// Close starts nothing any more. Runs under way are the run engine's.
func (s *Service) Close() {
	s.mu.Lock()
	stop := s.stop
	s.started = true
	s.mu.Unlock()
	if stop != nil {
		stop()
	}
	s.wg.Wait()
}

// Tick starts what is due.
func (s *Service) Tick(ctx context.Context) {
	if s.cfg.Ready != nil && !s.cfg.Ready(ctx) {
		return // missed, as the next tick after it will find
	}
	now := s.cfg.Now()
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT `+columns+` FROM run_schedules s LEFT JOIN users u ON u.id = s.owner_id
		WHERE s.state = 'active' AND s.next_at <= ? ORDER BY s.next_at, s.id LIMIT ?`, now.UTC().Format(timeFormat), maxDue)
	if err != nil {
		if ctx.Err() == nil {
			s.cfg.Logger.Error("reading due schedules", "err", err)
		}
		return
	}
	var due []Schedule
	for rows.Next() {
		x, err := scan(rows)
		if err != nil {
			s.cfg.Logger.Error("reading due schedules", "err", err)
			continue
		}
		due = append(due, x)
	}
	_ = rows.Close()
	for _, x := range due {
		if ctx.Err() != nil {
			return
		}
		if err := s.due(ctx, x, now); err != nil && ctx.Err() == nil {
			s.cfg.Logger.Error("running a schedule", "schedule", x.ID, "err", err)
		}
	}
}

func (s *Service) forgetWait(scheduleID string) {
	s.mu.Lock()
	delete(s.waits, scheduleID)
	s.mu.Unlock()
}

// due starts x, waits for a place, skips this time or stops the schedule.
func (s *Service) due(ctx context.Context, x Schedule, now time.Time) error {
	behind := now.Sub(x.Next)
	s.mu.Lock()
	waiting := s.waits[x.ID] == x.next
	s.mu.Unlock()
	switch {
	case waiting && behind > maxWait:
		return s.skip(ctx, x, now, NoRoom)
	case !waiting && behind > late:
		return s.skip(ctx, x, now, Missed)
	}
	if st, err := s.cfg.Vault.Status(ctx); err != nil {
		return fmt.Errorf("reading vault status: %w", err)
	} else if st.State != vault.StateUnsealed {
		return nil // until it is late: then it was missed
	}
	run, why, err := s.launch(ctx, x)
	switch why {
	case "":
		s.forgetWait(x.ID)
		return s.advance(ctx, x, now, run)
	case OwnerLost, NotAllowed, Changed:
		return s.end(ctx, x, now, why)
	case NoRoom:
		s.mu.Lock()
		s.waits[x.ID] = x.next
		s.mu.Unlock()
		return nil
	case Failed:
		s.cfg.Logger.Error("starting a schedule", "schedule", x.ID, "err", err)
	}
	return s.skip(ctx, x, now, why)
}

// ready asks everything that lets x run now: its owner's account and right, and
// the admin's yes for each host (T207). It answers why not, or "".
func (s *Service) ready(ctx context.Context, x Schedule, hosts []Host) string {
	if s.cfg.Users.Unattended(ctx, x.OwnerID) != nil || s.mayRun(ctx, x.OwnerID, x.WorkspaceID) != nil {
		return OwnerLost
	}
	for _, h := range hosts {
		// Per host, for a folder member; run_fleet and connect are asked again by
		// the run engine.
		err := rbac.CheckHost(ctx, s.cfg.Authz, x.OwnerID, rbac.PermRunFleet, x.WorkspaceID, h.ID)
		if errors.Is(err, rbac.ErrNotVisible) {
			return Changed
		}
		if err != nil {
			return OwnerLost
		}
	}
	names, err := s.notAllowed(ctx, s.cfg.DB, x.WorkspaceID, hosts)
	if err != nil {
		return Failed
	}
	if len(names) > 0 {
		return NotAllowed
	}
	return ""
}

// launch starts one run of x. why says why there is none.
func (s *Service) launch(ctx context.Context, x Schedule) (run, why string, err error) {
	hosts, err := s.hosts(ctx, s.cfg.DB, x.ID)
	if err != nil {
		return "", Failed, err
	}
	if why := s.ready(ctx, x, hosts); why != "" {
		return "", why, nil
	}
	if on, err := s.running(ctx, x.ID); err != nil {
		return "", Failed, err
	} else if on {
		return "", StillRuns, nil
	}
	sp, err := s.spec(ctx, x)
	if err != nil {
		return "", Failed, err
	}
	f := fleet.Frozen{Command: sp.Command, Options: fleet.Options{Concurrency: x.concurrency, Timeout: x.timeout}, Prod: x.Prod, Destructive: x.Destructive}
	if x.Kind == "runbook" {
		f.Runbook = &fleet.FrozenRunbook{ID: x.RunbookID, Name: x.RunbookName, ManifestSHA256: x.manifest, Revision: x.Revision, Params: sp.Params}
	}
	for _, h := range hosts {
		f.Hosts = append(f.Hosts, fleet.Target{HostID: h.ID, HostName: h.Name, EndpointID: h.EndpointID, Address: h.Address, Port: h.Port})
	}
	c := fleet.Caller{UserID: x.OwnerID, Username: x.OwnerName, SessionKey: "schedule:" + x.ID, ScheduleID: x.ID,
		Session: func(ctx context.Context) error {
			// Asked before each host and every few seconds in between: a schedule
			// that is deleted or stopped, or whose owner is gone, ends its run.
			// Pausing lets it finish.
			var state State
			if err := s.cfg.DB.QueryRowContext(ctx, `SELECT state FROM run_schedules WHERE id = ? AND owner_id = ?`, x.ID, x.OwnerID).Scan(&state); err != nil || state == Stopped {
				return ErrNotFound
			}
			if why := s.ready(ctx, x, hosts); why != "" {
				return ErrNotFound
			}
			return nil
		}}
	run, err = s.cfg.Runs.StartFrozen(ctx, c, x.WorkspaceID, f)
	switch {
	case err == nil:
		return run, "", nil
	case errors.Is(err, fleet.ErrRunning):
		return "", NoRoom, err
	case errors.Is(err, fleet.ErrFrozenChanged):
		return "", Changed, err
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return "", OwnerLost, err
	case errors.Is(err, vault.ErrSealed):
		return "", Sealed, err
	case errors.Is(err, fleet.ErrNoSpace):
		return "", "no_space", err
	}
	return "", Failed, err
}

// running reports whether a run of the schedule is not over yet.
func (s *Service) running(ctx context.Context, scheduleID string) (bool, error) {
	var n int
	if err := s.cfg.DB.QueryRowContext(ctx, `SELECT count(*) FROM fleet_runs WHERE schedule_id = ? AND status = 'running'`, scheduleID).Scan(&n); err != nil {
		return false, fmt.Errorf("reading a schedule's runs: %w", err)
	}
	return n > 0, nil
}

// RunNow runs a schedule at once, for its owner, whatever its state; what was
// confirmed must still hold.
func (s *Service) RunNow(ctx context.Context, c fleet.Caller, ws, scheduleID string, cf fleet.Confirm) (string, error) {
	ev := s.event("schedule.run_now", c.UserID, ws, scheduleID)
	run, err := func() (string, error) {
		if err := s.mayRun(ctx, c.UserID, ws); err != nil {
			return "", err
		}
		x, err := s.get(ctx, s.cfg.DB, c.UserID, ws, scheduleID)
		if err != nil {
			return "", err
		}
		switch {
		case !x.Mine:
			return "", rbac.ErrForbidden
		case x.State == Stopped:
			return "", ErrConfirmAgain
		case x.Prod && cf.Environment != envProd:
			return "", ErrProd
		}
		run, why, err := s.launch(ctx, x)
		switch why {
		case "":
		case StillRuns:
			return "", ErrRunning
		case NoRoom:
			return "", fleet.ErrRunning
		case NotAllowed:
			return "", ErrNotAllowed
		case Changed:
			return "", errors.Join(ErrConfirmAgain, s.end(ctx, x, s.cfg.Now(), Changed))
		default:
			return "", errors.Join(errors.New("starting a schedule: "+why), err)
		}
		return run, s.write(ctx, func(tx *sql.Tx) error { return s.noteRun(ctx, tx, x, s.cfg.Now(), run) })
	}()
	if err != nil {
		return "", s.refused(ctx, ev, err)
	}
	ev.Details["run"] = run
	return run, s.cfg.Audit.Append(context.WithoutCancel(ctx), ev)
}

// noteRun notes a run in the history. A short one may be over already.
func (s *Service) noteRun(ctx context.Context, tx *sql.Tx, x Schedule, at time.Time, run string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE run_schedules SET last_run_id = ? WHERE id = ?`, run, x.ID); err != nil {
		return fmt.Errorf("recording a schedule's run: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO run_schedule_log (schedule_id, at, run_id, result)
		SELECT ?1, ?2, ?3, 'running' WHERE NOT EXISTS (SELECT 1 FROM run_schedule_log WHERE schedule_id = ?1 AND run_id = ?3)`,
		x.ID, at.UTC().Format(timeFormat), run); err != nil {
		return fmt.Errorf("recording a schedule's run: %w", err)
	}
	return s.trim(ctx, tx, x.ID)
}

func (s *Service) trim(ctx context.Context, tx *sql.Tx, scheduleID string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM run_schedule_log WHERE schedule_id = ?1 AND id NOT IN
		(SELECT id FROM run_schedule_log WHERE schedule_id = ?1 ORDER BY id DESC LIMIT ?2)`, scheduleID, maxLog); err != nil {
		return fmt.Errorf("trimming a schedule's history: %w", err)
	}
	return nil
}

// following is the next time after now, or nil when none comes any more.
func following(x Schedule, now time.Time) any {
	_, _, next, err := Timing{Name: x.Name, Cron: x.Cron, Zone: x.Zone}.check(now)
	if err != nil {
		return nil
	}
	return next.UTC().Format(timeFormat)
}

func (s *Service) advance(ctx context.Context, x Schedule, now time.Time, run string) error {
	return s.write(context.WithoutCancel(ctx), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE run_schedules SET next_at = ? WHERE id = ? AND next_at = ?`, following(x, now), x.ID, x.next); err != nil {
			return fmt.Errorf("planning the next run: %w", err)
		}
		return s.noteRun(ctx, tx, x, x.Next, run)
	})
}

// skip leaves out one time, visibly, and plans the next.
func (s *Service) skip(ctx context.Context, x Schedule, now time.Time, why string) error {
	s.forgetWait(x.ID)
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE run_schedules SET next_at = ? WHERE id = ? AND next_at = ? AND state = 'active'`, following(x, now), x.ID, x.next)
		if err != nil {
			return fmt.Errorf("planning the next run: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err // changed meanwhile
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO run_schedule_log (schedule_id, at, result) VALUES (?, ?, ?)`, x.ID, x.Next.UTC().Format(timeFormat), why); err != nil {
			return fmt.Errorf("recording a skipped run: %w", err)
		}
		if err := s.trim(ctx, tx, x.ID); err != nil {
			return err
		}
		ev := s.event(ActionSkip, "", x.WorkspaceID, x.ID)
		ev.Result = "failure"
		ev.Details["name"], ev.Details["owner"], ev.Details["reason"], ev.Details["time"] = x.Name, x.OwnerID, why, x.Next.UTC().Format(timeFormat)
		if err := s.cfg.Audit.AppendTx(ctx, tx, ev); err != nil {
			return err
		}
		return s.tell(ctx, tx, x, now, "did not run, because "+words[why])
	})
}

// end stops the schedule until a person does something.
func (s *Service) end(ctx context.Context, x Schedule, now time.Time, why string) error {
	s.forgetWait(x.ID)
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE run_schedules SET state = 'stopped', reason = ?, next_at = NULL, updated_at = ? WHERE id = ? AND state <> 'stopped'`, why, s.now(), x.ID)
		if err != nil {
			return fmt.Errorf("stopping a schedule: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO run_schedule_log (schedule_id, at, result) VALUES (?, ?, ?)`, x.ID, s.now(), why); err != nil {
			return fmt.Errorf("recording a stopped schedule: %w", err)
		}
		ev := s.event(ActionPause, "", x.WorkspaceID, x.ID)
		ev.Details["name"], ev.Details["owner"], ev.Details["reason"] = x.Name, x.OwnerID, why
		if err := s.cfg.Audit.AppendTx(ctx, tx, ev); err != nil {
			return err
		}
		return s.tell(ctx, tx, x, now, "was stopped, because "+words[why])
	})
}

var words = map[string]string{
	OwnerLost: "the user it belongs to may not run it any more", NotAllowed: "an admin does not allow schedules on one of its hosts",
	Changed: "its hosts, their addresses or its runbook changed; its owner must confirm it again", Missed: "Lumarack was closed, locked or sealed at that time",
	Sealed: "the vault is sealed", StillRuns: "its last run is not over yet", NoRoom: "too many runs were under way", Failed: "it could not be started",
	"no_space": "there is no room for more output",
}

func (s *Service) tell(ctx context.Context, tx *sql.Tx, x Schedule, now time.Time, what string) error {
	if !x.Notify {
		return nil
	}
	return s.cfg.Outbox.EnqueueTx(ctx, tx, x.WorkspaceID, notify.Item{Event: notify.EventSchedule, At: now, What: "\"" + x.Name + "\" " + what}, "", time.Time{})
}

// Ended notes how a run went; the run engine calls it (fleet.OnEnd).
func (s *Service) Ended(ctx context.Context, e fleet.Ended) {
	result := "ok"
	switch {
	case e.Status != fleet.StatusComplete:
		result = "cancelled"
		if e.Status == "stopped_threshold" {
			result = "failed"
		}
	case e.Bad > 0:
		result = "failed"
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	err := s.write(ctx, func(tx *sql.Tx) error {
		x, err := scan(tx.QueryRowContext(ctx, `SELECT `+columns+` FROM run_schedules s LEFT JOIN users u ON u.id = s.owner_id WHERE s.id = ? AND s.workspace_id = ?`, e.ScheduleID, e.WorkspaceID))
		if errors.Is(err, sql.ErrNoRows) {
			return nil // deleted meanwhile
		}
		if err != nil {
			return fmt.Errorf("reading a schedule: %w", err)
		}
		res, err := tx.ExecContext(ctx, `UPDATE run_schedule_log SET result = ?, hosts = ?, bad = ? WHERE schedule_id = ? AND run_id = ?`, result, e.Hosts, e.Bad, x.ID, e.RunID)
		if err != nil {
			return fmt.Errorf("recording how a run ended: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return fmt.Errorf("recording how a run ended: %w", err)
		} else if n == 0 { // over before its start was noted
			if _, err := tx.ExecContext(ctx, `INSERT INTO run_schedule_log (schedule_id, at, run_id, result, hosts, bad) VALUES (?, ?, ?, ?, ?, ?)`, x.ID, s.now(), e.RunID, result, e.Hosts, e.Bad); err != nil {
				return fmt.Errorf("recording how a run ended: %w", err)
			}
		}
		if result == "ok" {
			return nil
		}
		what := "failed on " + strconv.Itoa(e.Bad) + " of " + strconv.Itoa(e.Hosts) + " hosts"
		if e.Hosts == 1 {
			what = "failed"
		}
		if result == "cancelled" {
			what = "was ended before it was done"
		}
		return s.tell(ctx, tx, x, s.cfg.Now(), what)
	})
	if err != nil {
		s.cfg.Logger.Error("recording a scheduled run", "schedule", e.ScheduleID, "err", err)
	}
}

// Recover notes the runs that a crash or shutdown cut off, whose end nobody
// told. Call it once, after the run engine has marked them.
func (s *Service) Recover(ctx context.Context) error {
	if _, err := s.cfg.DB.ExecContext(ctx, `UPDATE run_schedule_log SET result = 'cancelled' WHERE result = 'running'
		AND run_id NOT IN (SELECT id FROM fleet_runs WHERE status = 'running')`); err != nil {
		return fmt.Errorf("repairing the schedules' history: %w", err)
	}
	return nil
}
