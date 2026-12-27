package schedule

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/fleet"
	"github.com/lumarack/lumarack/internal/core/notify"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/servertools/cron"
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

// due starts x, waits for a place, skips this time or stops the schedule. The
// time is claimed first, so that whatever happens then, a crash or a second
// Lumarack on the same database, nothing starts twice for it (T207, T208).
func (s *Service) due(ctx context.Context, x Schedule, now time.Time) error {
	behind := now.Sub(x.Next)
	s.mu.Lock()
	waiting := s.waits[x.ID] == x.next
	s.mu.Unlock()
	why := ""
	switch {
	case waiting && behind > maxWait:
		why = NoRoom
	case !waiting && behind > late:
		why = Missed
	}
	var err error
	if why == "" {
		if st, err := s.cfg.Vault.Status(ctx); err != nil {
			return fmt.Errorf("reading vault status: %w", err)
		} else if st.State != vault.StateUnsealed {
			return nil // until it is late: then it was missed
		}
	}
	next := ""
	if x.Once == "" {
		if next, err = following(x, now); err != nil {
			return s.end(ctx, x, now, NoTime)
		}
	}
	entry, err := s.claim(ctx, x, next)
	if err != nil || entry == 0 {
		return err // paused, changed or taken meanwhile
	}
	if why != "" {
		s.forgetWait(x.ID)
		return s.skipped(ctx, x, now, entry, why)
	}
	run, why, err := s.launch(ctx, x, false)
	switch why {
	case "":
		s.forgetWait(x.ID)
		return s.noteRun(ctx, x, entry, run)
	case OwnerLost, NotAllowed, Changed:
		if err := s.unclaim(ctx, x, next, entry); err != nil {
			return err
		}
		return s.end(ctx, x, now, why)
	case NoRoom:
		s.mu.Lock()
		s.waits[x.ID] = x.next
		s.mu.Unlock()
		return s.unclaim(ctx, x, next, entry)
	case Failed:
		s.cfg.Logger.Error("starting a schedule", "schedule", x.ID, "err", err)
	}
	s.forgetWait(x.ID)
	return s.skipped(ctx, x, now, entry, why)
}

// claim plans the time after this one and notes the attempt, unless x is not
// any more what the tick read. It returns the note's number, or 0. One that
// runs once has no next time: it is over from here on, whatever happens (T216).
func (s *Service) claim(ctx context.Context, x Schedule, next string) (entry int64, err error) {
	err = s.write(ctx, func(tx *sql.Tx) error {
		q, args := `UPDATE run_schedules SET next_at = ? WHERE id = ? AND state = 'active' AND next_at = ? AND updated_at = ?`, []any{next, x.ID, x.next, x.updated}
		if x.Once != "" {
			q, args = `UPDATE run_schedules SET next_at = NULL, state = 'paused', reason = ? WHERE id = ? AND state = 'active' AND next_at = ? AND updated_at = ?`, []any{Done, x.ID, x.next, x.updated}
		}
		res, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			return fmt.Errorf("planning the next run: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		entry, err = s.note(ctx, tx, x, x.Next)
		return err
	})
	return entry, err
}

// note begins the history's line of a run that is about to start.
func (s *Service) note(ctx context.Context, tx *sql.Tx, x Schedule, at time.Time) (int64, error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO run_schedule_log (schedule_id, at, result) VALUES (?, ?, 'running')`, x.ID, at.UTC().Format(timeFormat))
	if err != nil {
		return 0, fmt.Errorf("recording a schedule's run: %w", err)
	}
	return res.LastInsertId()
}

// unclaim takes a claim back: nothing was started.
func (s *Service) unclaim(ctx context.Context, x Schedule, next string, entry int64) error {
	return s.write(context.WithoutCancel(ctx), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM run_schedule_log WHERE id = ?`, entry); err != nil {
			return fmt.Errorf("recording a schedule's run: %w", err)
		}
		q, args := `UPDATE run_schedules SET next_at = ? WHERE id = ? AND state = 'active' AND next_at = ? AND updated_at = ?`, []any{x.next, x.ID, next, x.updated}
		if x.Once != "" {
			q, args = `UPDATE run_schedules SET next_at = ?, state = 'active', reason = '' WHERE id = ? AND state = 'paused' AND reason = ? AND updated_at = ?`, []any{x.next, x.ID, Done, x.updated}
		}
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return fmt.Errorf("planning the next run: %w", err)
		}
		return nil
	})
}

// ready asks everything that lets x run now: its owner's account and right, and
// the admin's yes for each host (T207). It answers why not, or "".
func (s *Service) ready(ctx context.Context, x Schedule, hosts []Host) string {
	// What cannot be read now is no lost right: this time is left out, and a run
	// under way ends all the same.
	for _, err := range []error{s.cfg.Users.Unattended(ctx, x.OwnerID), s.mayRun(ctx, x.OwnerID, x.WorkspaceID)} {
		if why := lost(err); why != "" {
			return why
		}
	}
	for _, h := range hosts {
		// Per host, for a folder member; run_fleet and connect are asked again by
		// the run engine.
		err := rbac.CheckHost(ctx, s.cfg.Authz, x.OwnerID, rbac.PermRunFleet, x.WorkspaceID, h.ID)
		if errors.Is(err, rbac.ErrNotVisible) {
			return Changed
		}
		if why := lost(err); why != "" {
			return why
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

func lost(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, auth.ErrInactive), errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return OwnerLost
	}
	return Failed
}

// launch starts one run of x. why says why there is none.
func (s *Service) launch(ctx context.Context, x Schedule, byHand bool) (run, why string, err error) {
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
		f.Hosts = append(f.Hosts, fleet.Target{HostID: h.ID, HostName: h.Name, EndpointID: h.EndpointID, Address: h.Address, Port: h.Port, Way: h.way})
	}
	c := fleet.Caller{UserID: x.OwnerID, Username: x.OwnerName, SessionKey: "schedule:" + x.ID, ScheduleID: x.ID, ByHand: byHand,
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
	// Nobody's session starts it: it uses what its owner has open anywhere.
	run, err = s.cfg.Runs.StartFrozen(credential.WithAnyOpenKey(ctx), c, x.WorkspaceID, f)
	switch {
	case err == nil:
		return run, "", nil
	case errors.Is(err, fleet.ErrRunning):
		return "", NoRoom, err
	case errors.Is(err, fleet.ErrRateLimited):
		return "", rateLimited, err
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

// rateLimited: the user started too many runs by hand this hour.
const rateLimited = "rate_limit"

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
		case x.Destructive && !cf.Destructive:
			return "", fleet.ErrConfirmDestruct
		}
		var entry int64
		if err := s.write(ctx, func(tx *sql.Tx) (err error) { entry, err = s.note(ctx, tx, x, s.cfg.Now()); return err }); err != nil {
			return "", err
		}
		run, why, err := s.launch(ctx, x, true)
		if why != "" {
			if _, derr := s.cfg.DB.ExecContext(context.WithoutCancel(ctx), `DELETE FROM run_schedule_log WHERE id = ?`, entry); derr != nil {
				s.cfg.Logger.Error("recording a scheduled run", "schedule", x.ID, "err", derr)
			}
		}
		switch why {
		case "":
		case rateLimited:
			return "", fleet.ErrRateLimited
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
		// It runs: what goes wrong from here on must not look as if it did not.
		if err := s.noteRun(ctx, x, entry, run); err != nil {
			s.cfg.Logger.Error("recording a scheduled run", "schedule", x.ID, "err", err)
		}
		return run, nil
	}()
	if err != nil {
		return "", s.refused(ctx, ev, err)
	}
	ev.Details["run"] = run
	if err := s.cfg.Audit.Append(context.WithoutCancel(ctx), ev); err != nil {
		s.cfg.Logger.Error("writing audit event", "action", ev.Action, "err", err) // the run has its own
	}
	return run, nil
}

// noteRun names the run in the history's line. A short one may be over and
// noted already (Ended).
func (s *Service) noteRun(ctx context.Context, x Schedule, entry int64, run string) error {
	ctx = context.WithoutCancel(ctx)
	return s.write(ctx, func(tx *sql.Tx) error {
		// One that missed its only time and is run by hand has run.
		if _, err := tx.ExecContext(ctx, `UPDATE run_schedules SET last_run_id = ?1, reason = CASE WHEN once <> '' AND state = 'paused' AND reason <> '' THEN ?3 ELSE reason END WHERE id = ?2`, run, x.ID, Done); err != nil {
			return fmt.Errorf("recording a schedule's run: %w", err)
		}
		var over int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM run_schedule_log WHERE schedule_id = ? AND run_id = ?`, x.ID, run).Scan(&over); err != nil {
			return fmt.Errorf("recording a schedule's run: %w", err)
		}
		q, args := `UPDATE run_schedule_log SET run_id = ? WHERE id = ?`, []any{run, entry}
		if over > 0 {
			q, args = `DELETE FROM run_schedule_log WHERE id = ?`, []any{entry}
		}
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return fmt.Errorf("recording a schedule's run: %w", err)
		}
		return s.trim(ctx, tx, x.ID)
	})
}

func (s *Service) trim(ctx context.Context, tx *sql.Tx, scheduleID string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM run_schedule_log WHERE schedule_id = ?1 AND id NOT IN
		(SELECT id FROM run_schedule_log WHERE schedule_id = ?1 ORDER BY id DESC LIMIT ?2)`, scheduleID, maxLog); err != nil {
		return fmt.Errorf("trimming a schedule's history: %w", err)
	}
	return nil
}

// following is the next time after now, a quarter of an hour after this one at
// least: when the clock changes, two runs can come together.
func following(x Schedule, now time.Time) (string, error) {
	loc, err := time.LoadLocation(x.Zone)
	if err != nil {
		return "", fmt.Errorf("reading the time zone: %w", err)
	}
	c, err := cron.ParseSchedule(x.Cron)
	if err != nil {
		return "", fmt.Errorf("reading the time: %w", err)
	}
	from := now
	if t := x.Next.Add(MinGap - time.Second); t.After(from) {
		from = t
	}
	runs := c.Next(from, loc, 1)
	if len(runs) == 0 {
		return "", ErrTime
	}
	return runs[0].At.UTC().Format(timeFormat), nil
}

// skipped notes a claimed time that was left out, visibly.
func (s *Service) skipped(ctx context.Context, x Schedule, now time.Time, entry int64, why string) error {
	ctx = context.WithoutCancel(ctx)
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE run_schedule_log SET result = ? WHERE id = ?`, why, entry); err != nil {
			return fmt.Errorf("recording a skipped run: %w", err)
		}
		if x.Once != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE run_schedules SET reason = ? WHERE id = ? AND state = 'paused' AND reason = ? AND updated_at = ?`, why, x.ID, Done, x.updated); err != nil {
				return fmt.Errorf("recording a skipped run: %w", err)
			}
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
	NoTime: "its time does not come any more", Changed: "its hosts, their addresses, keys or logins, or its runbook changed; its owner must confirm it again", Missed: "Lumarack was closed, locked or sealed at that time",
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
	if err := s.recoverOnce(ctx); err != nil {
		return err
	}
	if _, err := s.cfg.DB.ExecContext(ctx, `UPDATE run_schedule_log SET result = 'cancelled' WHERE result = 'running'
		AND run_id NOT IN (SELECT id FROM fleet_runs WHERE status = 'running')`); err != nil {
		return fmt.Errorf("repairing the schedules' history: %w", err)
	}
	return nil
}

// recoverOnce finds those whose only time was taken when the program ended, before
// anything started: they did not run, and must not say that they did (T216).
func (s *Service) recoverOnce(ctx context.Context) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+columns+` FROM run_schedules s LEFT JOIN users u ON u.id = s.owner_id
			WHERE s.once <> '' AND s.state = 'paused' AND s.reason = ? AND EXISTS (SELECT 1 FROM run_schedule_log l WHERE l.result = 'running' AND l.run_id = ''
			AND l.id = (SELECT max(id) FROM run_schedule_log WHERE schedule_id = s.id)
			-- A run that began right before the end has its own row, only its name was not noted yet.
			AND NOT EXISTS (SELECT 1 FROM fleet_runs r WHERE r.schedule_id = s.id AND substr(r.started_at, 1, 19) >= substr(l.at, 1, 19)))`, Done)
		if err != nil {
			return fmt.Errorf("repairing schedules: %w", err)
		}
		var cut []Schedule
		for rows.Next() {
			x, err := scan(rows)
			if err != nil {
				_ = rows.Close()
				return fmt.Errorf("repairing schedules: %w", err)
			}
			cut = append(cut, x)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return fmt.Errorf("repairing schedules: %w", err)
		}
		for _, x := range cut {
			if _, err := tx.ExecContext(ctx, `UPDATE run_schedules SET reason = ? WHERE id = ?`, Failed, x.ID); err != nil {
				return fmt.Errorf("repairing schedules: %w", err)
			}
			ev := s.event(ActionSkip, "", x.WorkspaceID, x.ID)
			ev.Result = "failure"
			ev.Details["name"], ev.Details["owner"], ev.Details["reason"], ev.Details["once"] = x.Name, x.OwnerID, Failed, x.Once
			if err := s.cfg.Audit.AppendTx(ctx, tx, ev); err != nil {
				return err
			}
			if err := s.tell(ctx, tx, x, s.cfg.Now(), "did not run, because "+words[Failed]); err != nil {
				return err
			}
		}
		return nil
	})
}

// Restored stops every schedule of a database that came from a backup: the
// one it was made from may still run them (T207). Their owners resume them.
func Restored(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `UPDATE run_schedules SET state = 'stopped', reason = ?, next_at = NULL WHERE state = 'active'`, IsRestored); err != nil {
		return fmt.Errorf("stopping the schedules: %w", err)
	}
	return nil
}
