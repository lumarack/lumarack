package discovery

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// Audit actions of schedules (T9.8 Decisions 1 and 6). Runs write the
// ordinary discovery.scan and discovery.scan.end with trigger schedule.
const (
	ActionScheduleCreate = "discovery.schedule.create"
	ActionScheduleUpdate = "discovery.schedule.update"
	ActionSchedulePause  = "discovery.schedule.pause"
	ActionScheduleResume = "discovery.schedule.resume"
	ActionScheduleDelete = "discovery.schedule.delete"
	ActionScheduleSkip   = "discovery.schedule.skip"
)

// Schedule frequencies.
const (
	FrequencyDaily  = "daily"
	FrequencyWeekly = "weekly"
)

// Pause reasons.
const (
	PausedByAdmin  = "admin"
	CreatorRevoked = "creator_revoked"
)

// Skip reasons a schedule records and audits.
const (
	SkipOutsideRanges = "outside_ranges"
	SkipBusy          = "busy"
	SkipMissed        = "missed"
	SkipLimit         = "limit"
)

// Schedule errors.
var (
	ErrInvalidSchedule  = errors.New("a schedule runs daily, or weekly on a weekday, at a UTC time HH:MM")
	ErrTooManySchedules = errors.New("the workspace already has the maximum number of schedules")
	ErrScheduleState    = errors.New("the schedule is already in that state")
)

// Bounds and timing of schedules (T9.8 Decision 3).
const (
	MaxSchedules = 4
	// scheduleTick is how often the scheduler looks for due schedules.
	scheduleTick = 30 * time.Second
	// maxJitter moves each run time up to five minutes either way.
	maxJitter = 5 * time.Minute
	// minGap is the least time between two runs of one schedule.
	minGap = time.Hour
	// lead keeps a new run time at least a minute ahead, so a saved
	// schedule is never due, or missed, at once.
	lead = time.Minute
	// lateGrace: a run more late than this that was not waiting on a busy
	// slot was missed (server down, desktop closed or locked) and is
	// skipped, never caught up.
	lateGrace = 2 * time.Minute
	// busyWait is how long a due run waits for the workspace's slot.
	busyWait = 30 * time.Minute
	// scheduledPerDay bounds a workspace's scheduled runs a day.
	scheduledPerDay = 24
	scheduledWindow = 24 * time.Hour
	// skipWindow: a skip is audited once per schedule and reason a day;
	// shorter than a day less twice the jitter, so each daily skip is.
	skipWindow = 23 * time.Hour
	// maxDue bounds the schedules one tick handles.
	maxDue = 256
)

// ScheduleInput is what an admin sets: one canonical CIDR inside an
// allowed range, daily or weekly (Weekday 0 is Sunday), at Time "HH:MM"
// UTC.
type ScheduleInput struct {
	CIDR, Frequency string
	Weekday         int
	Time            string
}

// Schedule is a scheduled scan of a workspace. CreatedBy is the admin it
// acts for: the last admin to create, change or resume it. Blocked is set
// when its CIDR is no longer inside an allowed range (read at each list).
type Schedule struct {
	ID, WorkspaceID, CIDR, Frequency string
	Weekday, Minute                  int
	Paused                           bool
	PauseReason, CreatedBy           string
	CreatedAt, UpdatedAt             time.Time
	NextRunAt, LastRunAt             time.Time
	LastRunID, LastSkip              string
	LastSkipAt                       time.Time
	Blocked                          bool
	// next is next_run_at as stored, so the scheduler's writes apply only
	// to the state it read.
	next string
}

// Time is the schedule's UTC time of day, "HH:MM".
func (sc Schedule) Time() string { return fmt.Sprintf("%02d:%02d", sc.Minute/60, sc.Minute%60) }

// parseInput checks in and returns the canonical CIDR, the frequency, the
// weekday (0 for daily) and the minute of the day.
func parseInput(in ScheduleInput) (string, string, int, int, error) {
	p, err := ParseCIDR(in.CIDR)
	if err != nil {
		return "", "", 0, 0, err
	}
	wd := in.Weekday
	switch in.Frequency {
	case FrequencyDaily:
		wd = 0
	case FrequencyWeekly:
		if wd < 0 || wd > 6 {
			return "", "", 0, 0, ErrInvalidSchedule
		}
	default:
		return "", "", 0, 0, ErrInvalidSchedule
	}
	t := in.Time
	digit := func(i int) int {
		if t[i] < '0' || t[i] > '9' {
			return -100
		}
		return int(t[i] - '0')
	}
	if len(t) != 5 || t[2] != ':' {
		return "", "", 0, 0, ErrInvalidSchedule
	}
	h, m := digit(0)*10+digit(1), digit(3)*10+digit(4)
	if h < 0 || h > 23 || m < 0 || m > 59 {
		return "", "", 0, 0, ErrInvalidSchedule
	}
	return p.String(), in.Frequency, wd, h*60 + m, nil
}

// jitter returns a random offset in [-maxJitter, maxJitter], to the
// second, so that workspaces do not all start at once.
func jitter() time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(2*maxJitter/time.Second)+1))
	if err != nil {
		return 0
	}
	return time.Duration(n.Int64())*time.Second - maxJitter
}

// nextRun is the schedule's first run time, jitter included, at least
// lead after now and minGap after last (zero: never ran).
func nextRun(frequency string, weekday, minute int, now, last time.Time, j time.Duration) time.Time {
	now = now.UTC()
	t := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Add(time.Duration(minute) * time.Minute)
	step := 24 * time.Hour
	if frequency == FrequencyWeekly {
		t = t.AddDate(0, 0, (weekday-int(t.Weekday())+7)%7)
		step = 7 * 24 * time.Hour
	}
	for !t.Add(j).After(now.Add(lead)) || !last.IsZero() && t.Add(j).Before(last.Add(minGap)) {
		t = t.Add(step) // UTC has no daylight saving time
	}
	return t.Add(j)
}

func (s *Service) next(frequency string, weekday, minute int, now, last time.Time) time.Time {
	return nextRun(frequency, weekday, minute, now, last, s.cfg.Jitter())
}

const scheduleColumns = `id, workspace_id, cidr, frequency, weekday, minute, paused, pause_reason, created_by,
	created_at, updated_at, next_run_at, last_run_at, last_run_id, last_skip, last_skip_at`

func scanSchedule(sc interface{ Scan(...any) error }) (Schedule, error) {
	var r Schedule
	var created, updated, next, last, skipAt sql.NullString
	err := sc.Scan(&r.ID, &r.WorkspaceID, &r.CIDR, &r.Frequency, &r.Weekday, &r.Minute, &r.Paused, &r.PauseReason,
		&r.CreatedBy, &created, &updated, &next, &last, &r.LastRunID, &r.LastSkip, &skipAt)
	r.CreatedAt, r.UpdatedAt, r.NextRunAt = parseStamp(created), parseStamp(updated), parseStamp(next)
	r.LastRunAt, r.LastSkipAt, r.next = parseStamp(last), parseStamp(skipAt), next.String
	return r, err
}

// Schedules lists the workspace's schedules for a user with edit, each
// marked blocked when its CIDR is no longer inside an allowed range.
func (s *Service) Schedules(ctx context.Context, actorID, workspaceID string) ([]Schedule, error) {
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermEdit, workspaceID); err != nil {
		return nil, err
	}
	ranges, err := s.ranges(ctx, workspaceID)
	if err != nil {
		return nil, err
	}
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT `+scheduleColumns+` FROM discovery_schedules
		WHERE workspace_id = ? ORDER BY created_at, id`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("listing schedules: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Schedule{}
	for rows.Next() {
		sc, err := scanSchedule(rows)
		if err != nil {
			return nil, fmt.Errorf("listing schedules: %w", err)
		}
		sc.Blocked = scheduleBlocked(sc.CIDR, ranges)
		out = append(out, sc)
	}
	return out, rows.Err()
}

// schedule reads one schedule of the workspace (T12).
func (s *Service) schedule(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, workspaceID, scheduleID string) (Schedule, error) {
	if !validID(scheduleID) {
		return Schedule{}, ErrNotFound
	}
	sc, err := scanSchedule(q.QueryRowContext(ctx, `SELECT `+scheduleColumns+` FROM discovery_schedules
		WHERE id = ? AND workspace_id = ?`, scheduleID, workspaceID))
	if errors.Is(err, sql.ErrNoRows) {
		return Schedule{}, ErrNotFound
	}
	if err != nil {
		return Schedule{}, fmt.Errorf("reading schedule: %w", err)
	}
	return sc, nil
}

func scheduleBlocked(cidr string, ranges []Range) bool {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return true
	}
	allowed := make([]netip.Prefix, 0, len(ranges))
	for _, r := range ranges {
		allowed = append(allowed, r.CIDR)
	}
	return !inside(p, allowed)
}

// scheduleEvent returns the failure event of a schedule action, with the
// input's checked fields.
func scheduleEvent(action, actorID, workspaceID, scheduleID string) audit.Event {
	ev := event(action, actorID, workspaceID, "discovery_schedule:")
	if validID(scheduleID) {
		ev.Target += scheduleID
	}
	return ev
}

func detailInput(ev audit.Event, cidr, frequency string, weekday, minute int) {
	ev.Details["cidr"], ev.Details["frequency"] = cidr, frequency
	ev.Details["weekday"], ev.Details["time"] = weekday, Schedule{Minute: minute}.Time()
}

// checkInput parses in and checks its CIDR against the workspace's
// allowed ranges as a scan would (T9.8 Decision 2). It returns the
// refusal reason with the error.
func (s *Service) checkInput(ctx context.Context, workspaceID string, in ScheduleInput, ev audit.Event) (
	string, string, int, int, string, error) {
	cidr, freq, wd, minute, err := parseInput(in)
	if err != nil {
		return "", "", 0, 0, "invalid", err
	}
	detailInput(ev, cidr, freq, wd, minute)
	if _, reason, err := s.plan(ctx, workspaceID, cidr); err != nil {
		return "", "", 0, 0, reason, err
	}
	return cidr, freq, wd, minute, "", nil
}

// CreateSchedule saves a schedule acting for actorID. Only a workspace
// admin (manage_workspace) may; every attempt is audited as
// discovery.schedule.create (T9.8 Decision 1).
func (s *Service) CreateSchedule(ctx context.Context, actorID, workspaceID string, in ScheduleInput) (Schedule, error) {
	sc := Schedule{ID: id.New(), WorkspaceID: workspaceID}
	ev := scheduleEvent(ActionScheduleCreate, actorID, workspaceID, sc.ID)
	if reason, err := s.authorize(ctx, actorID, workspaceID, rbac.PermManageWorkspace, &ev); err != nil {
		return Schedule{}, s.refused(ctx, ev, reason, err)
	}
	cidr, freq, wd, minute, reason, err := s.checkInput(ctx, workspaceID, in, ev)
	if reason == "error" {
		return Schedule{}, s.record(ctx, ev, reason, err)
	}
	if err != nil {
		return Schedule{}, s.refused(ctx, ev, reason, err)
	}
	now := s.cfg.Now().UTC()
	// A new schedule keeps the hour's gap after the workspace's last
	// scheduled run of the CIDR, so deleting and re-creating one does not
	// run it again at once.
	var lastRun sql.NullString
	if err := s.cfg.DB.QueryRowContext(ctx, `SELECT max(started_at) FROM discovery_runs WHERE workspace_id = ?
		AND trigger = 'schedule' AND cidr = ?`, workspaceID, cidr).Scan(&lastRun); err != nil {
		return Schedule{}, s.record(ctx, ev, "error", fmt.Errorf("reading the last scheduled run: %w", err))
	}
	sc.CIDR, sc.Frequency, sc.Weekday, sc.Minute, sc.CreatedBy = cidr, freq, wd, minute, actorID
	sc.CreatedAt, sc.UpdatedAt, sc.NextRunAt = now, now, s.next(freq, wd, minute, now, parseStamp(lastRun))
	err = s.rangeTx(ctx, func(tx *sql.Tx) (string, error) {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM discovery_schedules WHERE workspace_id = ?`,
			workspaceID).Scan(&n); err != nil {
			return "error", fmt.Errorf("counting schedules: %w", err)
		}
		if n >= MaxSchedules {
			return "too_many", ErrTooManySchedules
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_schedules (id, workspace_id, cidr, frequency, weekday,
			minute, created_by, created_at, updated_at, next_run_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, sc.ID,
			workspaceID, cidr, freq, wd, minute, actorID, stamp(now), stamp(now), stamp(sc.NextRunAt)); err != nil {
			return "error", fmt.Errorf("adding schedule: %w", err)
		}
		return "", nil
	}, ev)
	if err != nil {
		return Schedule{}, err
	}
	return sc, nil
}

// UpdateSchedule changes a schedule's CIDR and timing. The admin who
// changes it becomes the one it acts for. A new CIDR drops the baseline,
// so the next run marks nothing. A paused schedule stays paused. Audited
// as discovery.schedule.update.
func (s *Service) UpdateSchedule(ctx context.Context, actorID, workspaceID, scheduleID string, in ScheduleInput) (
	Schedule, error) {
	ev := scheduleEvent(ActionScheduleUpdate, actorID, workspaceID, scheduleID)
	if reason, err := s.authorize(ctx, actorID, workspaceID, rbac.PermManageWorkspace, &ev); err != nil {
		return Schedule{}, s.refused(ctx, ev, reason, err)
	}
	cidr, freq, wd, minute, reason, err := s.checkInput(ctx, workspaceID, in, ev)
	if reason == "error" {
		return Schedule{}, s.record(ctx, ev, reason, err)
	}
	if err != nil {
		return Schedule{}, s.refused(ctx, ev, reason, err)
	}
	var out Schedule
	err = s.rangeTx(ctx, func(tx *sql.Tx) (string, error) {
		sc, err := s.schedule(ctx, tx, workspaceID, scheduleID)
		if err != nil {
			return reasonOf(err), err
		}
		if sc.CreatedBy != actorID {
			ev.Details["previous_creator"] = sc.CreatedBy
		}
		now := s.cfg.Now().UTC()
		var next any
		if !sc.Paused {
			sc.NextRunAt = s.next(freq, wd, minute, now, sc.LastRunAt)
			next = stamp(sc.NextRunAt)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE discovery_schedules SET cidr = ?, frequency = ?, weekday = ?,
			minute = ?, created_by = ?, updated_at = ?, next_run_at = ?,
			baseline = CASE WHEN cidr = ? THEN baseline ELSE NULL END WHERE id = ? AND workspace_id = ?`,
			cidr, freq, wd, minute, actorID, stamp(now), next, cidr, scheduleID, workspaceID); err != nil {
			return "error", fmt.Errorf("updating schedule: %w", err)
		}
		sc.CIDR, sc.Frequency, sc.Weekday, sc.Minute, sc.CreatedBy, sc.UpdatedAt = cidr, freq, wd, minute, actorID, now
		out = sc
		return "", nil
	}, ev)
	if err != nil {
		return Schedule{}, err
	}
	s.clearWait(scheduleID)
	return out, nil
}

// PauseSchedule pauses a schedule; it runs again only once an admin
// resumes it. Audited as discovery.schedule.pause with reason admin.
func (s *Service) PauseSchedule(ctx context.Context, actorID, workspaceID, scheduleID string) error {
	ev := scheduleEvent(ActionSchedulePause, actorID, workspaceID, scheduleID)
	if reason, err := s.authorize(ctx, actorID, workspaceID, rbac.PermManageWorkspace, &ev); err != nil {
		return s.refused(ctx, ev, reason, err)
	}
	err := s.rangeTx(ctx, func(tx *sql.Tx) (string, error) {
		sc, err := s.schedule(ctx, tx, workspaceID, scheduleID)
		if err != nil {
			return reasonOf(err), err
		}
		if sc.Paused {
			return "paused", ErrScheduleState
		}
		ev.Details["pause_reason"], ev.Details["cidr"] = PausedByAdmin, sc.CIDR
		if _, err := tx.ExecContext(ctx, `UPDATE discovery_schedules SET paused = 1, pause_reason = ?,
			next_run_at = NULL, updated_at = ? WHERE id = ? AND workspace_id = ?`, PausedByAdmin,
			stamp(s.cfg.Now()), scheduleID, workspaceID); err != nil {
			return "error", fmt.Errorf("pausing schedule: %w", err)
		}
		return "", nil
	}, ev)
	if err == nil {
		s.clearWait(scheduleID)
	}
	return err
}

// ResumeSchedule resumes a paused schedule after checking its range
// again. The resuming admin becomes the one it acts for (T9.8 Decision
// 1). Audited as discovery.schedule.resume.
func (s *Service) ResumeSchedule(ctx context.Context, actorID, workspaceID, scheduleID string) (Schedule, error) {
	ev := scheduleEvent(ActionScheduleResume, actorID, workspaceID, scheduleID)
	if reason, err := s.authorize(ctx, actorID, workspaceID, rbac.PermManageWorkspace, &ev); err != nil {
		return Schedule{}, s.refused(ctx, ev, reason, err)
	}
	var out Schedule
	err := s.rangeTx(ctx, func(tx *sql.Tx) (string, error) {
		sc, err := s.schedule(ctx, tx, workspaceID, scheduleID)
		if err != nil {
			return reasonOf(err), err
		}
		ev.Details["cidr"] = sc.CIDR
		if !sc.Paused {
			return "active", ErrScheduleState
		}
		if _, reason, err := s.plan(ctx, workspaceID, sc.CIDR); err != nil {
			return reason, err
		}
		if sc.CreatedBy != actorID {
			ev.Details["previous_creator"] = sc.CreatedBy
		}
		now := s.cfg.Now().UTC()
		sc.NextRunAt = s.next(sc.Frequency, sc.Weekday, sc.Minute, now, sc.LastRunAt)
		if _, err := tx.ExecContext(ctx, `UPDATE discovery_schedules SET paused = 0, pause_reason = '',
			created_by = ?, updated_at = ?, next_run_at = ? WHERE id = ? AND workspace_id = ?`, actorID, stamp(now),
			stamp(sc.NextRunAt), scheduleID, workspaceID); err != nil {
			return "error", fmt.Errorf("resuming schedule: %w", err)
		}
		sc.Paused, sc.PauseReason, sc.CreatedBy, sc.UpdatedAt = false, "", actorID, now
		out = sc
		return "", nil
	}, ev)
	if err != nil {
		return Schedule{}, err
	}
	s.clearWait(scheduleID)
	return out, nil
}

// DeleteSchedule deletes a schedule; a run in flight goes on. Audited as
// discovery.schedule.delete.
func (s *Service) DeleteSchedule(ctx context.Context, actorID, workspaceID, scheduleID string) error {
	ev := scheduleEvent(ActionScheduleDelete, actorID, workspaceID, scheduleID)
	if reason, err := s.authorize(ctx, actorID, workspaceID, rbac.PermManageWorkspace, &ev); err != nil {
		return s.refused(ctx, ev, reason, err)
	}
	if !validID(scheduleID) {
		return s.refused(ctx, ev, "not_found", ErrNotFound)
	}
	err := s.rangeTx(ctx, func(tx *sql.Tx) (string, error) {
		var cidr string
		err := tx.QueryRowContext(ctx, `DELETE FROM discovery_schedules WHERE id = ? AND workspace_id = ?
			RETURNING cidr`, scheduleID, workspaceID).Scan(&cidr)
		if errors.Is(err, sql.ErrNoRows) {
			return "not_found", ErrNotFound
		}
		if err != nil {
			return "error", fmt.Errorf("deleting schedule: %w", err)
		}
		ev.Details["cidr"] = cidr
		return "", nil
	}, ev)
	if err == nil {
		s.clearWait(scheduleID)
	}
	return err
}

func reasonOf(err error) string {
	if errors.Is(err, ErrNotFound) {
		return "not_found"
	}
	return "error"
}

func (s *Service) clearWait(scheduleID string) {
	s.mu.Lock()
	delete(s.waits, scheduleID)
	s.mu.Unlock()
}

// StartSchedules starts the scheduler loop (T9.8). The shells call it
// once; Close stops it. ready, when set, gates every tick: the desktop
// runs schedules only while unlocked (Decision 7).
func (s *Service) StartSchedules() {
	s.mu.Lock()
	started := s.scheduling || s.closed
	s.scheduling = true
	s.mu.Unlock()
	if started {
		return
	}
	s.tasks.Go(func() {
		t := time.NewTicker(scheduleTick)
		defer t.Stop()
		for {
			s.tick(s.base)
			select {
			case <-s.base.Done():
				return
			case <-t.C:
			}
		}
	})
}

// tick handles the due schedules of every workspace, oldest first. The
// sweep reads across workspaces, like the retention sweep; every write
// after it names the schedule's workspace.
func (s *Service) tick(ctx context.Context) {
	if s.cfg.Ready != nil && !s.cfg.Ready(ctx) {
		// A scheduled run in flight stops too when the desktop locks.
		s.mu.Lock()
		for _, lr := range s.live {
			if lr.trigger == TriggerSchedule {
				lr.cancel()
			}
		}
		s.mu.Unlock()
		return
	}
	now := s.cfg.Now().UTC()
	s.mu.Lock()
	for k, at := range s.skips {
		if now.Sub(at) >= skipWindow {
			delete(s.skips, k)
		}
	}
	s.mu.Unlock()
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT `+scheduleColumns+` FROM discovery_schedules
		WHERE paused = 0 AND next_run_at IS NOT NULL AND next_run_at <= ? ORDER BY next_run_at, id LIMIT ?`,
		stamp(now), maxDue)
	if err != nil {
		if ctx.Err() == nil {
			s.cfg.Logger.Error("reading due discovery schedules", "err", err)
		}
		return
	}
	var due []Schedule
	for rows.Next() {
		sc, err := scanSchedule(rows)
		if err != nil {
			s.cfg.Logger.Error("reading due discovery schedules", "err", err)
			continue
		}
		due = append(due, sc)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		s.cfg.Logger.Error("reading due discovery schedules", "err", err)
	}
	for _, sc := range due {
		if ctx.Err() != nil {
			return
		}
		if err := s.due(ctx, sc, now); err != nil {
			s.cfg.Logger.Error("running discovery schedule", "schedule", sc.ID, "err", err)
		}
	}
}

// due runs, skips, waits on or pauses one due schedule (T9.8 Decisions 1
// to 4).
func (s *Service) due(ctx context.Context, sc Schedule, now time.Time) error {
	late := now.Sub(sc.NextRunAt)
	s.mu.Lock()
	waiting := s.waits[sc.ID] == sc.next
	s.mu.Unlock()
	switch {
	case late > busyWait && waiting:
		return s.skip(ctx, sc, now, SkipBusy)
	case late > lateGrace && !waiting:
		// Not caught up: the server was down or the desktop locked.
		return s.skip(ctx, sc, now, SkipMissed)
	}
	switch err := s.cfg.Authz.Authorize(ctx, sc.CreatedBy, rbac.PermManageWorkspace, sc.WorkspaceID); {
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return s.revoke(ctx, sc, now)
	case err != nil:
		return s.skip(ctx, sc, now, "error")
	}
	baseline, err := s.baseline(ctx, sc)
	if err != nil {
		return s.skip(ctx, sc, now, "error")
	}
	runID, reason, err := s.startUnattended(ctx, sc, baseline)
	switch reason {
	case "":
		_ = runID // the run claimed itself in its first transaction
		s.clearWait(sc.ID)
		return nil
	case "busy", "instance_busy":
		s.mu.Lock()
		s.waits[sc.ID] = sc.next
		s.mu.Unlock()
		return nil
	case "closing", "stale":
		return nil
	case "out_of_range", "no_ranges":
		return s.skip(ctx, sc, now, SkipOutsideRanges)
	case "error":
		if serr := s.skip(ctx, sc, now, "error"); serr != nil {
			return serr
		}
		return err
	}
	return s.skip(ctx, sc, now, reason) // limit, too_large, no_addresses
}

// baseline reads the schedule's baseline; nil means none.
func (s *Service) baseline(ctx context.Context, sc Schedule) (map[string]string, error) {
	var body sql.NullString
	if err := s.cfg.DB.QueryRowContext(ctx, `SELECT baseline FROM discovery_schedules WHERE id = ? AND workspace_id = ?
		AND cidr = ?`, sc.ID, sc.WorkspaceID, sc.CIDR).Scan(&body); err != nil {
		return nil, fmt.Errorf("reading baseline: %w", err)
	}
	if !body.Valid {
		return nil, nil
	}
	m := map[string]string{}
	if err := json.Unmarshal([]byte(body.String), &m); err != nil {
		return nil, fmt.Errorf("reading baseline: %w", err)
	}
	return m, nil
}

// skip moves the schedule to its next run time and records why this one
// was skipped, audited once per schedule and reason a day (Decision 6).
func (s *Service) skip(ctx context.Context, sc Schedule, now time.Time, reason string) error {
	s.clearWait(sc.ID)
	next := s.next(sc.Frequency, sc.Weekday, sc.Minute, now, sc.LastRunAt)
	ev := event(ActionScheduleSkip, "", sc.WorkspaceID, "discovery_schedule:"+sc.ID)
	ev.Details["cidr"], ev.Details["schedule_creator"], ev.Details["reason"] = sc.CIDR, sc.CreatedBy, reason
	key := sc.ID + "\x00" + reason
	s.mu.Lock()
	at, seen := s.skips[key]
	// skipWindow is under a day less the jitter, so a daily schedule's
	// skips are each audited; a skip is remembered only once audited.
	audited := !seen || now.Sub(at) >= skipWindow
	s.mu.Unlock()
	err := s.scheduleWrite(ctx, ev, audited, `UPDATE discovery_schedules SET next_run_at = ?, last_skip = ?,
		last_skip_at = ? WHERE id = ? AND workspace_id = ? AND next_run_at = ? AND paused = 0`,
		stamp(next), reason, stamp(now), sc.ID, sc.WorkspaceID, sc.next)
	if err == nil && audited {
		s.mu.Lock()
		s.skips[key] = now
		s.mu.Unlock()
	}
	return err
}

// revoke pauses a schedule whose creator is no longer a workspace admin,
// until an admin resumes it (Decision 1).
func (s *Service) revoke(ctx context.Context, sc Schedule, now time.Time) error {
	s.clearWait(sc.ID)
	ev := event(ActionSchedulePause, "", sc.WorkspaceID, "discovery_schedule:"+sc.ID)
	ev.Details["cidr"], ev.Details["schedule_creator"], ev.Details["pause_reason"] = sc.CIDR, sc.CreatedBy,
		CreatorRevoked
	return s.scheduleWrite(ctx, ev, true, `UPDATE discovery_schedules SET paused = 1, pause_reason = ?,
		next_run_at = NULL, updated_at = ? WHERE id = ? AND workspace_id = ? AND next_run_at = ? AND paused = 0`,
		CreatorRevoked, stamp(now), sc.ID, sc.WorkspaceID, sc.next)
}

// scheduleWrite runs one conditional update of a schedule and, when
// audited and the update applied, commits ev with it as a success.
func (s *Service) scheduleWrite(ctx context.Context, ev audit.Event, audited bool, query string, args ...any) error {
	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("updating schedule: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 || !audited {
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("committing: %w", err)
		}
		return nil
	}
	ev.Result = "success"
	if ev.Action == ActionScheduleSkip {
		ev.Result = "failure"
	}
	return s.commit(ctx, tx, ev)
}

// runMarks are the addresses of a scheduled run that are new, or whose
// fingerprint changed, since the schedule's baseline.
type runMarks struct {
	New     []string `json:"new,omitempty"`
	Changed []string `json:"changed,omitempty"`
}

// fingerprint is what "changed" compares (T9.8 Decision 5): the type,
// vendor, Redfish product, open ports, SSH banner and certificate
// fingerprint. Every part is bounded by MaxText.
func fingerprint(r Row) string {
	var b strings.Builder
	b.WriteString(r.Type + "|" + r.Vendor + "|")
	if r.Redfish != nil {
		b.WriteString(r.Redfish.Vendor + "/" + r.Redfish.Product)
	}
	b.WriteString("|")
	ports := slices.Clone(r.Ports)
	slices.Sort(ports)
	for _, p := range ports {
		b.WriteString(strconv.Itoa(p) + ",")
	}
	b.WriteString("|" + r.SSHBanner + "|")
	if r.TLS != nil {
		b.WriteString(r.TLS.Fingerprint)
	}
	return b.String()
}

func fingerprints(rows []Row) map[string]string {
	m := make(map[string]string, len(rows))
	for _, r := range rows {
		m[r.Address] = fingerprint(r)
	}
	return m
}

func diff(baseline map[string]string, rows []Row) runMarks {
	var m runMarks
	for _, r := range rows {
		old, ok := baseline[r.Address]
		switch {
		case !ok:
			m.New = append(m.New, r.Address)
		case old != fingerprint(r):
			m.Changed = append(m.Changed, r.Address)
		}
	}
	return m
}

// Unseen counts the marks of the workspace's scheduled runs that no one
// has opened yet, for the Discovery link's badge, for a user with edit.
func (s *Service) Unseen(ctx context.Context, actorID, workspaceID string) (int, error) {
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermEdit, workspaceID); err != nil {
		return 0, err
	}
	var n int
	if err := s.cfg.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(new_count + changed_count), 0) FROM discovery_runs
		WHERE workspace_id = ? AND seen = 0`, workspaceID).Scan(&n); err != nil {
		return 0, fmt.Errorf("counting unseen marks: %w", err)
	}
	return n, nil
}

// MarkSeen clears a run's badge once a user with edit opened it. It is a
// view state, not audited.
func (s *Service) MarkSeen(ctx context.Context, actorID, workspaceID, runID string) error {
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermEdit, workspaceID); err != nil {
		return err
	}
	if !validID(runID) {
		return ErrNotFound
	}
	res, err := s.cfg.DB.ExecContext(ctx, `UPDATE discovery_runs SET seen = 1 WHERE id = ? AND workspace_id = ?`,
		runID, workspaceID)
	if err != nil {
		return fmt.Errorf("marking run seen: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
