// Package schedule runs commands and runbooks at a set time (R0.17, T207,
// T208). A schedule repeats exactly what its owner confirmed in a preview, on
// hosts where an admin allows schedules, with the owner's rights, which are
// asked again before and during each run. It has no way to a sudo password.
package schedule

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/fleet"
	"github.com/lumarack/lumarack/internal/core/notify"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/servertools/cron"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/id"
)

// Audit actions.
const (
	ActionCreate = "schedule.create"
	ActionUpdate = "schedule.update"
	ActionPause  = "schedule.pause"
	ActionResume = "schedule.resume"
	ActionDelete = "schedule.delete"
	ActionSkip   = "schedule.skip"
	ActionAllow  = "schedule.allow_host"
)

// Bounds and times.
const (
	// MaxPerWorkspace and MaxPerUser bound the schedules.
	MaxPerWorkspace = 100
	MaxPerUser      = 25
	// MinGap is the least time between two runs of one schedule.
	MinGap = 15 * time.Minute
	// gapRuns is how many coming runs are looked at for it.
	gapRuns   = 200
	tickEvery = 15 * time.Second
	// late: a run more late than this was missed and is not made up.
	late = 3 * time.Minute
	// maxWait is how long a due run waits for a free place.
	maxWait      = 30 * time.Minute
	maxLog       = 100
	maxDue       = 100
	auditTimeout = 5 * time.Second
	timeFormat   = "2006-01-02T15:04:05Z"
	// onceFormat is the date and time of a schedule that runs once, in its
	// own zone, and maxAhead how far away that may be.
	onceFormat = "2006-01-02T15:04"
	maxAhead   = 2 * 366 * 24 * time.Hour
	envProd    = "prod"
)

// State is a schedule's.
type State string

// States. Paused is a person's choice, Stopped is Lumarack's.
const (
	Active  State = "active"
	Paused  State = "paused"
	Stopped State = "stopped"
)

// Reasons why a schedule was stopped or one of its times skipped.
const (
	OwnerLost  = "owner_lost"       // the owner was disabled or lost the right
	NotAllowed = "host_not_allowed" // an admin does not allow schedules on a host (any more)
	Changed    = "changed"          // hosts, addresses or the runbook are not those confirmed
	Missed     = "missed"           // Lumarack was closed or locked
	Sealed     = "sealed"
	StillRuns  = "still_running"
	NoRoom     = "no_room"
	Failed     = "error"
	NoTime     = "no_time"  // its time does not come any more
	IsRestored = "restored" // the database came from a backup
	Done       = "done"     // it was to run once, and its time was taken
)

// Errors.
var (
	ErrNotFound   = errors.New("schedule not found")
	ErrInvalid    = errors.New("the schedule is not valid")
	ErrTime       = errors.New("the time is not valid, or never comes")
	ErrPast       = errors.New("the time is over")
	ErrTooOften   = errors.New("a schedule runs at most every 15 minutes")
	ErrTooMany    = errors.New("the maximum number of schedules is reached")
	ErrNotAllowed = errors.New("an admin has not allowed schedules on every host")
	ErrProd       = errors.New("a host is in prod; type prod to confirm")
	ErrState      = errors.New("the schedule is already in that state")
	// ErrConfirmAgain: what the schedule ran changed; only a new preview
	// starts it again.
	ErrConfirmAgain = errors.New("what the schedule runs changed; preview and confirm it again")
	ErrRunning      = errors.New("the schedule's last run is not over yet")
)

// NotAllowedError names the hosts of an ErrNotAllowed.
type NotAllowedError struct{ Hosts []string }

func (e *NotAllowedError) Error() string { return ErrNotAllowed.Error() }

// Is makes it an ErrNotAllowed.
func (e *NotAllowedError) Is(target error) bool { return target == ErrNotAllowed }

// Authorizer is rbac's check.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// Users says whether something may run on behalf of a user who is not there.
type Users interface {
	Unattended(ctx context.Context, userID string) error
}

// Runs is the run engine.
type Runs interface {
	Freeze(ctx context.Context, c fleet.Caller, workspaceID, previewID string, cf fleet.Confirm) (fleet.Frozen, error)
	StartFrozen(ctx context.Context, c fleet.Caller, workspaceID string, f fleet.Frozen) (string, error)
}

// Vault keeps what a schedule runs.
type Vault interface {
	Status(ctx context.Context) (vault.Status, error)
	PutBoundSecretTx(ctx context.Context, tx *sql.Tx, binding, plaintext []byte) (string, error)
	BoundSecret(ctx context.Context, q vault.Querier, secretID string, binding []byte) ([]byte, error)
	DeleteSecretTx(ctx context.Context, tx *sql.Tx, secretID string) error
}

// Outbox takes messages for the workspace's channels.
type Outbox interface {
	EnqueueTx(ctx context.Context, tx *sql.Tx, ws string, item notify.Item, pair string, notBefore time.Time) error
}

// Config is what a Service needs.
type Config struct {
	DB     *sql.DB
	Audit  *audit.Log
	Authz  Authorizer
	Users  Users
	Runs   Runs
	Vault  Vault
	Outbox Outbox
	Logger *slog.Logger
	Now    func() time.Time
	// Ready, when set, gates every tick: the desktop runs schedules only while
	// it is unlocked.
	Ready func(context.Context) bool
}

// Service keeps schedules and starts them.
type Service struct {
	cfg Config

	mu      sync.Mutex
	started bool
	stop    context.CancelFunc
	wg      sync.WaitGroup
	// waits are the due runs that wait for a place, by schedule, with the time
	// they were due.
	waits map[string]string
}

// New returns a service; Start begins to run schedules.
func New(cfg Config) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	return &Service{cfg: cfg, waits: map[string]string{}}
}

// Schedule is one schedule. Command is set only for its owner and for
// workspace admins.
type Schedule struct {
	ID, WorkspaceID, OwnerID, OwnerName string
	Name, Kind                          string
	Command                             string
	Params                              map[string]string
	RunbookID, RunbookName              string
	Revision                            int
	Prod, Destructive                   bool
	Cron, Words, Zone                   string
	// Once is the date and time of one that runs a single time, in Zone; Cron
	// is empty then. After it the schedule is Paused with a Reason: Done, or
	// why it did not run.
	Once      string
	Notify    bool
	State     State
	Reason    string
	Next      time.Time
	Hosts     []Host
	LastRunID string
	Last      *Entry
	Mine      bool

	secret, manifest string
	concurrency      int
	timeout          time.Duration
	next, updated    string // as stored
}

// Host is a host a schedule runs on, as it was confirmed.
type Host struct {
	ID, Name, EndpointID, Address string
	Port                          int
	way                           string
}

// Entry is what became of one of the times.
type Entry struct {
	At time.Time
	// Result is "running", "ok", "failed", "cancelled" or a skip's reason.
	Result     string
	RunID      string
	Hosts, Bad int
}

func binding(ws, scheduleID string) []byte {
	return []byte("schedule-spec\x00" + ws + "\x00" + scheduleID)
}

type spec struct {
	Command string            `json:"command,omitempty"`
	Params  map[string]string `json:"params,omitempty"`
}

// Timing is when a schedule runs and whether a failure is told.
type Timing struct {
	Name, Cron, Zone string
	// Once is a date and time in Zone, such as 2026-12-30T04:00, instead of Cron.
	Once   string
	Notify bool
}

// once returns the moment of t.Once. A time that the change of the clock
// leaves out is refused, and of one that comes twice the first is meant.
func (t Timing) once(now time.Time, loc *time.Location) (time.Time, error) {
	at, err := time.ParseInLocation(onceFormat, t.Once, loc)
	if err != nil || at.Format(onceFormat) != t.Once {
		return time.Time{}, ErrTime
	}
	for _, back := range []time.Duration{time.Hour, 30 * time.Minute} {
		if first := at.Add(-back); first.Format(onceFormat) == t.Once {
			at = first
			break
		}
	}
	switch {
	case !at.After(now):
		return time.Time{}, ErrPast
	case at.Sub(now) > maxAhead:
		return time.Time{}, ErrTime
	}
	return at, nil
}

func onceWords(once string) string {
	day, at, _ := strings.Cut(once, "T")
	return "Once, on " + day + " at " + at
}

// check validates t and returns its next run after now.
func (t Timing) check(now time.Time) (cron.Schedule, *time.Location, time.Time, error) {
	none := time.Time{}
	if t.Name == "" || len(t.Name) > 128 || !utf8.ValidString(t.Name) || strings.TrimSpace(t.Name) != t.Name ||
		strings.ContainsFunc(t.Name, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) }) {
		return cron.Schedule{}, nil, none, ErrInvalid
	}
	if len(t.Cron) > 200 || t.Zone == "" || t.Zone == "Local" || len(t.Zone) > 64 {
		return cron.Schedule{}, nil, none, ErrTime
	}
	loc, err := time.LoadLocation(t.Zone)
	if err != nil {
		return cron.Schedule{}, nil, none, ErrTime
	}
	if t.Once != "" {
		if t.Cron != "" {
			return cron.Schedule{}, nil, none, ErrTime
		}
		at, err := t.once(now, loc)
		return cron.Schedule{}, loc, at, err
	}
	c, err := cron.ParseSchedule(t.Cron)
	if err != nil || c.Reboot {
		return c, nil, none, ErrTime
	}
	first := c.Next(now, loc, 1)
	if len(first) == 0 {
		return c, nil, none, ErrTime
	}
	// In UTC, where no day has a gap that brings two runs together: following
	// keeps them apart on such a day.
	runs := c.Next(now, time.UTC, gapRuns)
	for i := 1; i < len(runs); i++ {
		if runs[i].At.Sub(runs[i-1].At) < MinGap {
			return c, nil, none, ErrTooOften
		}
	}
	return c, loc, first[0].At, nil
}

// Explain says in words when t runs, and the next times. Its name does not
// matter.
func Explain(t Timing, now time.Time) (string, []time.Time, error) {
	t.Name = "x"
	c, loc, first, err := t.check(now)
	if err != nil {
		return "", nil, err
	}
	if t.Once != "" {
		return onceWords(t.Once), []time.Time{first.In(loc)}, nil
	}
	var next []time.Time
	for _, r := range c.Next(now, loc, 5) {
		next = append(next, r.At.In(loc))
	}
	return c.Words(), next, nil
}

func (s *Service) event(action, actorID, ws, scheduleID string) audit.Event {
	target := "workspace:" + ws
	if scheduleID != "" {
		target = "schedule:" + clip(scheduleID)
	}
	return audit.Event{UserID: actorID, WorkspaceID: ws, Target: target, Action: action, Result: "success", Details: map[string]any{}}
}

// clip bounds an ID from a request for an event.
func clip(v string) string {
	if len(v) > 64 || strings.ContainsFunc(v, unicode.IsControl) || !utf8.ValidString(v) {
		return "invalid"
	}
	return v
}

func (s *Service) admin(ctx context.Context, actorID, ws string) bool {
	return s.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageWorkspace, ws) == nil
}

func (s *Service) mayRun(ctx context.Context, actorID, ws string) error {
	return rbac.AuthorizePerHost(ctx, s.cfg.Authz, actorID, rbac.PermRunFleet, ws)
}

const columns = `s.id, s.workspace_id, s.owner_id, coalesce(u.username, ''), s.name, s.kind, s.spec_secret, s.runbook_id, s.runbook_name, s.revision,
	s.manifest, s.concurrency, s.timeout_ms, s.prod, s.destructive, s.cron, s.once, s.zone, s.notify, s.state, s.reason, coalesce(s.next_at, ''), s.last_run_id, s.updated_at`

func scan(row interface{ Scan(...any) error }) (Schedule, error) {
	var x Schedule
	var ms int64
	err := row.Scan(&x.ID, &x.WorkspaceID, &x.OwnerID, &x.OwnerName, &x.Name, &x.Kind, &x.secret, &x.RunbookID, &x.RunbookName, &x.Revision,
		&x.manifest, &x.concurrency, &ms, &x.Prod, &x.Destructive, &x.Cron, &x.Once, &x.Zone, &x.Notify, &x.State, &x.Reason, &x.next, &x.LastRunID, &x.updated)
	x.timeout = time.Duration(ms) * time.Millisecond
	x.Next = when(x.next)
	if x.Once != "" {
		x.Words = onceWords(x.Once)
	} else if c, perr := cron.ParseSchedule(x.Cron); perr == nil {
		x.Words = c.Words()
	}
	return x, err
}

func when(v string) time.Time {
	t, _ := time.Parse(time.RFC3339, v)
	return t
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// get reads a schedule that actorID may see: their own, or any for a workspace
// admin. Any other is ErrNotFound.
func (s *Service) get(ctx context.Context, q querier, actorID, ws, scheduleID string) (Schedule, error) {
	x, err := scan(q.QueryRowContext(ctx, `SELECT `+columns+` FROM run_schedules s LEFT JOIN users u ON u.id = s.owner_id
		WHERE s.id = ? AND s.workspace_id = ?`, scheduleID, ws))
	if errors.Is(err, sql.ErrNoRows) || err == nil && x.OwnerID != actorID && !s.admin(ctx, actorID, ws) {
		return Schedule{}, ErrNotFound
	}
	if err != nil {
		return Schedule{}, fmt.Errorf("reading a schedule: %w", err)
	}
	x.Mine = x.OwnerID == actorID
	return x, nil
}

func (s *Service) hosts(ctx context.Context, q querier, scheduleID string) ([]Host, error) {
	rows, err := q.QueryContext(ctx, `SELECT host_id, host_name, endpoint_id, address, port, way FROM run_schedule_hosts WHERE schedule_id = ? ORDER BY seq`, scheduleID)
	if err != nil {
		return nil, fmt.Errorf("reading a schedule's hosts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Host{}
	for rows.Next() {
		var h Host
		if err := rows.Scan(&h.ID, &h.Name, &h.EndpointID, &h.Address, &h.Port, &h.way); err != nil {
			return nil, fmt.Errorf("reading a schedule's hosts: %w", err)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// List returns the caller's own schedules, and all of them for a workspace
// admin.
func (s *Service) List(ctx context.Context, actorID, ws string) ([]Schedule, error) {
	if err := s.mayRun(ctx, actorID, ws); err != nil {
		return nil, err
	}
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT `+columns+` FROM run_schedules s LEFT JOIN users u ON u.id = s.owner_id
		WHERE s.workspace_id = ?1 AND (?2 OR s.owner_id = ?3) ORDER BY s.name COLLATE NOCASE, s.id`, ws, s.admin(ctx, actorID, ws), actorID)
	if err != nil {
		return nil, fmt.Errorf("listing schedules: %w", err)
	}
	out := []Schedule{}
	for rows.Next() {
		x, err := scan(rows)
		if err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("listing schedules: %w", err)
		}
		out = append(out, x)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("listing schedules: %w", err)
	}
	for i := range out {
		x := &out[i]
		x.Mine = x.OwnerID == actorID
		if x.Hosts, err = s.hosts(ctx, s.cfg.DB, x.ID); err != nil {
			return nil, err
		}
		log, err := s.log(ctx, x.ID, 1)
		if err != nil {
			return nil, err
		}
		if len(log) > 0 {
			x.Last = &log[0]
		}
	}
	return out, nil
}

// Get returns one schedule with what it runs.
func (s *Service) Get(ctx context.Context, actorID, ws, scheduleID string) (Schedule, []Entry, error) {
	if err := s.mayRun(ctx, actorID, ws); err != nil {
		return Schedule{}, nil, err
	}
	x, err := s.get(ctx, s.cfg.DB, actorID, ws, scheduleID)
	if err != nil {
		return x, nil, err
	}
	if x.Hosts, err = s.hosts(ctx, s.cfg.DB, x.ID); err != nil {
		return x, nil, err
	}
	sp, err := s.spec(ctx, x)
	if err != nil {
		return x, nil, err
	}
	x.Command, x.Params = sp.Command, sp.Params
	log, err := s.log(ctx, x.ID, maxLog)
	return x, log, err
}

func (s *Service) log(ctx context.Context, scheduleID string, n int) ([]Entry, error) {
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT at, run_id, result, hosts, bad FROM run_schedule_log WHERE schedule_id = ? ORDER BY id DESC LIMIT ?`, scheduleID, n)
	if err != nil {
		return nil, fmt.Errorf("reading a schedule's history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Entry{}
	for rows.Next() {
		var e Entry
		var at string
		if err := rows.Scan(&at, &e.RunID, &e.Result, &e.Hosts, &e.Bad); err != nil {
			return nil, fmt.Errorf("reading a schedule's history: %w", err)
		}
		e.At = when(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Service) spec(ctx context.Context, x Schedule) (spec, error) {
	var sp spec
	raw, err := s.cfg.Vault.BoundSecret(ctx, s.cfg.DB, x.secret, binding(x.WorkspaceID, x.ID))
	if err != nil {
		return sp, fmt.Errorf("reading what a schedule runs: %w", err)
	}
	defer clear(raw)
	if err := json.Unmarshal(raw, &sp); err != nil {
		return sp, fmt.Errorf("reading what a schedule runs: %w", err)
	}
	return sp, nil
}

// notAllowed names the hosts of list where no admin allows schedules.
func (s *Service) notAllowed(ctx context.Context, q querier, ws string, list []Host) ([]string, error) {
	var out []string
	for _, h := range list {
		var n int
		if err := q.QueryRowContext(ctx, `SELECT count(*) FROM schedule_hosts WHERE host_id = ? AND workspace_id = ?`, h.ID, ws).Scan(&n); err != nil {
			return nil, fmt.Errorf("reading the hosts for schedules: %w", err)
		}
		if n == 0 {
			out = append(out, h.Name)
		}
	}
	return out, nil
}

// Save makes a schedule from the preview named previewID, or changes the one
// named scheduleID: its timing, and with a preview also what it runs. Only its
// owner may change it. cf holds the confirmations of a run; with a host in prod
// "prod" is typed for every change (T207).
func (s *Service) Save(ctx context.Context, c fleet.Caller, ws, scheduleID, previewID string, t Timing, cf fleet.Confirm) (Schedule, error) {
	action := ActionCreate
	if scheduleID != "" {
		action = ActionUpdate
	}
	ev := s.event(action, c.UserID, ws, scheduleID)
	fail := func(err error) (Schedule, error) { return Schedule{}, s.refused(ctx, ev, err) }
	if err := s.mayRun(ctx, c.UserID, ws); err != nil {
		return fail(err)
	}
	_, _, next, err := t.check(s.cfg.Now())
	if err != nil {
		return fail(err)
	}
	var old Schedule
	if scheduleID != "" {
		if old, err = s.get(ctx, s.cfg.DB, c.UserID, ws, scheduleID); err != nil {
			return fail(err)
		}
		if !old.Mine {
			return fail(rbac.ErrForbidden)
		}
		if old.Prod && cf.Environment != envProd {
			return fail(ErrProd)
		}
	}
	if previewID == "" {
		if scheduleID == "" {
			return fail(ErrInvalid)
		}
		if old.State == Stopped && old.Reason == Changed {
			return fail(ErrConfirmAgain)
		}
		if old.offByItself() && old.Destructive && !cf.Destructive {
			return fail(fleet.ErrConfirmDestruct) // it turns it on again
		}
	}
	var f fleet.Frozen
	if previewID != "" {
		// Used up here, refused or not, as by a run.
		if f, err = s.cfg.Runs.Freeze(ctx, c, ws, previewID, cf); err != nil {
			return fail(err)
		}
	}
	x := Schedule{ID: scheduleID, WorkspaceID: ws, OwnerID: c.UserID, Name: t.Name, Cron: t.Cron, Once: t.Once, Zone: t.Zone, Notify: t.Notify, State: Active, Next: next}
	if x.ID == "" {
		x.ID = id.New()
		ev.Target = "schedule:" + x.ID
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		if scheduleID != "" {
			// Read again: somebody may have paused or saved it meanwhile.
			seen := old
			if old, err = s.get(ctx, tx, c.UserID, ws, scheduleID); err != nil {
				return err
			}
			if !old.Mine || old.Prod && !seen.Prod || previewID == "" && old.offByItself() && !seen.offByItself() {
				return ErrState
			}
		}
		if previewID == "" {
			return s.retime(ctx, tx, old, x, ev)
		}
		return s.put(ctx, tx, old, x, f, ev)
	})
	if err != nil {
		return fail(err)
	}
	s.forgetWait(x.ID)
	out, _, err := s.Get(ctx, c.UserID, ws, x.ID)
	return out, err
}

// offByItself reports whether no person turned x off: Lumarack stopped it, or it
// ran once. A new time turns such a one on again.
func (x Schedule) offByItself() bool {
	return x.State == Stopped || x.State == Paused && x.Reason != ""
}

func (s *Service) describe(ev audit.Event, x Schedule, hosts int) {
	if x.Once != "" {
		ev.Details["once"] = x.Once
	}
	ev.Details["name"], ev.Details["cron"], ev.Details["zone"], ev.Details["notify"] = x.Name, x.Cron, x.Zone, x.Notify
	ev.Details["hosts"], ev.Details["prod"], ev.Details["next"] = hosts, x.Prod, x.Next.UTC().Format(timeFormat)
}

func (s *Service) retime(ctx context.Context, tx *sql.Tx, old, x Schedule, ev audit.Event) error {
	hosts, err := s.hosts(ctx, tx, x.ID)
	if err != nil {
		return err
	}
	if names, err := s.notAllowed(ctx, tx, x.WorkspaceID, hosts); err != nil || len(names) > 0 {
		return errors.Join(err, refusedHosts(names))
	}
	x.Prod = old.Prod
	state, next := Active, any(x.Next.UTC().Format(timeFormat))
	if old.State == Paused && !old.offByItself() {
		state, next = Paused, nil // changing the time does not turn it on
	}
	res, err := tx.ExecContext(ctx, `UPDATE run_schedules SET name = ?, cron = ?, once = ?, zone = ?, notify = ?, state = ?, reason = '', next_at = ?, updated_at = ?
		WHERE id = ? AND workspace_id = ? AND owner_id = ? AND NOT (state = 'stopped' AND reason = 'changed')`,
		x.Name, x.Cron, x.Once, x.Zone, x.Notify, string(state), next, s.now(), x.ID, x.WorkspaceID, x.OwnerID)
	if err != nil {
		return fmt.Errorf("changing a schedule: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(ErrConfirmAgain, err)
	}
	s.describe(ev, x, len(hosts))
	return s.cfg.Audit.AppendTx(ctx, tx, ev)
}

func refusedHosts(names []string) error {
	if len(names) == 0 {
		return nil
	}
	return &NotAllowedError{Hosts: names}
}

func (s *Service) put(ctx context.Context, tx *sql.Tx, old, x Schedule, f fleet.Frozen, ev audit.Event) error {
	hosts := make([]Host, 0, len(f.Hosts))
	for _, h := range f.Hosts {
		hosts = append(hosts, Host{h.HostID, h.HostName, h.EndpointID, h.Address, h.Port, h.Way})
	}
	if names, err := s.notAllowed(ctx, tx, x.WorkspaceID, hosts); err != nil || len(names) > 0 {
		return errors.Join(err, refusedHosts(names))
	}
	if old.ID == "" {
		var all, mine int
		if err := tx.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(owner_id = ?), 0) FROM run_schedules WHERE workspace_id = ?`, x.OwnerID, x.WorkspaceID).Scan(&all, &mine); err != nil {
			return fmt.Errorf("counting schedules: %w", err)
		}
		if all >= MaxPerWorkspace || mine >= MaxPerUser {
			return ErrTooMany
		}
	}
	sp := spec{Command: f.Command}
	x.Kind, x.Prod, x.Destructive = "command", f.Prod, f.Destructive
	if rb := f.Runbook; rb != nil {
		x.Kind, x.RunbookID, x.RunbookName, x.Revision, x.manifest, sp.Params = "runbook", rb.ID, rb.Name, rb.Revision, rb.ManifestSHA256, rb.Params
	}
	raw, err := json.Marshal(sp)
	if err != nil {
		return fmt.Errorf("encoding a schedule: %w", err)
	}
	defer clear(raw)
	secret, err := s.cfg.Vault.PutBoundSecretTx(ctx, tx, binding(x.WorkspaceID, x.ID), raw)
	if err != nil {
		return fmt.Errorf("storing what a schedule runs: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO run_schedules (id, workspace_id, owner_id, name, kind, spec_secret, runbook_id, runbook_name, revision, manifest,
		concurrency, timeout_ms, prod, destructive, cron, zone, notify, state, next_at, created_at, updated_at, once)
		VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, 'active', ?18, ?19, ?19, ?20)
		ON CONFLICT (id) DO UPDATE SET name = ?4, kind = ?5, spec_secret = ?6, runbook_id = ?7, runbook_name = ?8, revision = ?9, manifest = ?10,
		concurrency = ?11, timeout_ms = ?12, prod = ?13, destructive = ?14, cron = ?15, zone = ?16, notify = ?17, state = 'active', reason = '',
		next_at = ?18, updated_at = ?19, once = ?20`,
		x.ID, x.WorkspaceID, x.OwnerID, x.Name, x.Kind, secret, x.RunbookID, x.RunbookName, x.Revision, x.manifest, f.Options.Concurrency,
		f.Options.Timeout.Milliseconds(), x.Prod, x.Destructive, x.Cron, x.Zone, x.Notify, x.Next.UTC().Format(timeFormat), s.now(), x.Once); err != nil {
		return fmt.Errorf("saving a schedule: %w", err)
	}
	if old.secret != "" {
		if err := s.cfg.Vault.DeleteSecretTx(ctx, tx, old.secret); err != nil && !errors.Is(err, vault.ErrNotFound) {
			return fmt.Errorf("removing the old command: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM run_schedule_hosts WHERE schedule_id = ?`, x.ID); err != nil {
		return fmt.Errorf("saving a schedule's hosts: %w", err)
	}
	for i, h := range hosts {
		if _, err := tx.ExecContext(ctx, `INSERT INTO run_schedule_hosts (schedule_id, seq, host_id, host_name, endpoint_id, address, port, way) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			x.ID, i, h.ID, h.Name, h.EndpointID, h.Address, h.Port, h.way); err != nil {
			return fmt.Errorf("saving a schedule's hosts: %w", err)
		}
	}
	s.describe(ev, x, len(hosts))
	ev.Details["kind"], ev.Details["destructive"] = x.Kind, x.Destructive
	if x.RunbookID != "" {
		ev.Details["runbook"], ev.Details["revision"] = x.RunbookID, x.Revision
	} else {
		ev.Details["command_bytes"] = len(f.Command)
	}
	return s.cfg.Audit.AppendTx(ctx, tx, ev)
}

// Pause stops a schedule until its owner resumes it. Its owner and workspace
// admins may.
func (s *Service) Pause(ctx context.Context, actorID, ws, scheduleID string) error {
	ev := s.event(ActionPause, actorID, ws, scheduleID)
	err := s.write(ctx, func(tx *sql.Tx) error {
		x, err := s.get(ctx, tx, actorID, ws, scheduleID)
		if err != nil {
			return err
		}
		if x.State != Active {
			return ErrState
		}
		if _, err := tx.ExecContext(ctx, `UPDATE run_schedules SET state = 'paused', reason = '', next_at = NULL, updated_at = ? WHERE id = ?`, s.now(), x.ID); err != nil {
			return fmt.Errorf("pausing a schedule: %w", err)
		}
		ev.Details["name"], ev.Details["reason"] = x.Name, "user"
		return s.cfg.Audit.AppendTx(ctx, tx, ev)
	})
	if err != nil {
		return s.refused(ctx, ev, err)
	}
	s.forgetWait(scheduleID)
	return nil
}

// Resume turns a paused or stopped schedule on again, for its owner alone. One
// that stopped because something changed needs a new preview.
func (s *Service) Resume(ctx context.Context, c fleet.Caller, ws, scheduleID string, cf fleet.Confirm) error {
	ev := s.event(ActionResume, c.UserID, ws, scheduleID)
	err := func() error {
		if err := s.mayRun(ctx, c.UserID, ws); err != nil {
			return err
		}
		return s.write(ctx, func(tx *sql.Tx) error {
			x, err := s.get(ctx, tx, c.UserID, ws, scheduleID)
			if err != nil {
				return err
			}
			switch {
			case !x.Mine:
				return rbac.ErrForbidden
			case x.State == Active:
				return ErrState
			case x.State == Stopped && x.Reason == Changed:
				return ErrConfirmAgain
			case x.Prod && cf.Environment != envProd:
				return ErrProd
			case x.Destructive && !cf.Destructive:
				return fleet.ErrConfirmDestruct
			}
			hosts, err := s.hosts(ctx, tx, x.ID)
			if err != nil {
				return err
			}
			if names, err := s.notAllowed(ctx, tx, ws, hosts); err != nil || len(names) > 0 {
				return errors.Join(err, refusedHosts(names))
			}
			_, _, next, err := Timing{Name: x.Name, Cron: x.Cron, Once: x.Once, Zone: x.Zone}.check(s.cfg.Now())
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE run_schedules SET state = 'active', reason = '', next_at = ?, updated_at = ? WHERE id = ?`,
				next.UTC().Format(timeFormat), s.now(), x.ID); err != nil {
				return fmt.Errorf("resuming a schedule: %w", err)
			}
			ev.Details["name"] = x.Name
			return s.cfg.Audit.AppendTx(ctx, tx, ev)
		})
	}()
	if err != nil {
		return s.refused(ctx, ev, err)
	}
	return nil
}

// Delete removes a schedule, and a run under way ends with it. Its owner and
// workspace admins may.
func (s *Service) Delete(ctx context.Context, actorID, ws, scheduleID string) error {
	ev := s.event(ActionDelete, actorID, ws, scheduleID)
	err := s.write(ctx, func(tx *sql.Tx) error {
		x, err := s.get(ctx, tx, actorID, ws, scheduleID)
		if err != nil {
			return err
		}
		// Its secret goes with it (run_schedules_secret).
		if _, err := tx.ExecContext(ctx, `DELETE FROM run_schedules WHERE id = ?`, x.ID); err != nil {
			return fmt.Errorf("deleting a schedule: %w", err)
		}
		ev.Details["name"], ev.Details["owner"] = x.Name, x.OwnerID
		return s.cfg.Audit.AppendTx(ctx, tx, ev)
	})
	if err != nil {
		return s.refused(ctx, ev, err)
	}
	s.forgetWait(scheduleID)
	return nil
}

// AllowedHost is a host where an admin allows schedules.
type AllowedHost struct{ ID, Name string }

// AllowedHosts lists them, for whoever may make schedules somewhere in the
// workspace.
func (s *Service) AllowedHosts(ctx context.Context, actorID, ws string) ([]AllowedHost, error) {
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermRunFleet, ws); err != nil {
		return nil, err // the names are not for folder members
	}
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT h.id, h.name FROM schedule_hosts s JOIN hosts h ON h.id = s.host_id AND h.workspace_id = s.workspace_id
		WHERE s.workspace_id = ? ORDER BY h.name COLLATE NOCASE, h.id`, ws)
	if err != nil {
		return nil, fmt.Errorf("listing the hosts for schedules: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []AllowedHost{}
	for rows.Next() {
		var h AllowedHost
		if err := rows.Scan(&h.ID, &h.Name); err != nil {
			return nil, fmt.Errorf("listing the hosts for schedules: %w", err)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// AllowHosts sets whether schedules may run on hosts (manage_workspace). A
// schedule on one that is taken away stops at its next time.
func (s *Service) AllowHosts(ctx context.Context, actorID, ws string, hosts []string, allow bool) error {
	ev := s.event(ActionAllow, actorID, ws, "")
	ev.Details["allowed"], ev.Details["hosts"] = allow, len(hosts)
	err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageWorkspace, ws)
	if err == nil && (len(hosts) == 0 || len(hosts) > fleet.MaxHosts) {
		err = ErrInvalid
	}
	if err == nil {
		err = s.write(ctx, func(tx *sql.Tx) error {
			var names []string
			size := 0
			for _, h := range hosts {
				var name string
				err := tx.QueryRowContext(ctx, `SELECT name FROM hosts WHERE id = ? AND workspace_id = ?`, h, ws).Scan(&name)
				if errors.Is(err, sql.ErrNoRows) {
					return ErrNotFound
				}
				if err == nil && allow {
					_, err = tx.ExecContext(ctx, `INSERT INTO schedule_hosts (host_id, workspace_id, allowed_at, allowed_by) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`, h, ws, s.now(), actorID)
				} else if err == nil {
					_, err = tx.ExecContext(ctx, `DELETE FROM schedule_hosts WHERE host_id = ? AND workspace_id = ?`, h, ws)
				}
				if err != nil {
					return fmt.Errorf("allowing schedules on a host: %w", err)
				}
				if size += len(name); size < 2000 {
					names = append(names, name)
				}
			}
			ev.Details["names"] = names
			return s.cfg.Audit.AppendTx(ctx, tx, ev)
		})
	}
	if err != nil {
		return s.refused(ctx, ev, err)
	}
	return nil
}

func (s *Service) now() string { return s.cfg.Now().UTC().Format(timeFormat) }

func (s *Service) write(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

func (s *Service) refused(ctx context.Context, ev audit.Event, cause error) error {
	word := "internal"
	for _, c := range []struct {
		err  error
		word string
	}{{rbac.ErrForbidden, "permission_denied"}, {rbac.ErrNotMember, "permission_denied"}, {ErrNotFound, "not_found"}, {ErrInvalid, "invalid"}, {ErrTime, "invalid_time"}, {ErrPast, "past"},
		{ErrTooOften, "too_often"}, {ErrTooMany, "too_many"}, {ErrNotAllowed, NotAllowed}, {ErrProd, "confirm_environment"}, {ErrState, "state"}, {ErrConfirmAgain, Changed},
		{ErrRunning, StillRuns}, {fleet.ErrPreviewNotFound, "preview_unknown"}, {fleet.ErrConfirmProd, "confirm_environment"}, {fleet.ErrConfirmDestruct, "confirm_destructive"},
		{fleet.ErrFrozenChanged, Changed}, {fleet.ErrRunning, NoRoom}, {vault.ErrSealed, Sealed}} {
		if errors.Is(cause, c.err) {
			word = c.word
			break
		}
	}
	ev.Result, ev.Details["error"] = "failure", word
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if err := s.cfg.Audit.Append(ctx, ev); err != nil {
		return errors.Join(cause, fmt.Errorf("writing audit event: %w", err))
	}
	return cause
}
