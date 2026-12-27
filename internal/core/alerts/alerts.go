// Package alerts looks at chosen hosts by itself every few minutes and tells
// the workspace's channels when something is wrong, and when it is over
// (R0.17, T202 to T206). It is the one place in Lumarack that logs in to a host
// without a user asking. It does so on behalf of a workspace admin whose rights
// are asked again each time, runs two constants that only read and never use
// sudo, accepts no host key that an admin did not confirm, and stops at a
// refused login.
package alerts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/notify"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Audit actions.
const (
	ActionSettings = "alerts.settings"
	ActionTargets  = "alerts.targets"
	ActionPause    = "alerts.pause"
	ActionResume   = "alerts.resume"
	// ActionHost: the first check of a host, and each change between
	// "checked" and "could not be checked".
	ActionHost    = "alerts.host"
	ActionProblem = "alerts.problem"
	ActionSummary = "alerts.summary"
	ActionRetry   = "alerts.retry"
	// ActionBehind: chosen hosts wait longer for their check than an answer
	// counts as new.
	ActionBehind = "alerts.behind"
)

// Bounds and times.
const (
	// Interval is the time between two checks of a host, jitter aside.
	Interval = 5 * time.Minute
	// slowEvery is how often the slow check runs, unless it found something
	// that a second look must confirm.
	slowEvery = 6 * time.Hour
	// slowAgain is the wait after a slow check that failed.
	slowAgain = time.Hour
	// tickEvery is how often due hosts are looked for.
	tickEvery = 10 * time.Second
	// maxAtOnce bounds the checks of all workspaces together.
	maxAtOnce = 16
	// MaxHosts bounds the hosts checked in one workspace.
	MaxHosts = 1000
	// checkFor bounds one host's check.
	checkFor = 90 * time.Second
	// inARow is how many equal results make a problem begin or end.
	inARow = 2
	// longGap: without a round for so long, the checks were paused.
	longGap = 3 * Interval
	// maxRefused bounds how often one login may be refused, over all hosts, and
	// so how many hosts it may be sent to at once. turnWait is how long a check
	// waits for its turn, and tickFor how long one tick begins checks.
	maxRefused   = 2
	turnWait     = 4 * time.Second
	recordWait   = 10 * time.Second
	tickFor      = 2 * time.Minute
	loginFresh   = 2 * Interval
	auditTimeout = 5 * time.Second
	keepProblems = 90 * 24 * time.Hour
	eventEvery   = time.Hour
	timeFormat   = "2006-01-02T15:04:05Z"
)

// Kind is one ready-made alert.
type Kind string

// Kinds.
const (
	Reachable Kind = "reachable"
	// Unchecked: the host is there, but could not be looked at.
	Unchecked   Kind = "unchecked"
	Disk        Kind = "disk"
	Memory      Kind = "memory"
	CPU         Kind = "cpu"
	Services    Kind = "services"
	Cron        Kind = "cron"
	Security    Kind = "security"
	Restart     Kind = "restart"
	Hardware    Kind = "hardware"
	Certificate Kind = "certificate"
)

// Rule is an alert's switch and its one setting: percent for disk, memory and
// processor, days for a certificate, 0 for the others.
type Rule struct {
	On    bool `json:"on"`
	Level int  `json:"level"`
}

type limits struct{ least, most, first int }

var kinds = []Kind{Reachable, Unchecked, Disk, Memory, CPU, Services, Cron, Security, Restart, Hardware, Certificate}

// Kinds lists every alert in the order of the page.
func Kinds() []Kind { return slices.Clone(kinds) }

var levels = map[Kind]limits{Disk: {50, 99, 90}, Memory: {50, 99, 95}, CPU: {50, 100, 95}, Certificate: {1, 90, 14}}

// slowKinds come from the slow check.
var slowKinds = map[Kind]bool{Cron: true, Security: true, Certificate: true}

// Rules are the switches by kind.
type Rules map[Kind]Rule

// DefaultRules has every alert on.
func DefaultRules() Rules {
	r := Rules{}
	for _, k := range kinds {
		r[k] = Rule{On: true, Level: levels[k].first}
	}
	return r
}

func (r Rules) valid() bool {
	if len(r) != len(kinds) {
		return false
	}
	for _, k := range kinds {
		x, ok := r[k]
		if l := levels[k]; !ok || x.Level < l.least || x.Level > l.most {
			return false
		}
	}
	return true
}

// Reasons for a pause.
const (
	PausedSealed  = "sealed"  // the vault is sealed
	PausedStopped = "stopped" // Lumarack was closed, or the desktop locked
	PausedOwner   = "owner"   // the admin they run for may not any more
)

// Settings are a workspace's alerts.
type Settings struct {
	Enabled bool
	// OwnerID is the admin on whose behalf the checks run.
	OwnerID, OwnerName string
	Rules              Rules
	// QuietFrom and QuietTo are minutes of the day in Zone; -1 for none.
	QuietFrom, QuietTo int
	Zone               string
	PausedReason       string
	PausedSince        time.Time
	// LastRound is when the checks last ran.
	LastRound time.Time
}

// Errors.
var (
	ErrInvalid  = errors.New("the settings are not valid")
	ErrNotFound = errors.New("host or folder not found")
)

// Authorizer is rbac's checks.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
	Visible(ctx context.Context, userID, workspaceID string) (rbac.VisibleSet, error)
}

// Users says whether something may run on behalf of a user who is not there.
type Users interface {
	Unattended(ctx context.Context, userID string) error
}

// SSH runs the checks.
type SSH interface {
	PlanCheck(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (*sshx.CheckPlan, error)
	RunCheck(ctx context.Context, p *sshx.CheckPlan, op sshx.CheckOp, turn sshx.LoginTurn) (sshx.CheckResult, error)
}

// Inventory reads hosts in their workspace.
type Inventory interface {
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
	Hosts(ctx context.Context, vis rbac.VisibleSet, q inventory.HostQuery) (inventory.HostPage, error)
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
}

// BMCs is what the Redfish cache knows; nothing here asks a BMC.
type BMCs interface {
	Statuses(ctx context.Context, workspaceID string, vis rbac.VisibleSet) ([]redfish.Row, error)
}

// VaultStatus says whether the vault is unsealed.
type VaultStatus interface {
	Status(ctx context.Context) (vault.Status, error)
}

// Outbox takes messages for the workspace's channels.
type Outbox interface {
	EnqueueTx(ctx context.Context, tx *sql.Tx, ws string, item notify.Item, pair string, notBefore time.Time) error
	EnqueueEndTx(ctx context.Context, tx *sql.Tx, ws string, item notify.Item, pair string, notBefore time.Time) error
}

// Config is what a Service needs.
type Config struct {
	DB        *sql.DB
	Audit     *audit.Log
	Authz     Authorizer
	Users     Users
	SSH       SSH
	Inventory Inventory
	BMCs      BMCs
	Vault     VaultStatus
	Outbox    Outbox
	Logger    *slog.Logger
	Now       func() time.Time
	// Jitter returns a random time below max.
	Jitter func(maximum time.Duration) time.Duration
	// Ready, when set, gates everything: the desktop checks only while it is
	// unlocked.
	Ready func(context.Context) bool
	// OpenKeys lets the checks use a locked SSH key that its owner has open
	// (T221): in the desktop app, whose only user sits in front of it.
	OpenKeys bool
}

// Service keeps the settings and runs the checks.
type Service struct {
	cfg Config

	mu      sync.Mutex
	started bool
	stop    context.CancelFunc
	base    context.Context //nolint:containedctx // the life of the background work
	wg      sync.WaitGroup
	slots   chan struct{}
	busy    map[string]bool // hosts being checked
	// loginMu makes sending a login and counting its refusal one step.
	loginMu sync.Mutex
	logins  map[string]*login
	turn    time.Duration
	// recordFor is how long the database may take to keep a result.
	recordFor time.Duration
	// steady is since when a workspace's rounds run without a gap, and behind
	// whether it was told that they cannot keep up.
	steady map[string]time.Time
	behind map[string]bool
	// spoken is when a host's last "could not be checked" event was written.
	spoken map[string]time.Time
	counts map[string]*count
}

type count struct{ checks, failed int }

// New returns a service; Start begins to check.
func New(cfg Config) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Jitter == nil {
		cfg.Jitter = jitter
	}
	return &Service{cfg: cfg, slots: make(chan struct{}, maxAtOnce), busy: map[string]bool{}, logins: map[string]*login{}, turn: turnWait, recordFor: recordWait,
		steady: map[string]time.Time{}, behind: map[string]bool{},
		spoken: map[string]time.Time{}, counts: map[string]*count{}}
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func settings(ctx context.Context, q querier, ws string) (Settings, error) {
	s := Settings{Rules: DefaultRules(), QuietFrom: -1, QuietTo: -1, Zone: "UTC"}
	var raw string
	var since, round sql.NullString
	err := q.QueryRowContext(ctx, `SELECT a.enabled, a.owner_id, coalesce(u.username, ''), a.rules, a.quiet_from, a.quiet_to, a.zone, a.paused_reason, a.paused_since, a.last_round_at
		FROM alert_settings a LEFT JOIN users u ON u.id = a.owner_id WHERE a.workspace_id = ?`, ws).
		Scan(&s.Enabled, &s.OwnerID, &s.OwnerName, &raw, &s.QuietFrom, &s.QuietTo, &s.Zone, &s.PausedReason, &since, &round)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil
	}
	if err != nil {
		return s, fmt.Errorf("reading the alerts' settings: %w", err)
	}
	stored := Rules{}
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return s, fmt.Errorf("reading the alerts' settings: %w", err)
	}
	maps.Copy(s.Rules, stored) // a kind that came later has its default
	s.PausedSince, s.LastRound = when(since.String), when(round.String)
	return s, nil
}

func when(v string) time.Time {
	t, _ := time.Parse(time.RFC3339, v)
	return t
}

func (s *Service) now() string { return s.cfg.Now().UTC().Format(timeFormat) }

// Target is a chosen host or folder.
type Target struct {
	HostID, FolderID, Name string
}

// View is what the settings page shows.
type View struct {
	Settings
	Targets []Target
	// Hosts counts the hosts that are checked now, Limit says that there would
	// be more than MaxHosts.
	Hosts int
	Limit bool
}

// Settings returns the workspace's alerts to an admin (manage_workspace).
func (s *Service) Settings(ctx context.Context, actorID, ws string) (View, error) {
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageWorkspace, ws); err != nil {
		return View{}, err
	}
	var v View
	var err error
	if v.Settings, err = settings(ctx, s.cfg.DB, ws); err != nil {
		return v, err
	}
	if v.Targets, err = targets(ctx, s.cfg.DB, ws); err != nil {
		return v, err
	}
	hosts, err := s.chosen(ctx, ws)
	v.Hosts, v.Limit = min(len(hosts), MaxHosts), len(hosts) > MaxHosts
	return v, err
}

func targets(ctx context.Context, q querier, ws string) ([]Target, error) {
	rows, err := q.QueryContext(ctx, `SELECT coalesce(t.host_id, ''), coalesce(t.folder_id, ''), coalesce(h.name, f.name, '') FROM alert_targets t
		LEFT JOIN hosts h ON h.id = t.host_id LEFT JOIN folders f ON f.id = t.folder_id WHERE t.workspace_id = ? ORDER BY t.folder_id IS NULL, 3 COLLATE NOCASE`, ws)
	if err != nil {
		return nil, fmt.Errorf("listing the chosen hosts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Target{}
	for rows.Next() {
		var t Target
		if err := rows.Scan(&t.HostID, &t.FolderID, &t.Name); err != nil {
			return nil, fmt.Errorf("listing the chosen hosts: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Change is what an admin sets.
type Change struct {
	Enabled            bool
	Rules              Rules
	QuietFrom, QuietTo int
	Zone               string
}

func (c Change) valid() bool {
	if !c.Rules.valid() || c.QuietFrom < -1 || c.QuietFrom > 1439 || c.QuietTo < -1 || c.QuietTo > 1439 ||
		(c.QuietFrom < 0) != (c.QuietTo < 0) || c.QuietFrom >= 0 && c.QuietFrom == c.QuietTo || c.Zone == "" || c.Zone == "Local" || len(c.Zone) > 64 {
		return false
	}
	_, err := time.LoadLocation(c.Zone)
	return err == nil
}

// Save changes the settings (manage_workspace). Whoever saves them is the one
// the checks run for from now on, so saving them unchanged takes them over.
func (s *Service) Save(ctx context.Context, actorID, ws string, c Change) error {
	ev := event(ActionSettings, actorID, ws, "workspace:"+ws)
	if err := s.mayManage(ctx, actorID, ws); err != nil {
		return s.refused(ctx, ev, err)
	}
	if !c.valid() {
		return s.refused(ctx, ev, ErrInvalid)
	}
	raw, err := json.Marshal(c.Rules)
	if err != nil {
		return fmt.Errorf("encoding the rules: %w", err)
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		old, err := settings(ctx, tx, ws)
		if err != nil {
			return err
		}
		// Off and on again starts anew: the time in between was no pause.
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_settings (workspace_id, enabled, owner_id, rules, quiet_from, quiet_to, zone, updated_at)
			VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT (workspace_id) DO UPDATE SET owner_id = ?3, rules = ?4, quiet_from = ?5, quiet_to = ?6,
			zone = ?7, updated_at = ?8, last_round_at = CASE WHEN enabled = 1 AND ?2 = 1 THEN last_round_at END,
			paused_reason = CASE WHEN ?2 = 1 THEN paused_reason ELSE '' END, enabled = ?2`,
			ws, c.Enabled, actorID, string(raw), c.QuietFrom, c.QuietTo, c.Zone, s.now()); err != nil {
			return fmt.Errorf("saving the alerts' settings: %w", err)
		}
		if err := s.closeWhere(ctx, tx, ws, c, "turned_off"); err != nil {
			return err
		}
		ev.Details["enabled"], ev.Details["old_enabled"] = c.Enabled, old.Enabled
		ev.Details["rules"], ev.Details["quiet_from"], ev.Details["quiet_to"], ev.Details["zone"] = c.Rules, c.QuietFrom, c.QuietTo, c.Zone
		if old.OwnerID != "" && old.OwnerID != actorID {
			ev.Details["previous_owner"] = old.OwnerID
		}
		return s.cfg.Audit.AppendTx(ctx, tx, ev)
	})
	if err != nil {
		return s.refused(ctx, ev, err)
	}
	return nil
}

func (s *Service) mayManage(ctx context.Context, actorID, ws string) error {
	return s.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageWorkspace, ws)
}

// closeWhere ends, without a message, the open problems of alerts that c turns
// off.
func (s *Service) closeWhere(ctx context.Context, tx *sql.Tx, ws string, c Change, reason string) error {
	for _, k := range kinds {
		if c.Enabled && c.Rules[k].On {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE alert_problems SET ended_at = ?, end_reason = ? WHERE workspace_id = ? AND kind = ? AND ended_at IS NULL`,
			s.now(), reason, ws, string(k)); err != nil {
			return fmt.Errorf("ending problems: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE alert_hosts SET results = json_remove(results, '$.'||?) WHERE workspace_id = ?`, string(k), ws); err != nil {
			return fmt.Errorf("ending problems: %w", err)
		}
	}
	return nil
}

// Choose adds hosts and folders to those that are checked, or takes them away
// (manage_workspace). A folder counts with every host in it and below, now and
// later. Whoever chooses is the one the checks run for.
func (s *Service) Choose(ctx context.Context, actorID, ws string, hosts, folders []string, add bool) error {
	ev := event(ActionTargets, actorID, ws, "workspace:"+ws)
	ev.Details["add"], ev.Details["hosts"], ev.Details["folders"] = add, len(hosts), len(folders)
	if err := s.mayManage(ctx, actorID, ws); err != nil {
		return s.refused(ctx, ev, err)
	}
	if len(hosts)+len(folders) == 0 || len(hosts)+len(folders) > MaxHosts {
		return s.refused(ctx, ev, ErrInvalid)
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		var names []string
		size := 0
		for i, id := range append(append([]string{}, hosts...), folders...) {
			table, column := "hosts", "host_id"
			if i >= len(hosts) {
				table, column = "folders", "folder_id"
			}
			var name string
			err := tx.QueryRowContext(ctx, `SELECT name FROM `+table+` WHERE id = ? AND workspace_id = ?`, id, ws).Scan(&name) // #nosec G202 -- two constants
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return fmt.Errorf("reading a host or folder: %w", err)
			}
			q, args := `DELETE FROM alert_targets WHERE workspace_id = ? AND `+column+` = ?`, []any{ws, id}
			if add {
				q = `INSERT INTO alert_targets (workspace_id, ` + column + `, added_by, added_at) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`
				args = append(args, actorID, s.now())
			}
			if _, err := tx.ExecContext(ctx, q, args...); err != nil {
				return fmt.Errorf("choosing a host: %w", err)
			}
			if size += len(strconv.Quote(name)) + 1; size < 2000 {
				names = append(names, name)
			}
		}
		ev.Details["names"] = names
		if old, err := settings(ctx, tx, ws); err != nil {
			return err
		} else if old.OwnerID != "" && old.OwnerID != actorID {
			ev.Details["previous_owner"] = old.OwnerID
		}
		raw, err := json.Marshal(DefaultRules())
		if err != nil {
			return fmt.Errorf("encoding the rules: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_settings (workspace_id, enabled, owner_id, rules, updated_at) VALUES (?1, 0, ?2, ?3, ?4)
			ON CONFLICT (workspace_id) DO UPDATE SET owner_id = ?2, updated_at = ?4`,
			ws, actorID, string(raw), s.now()); err != nil {
			return fmt.Errorf("choosing a host: %w", err)
		}
		return s.cfg.Audit.AppendTx(ctx, tx, ev)
	})
	if err != nil {
		return s.refused(ctx, ev, err)
	}
	return s.forgetOthers(ctx, ws)
}

type host struct{ id, name string }

// chosen lists the hosts that are checked, by name.
func (s *Service) chosen(ctx context.Context, ws string) ([]host, error) {
	rows, err := s.cfg.DB.QueryContext(ctx, `WITH RECURSIVE sub (id, depth) AS (
			SELECT folder_id, 1 FROM alert_targets WHERE workspace_id = ?1 AND folder_id IS NOT NULL
			UNION
			SELECT f.id, s.depth + 1 FROM folders f JOIN sub s ON f.parent_id = s.id WHERE f.workspace_id = ?1 AND s.depth < ?2)
		SELECT h.id, h.name FROM hosts h WHERE h.workspace_id = ?1 AND (h.folder_id IN (SELECT id FROM sub)
			OR h.id IN (SELECT host_id FROM alert_targets WHERE workspace_id = ?1 AND host_id IS NOT NULL))
		ORDER BY h.name COLLATE NOCASE, h.id LIMIT ?3`, ws, org.MaxDepth+1, MaxHosts+1)
	if err != nil {
		return nil, fmt.Errorf("listing the hosts to check: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []host
	for rows.Next() {
		var h host
		if err := rows.Scan(&h.id, &h.name); err != nil {
			return nil, fmt.Errorf("listing the hosts to check: %w", err)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// forgetOthers drops what is known of hosts that are not checked any more, so
// that no old answer looks like a current one, and ends their problems.
func (s *Service) forgetOthers(ctx context.Context, ws string) error {
	hosts, err := s.chosen(ctx, ws)
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(hosts))
	for _, h := range hosts {
		ids = append(ids, h.id)
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return fmt.Errorf("encoding hosts: %w", err)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE alert_problems SET ended_at = ?, end_reason = 'not_checked' WHERE workspace_id = ? AND ended_at IS NULL
			AND host_id NOT IN (SELECT value FROM json_each(?))`, s.now(), ws, string(raw)); err != nil {
			return fmt.Errorf("ending problems: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM alert_hosts WHERE workspace_id = ? AND host_id NOT IN (SELECT value FROM json_each(?))`, ws, string(raw)); err != nil {
			return fmt.Errorf("forgetting hosts: %w", err)
		}
		return nil
	})
}

// Retry lets a refused login of a host be tried once more, and checks the host
// at the next tick (manage_workspace).
func (s *Service) Retry(ctx context.Context, actorID, ws, hostID string) error {
	ev := event(ActionRetry, actorID, ws, "host:"+hostID)
	if err := s.mayManage(ctx, actorID, ws); err != nil {
		return s.refused(ctx, ev, err)
	}
	st, err := settings(ctx, s.cfg.DB, ws)
	if err != nil {
		return err
	}
	owner := st.OwnerID
	if owner == "" {
		owner = actorID
	}
	var names []string
	if ep, _, err := s.endpoint(ctx, ws, hostID); err != nil {
		return s.refused(ctx, ev, err)
	} else if ep != "" {
		if p, err := s.cfg.SSH.PlanCheck(ctx, owner, ws, hostID, ep); err == nil {
			names = p.Logins
		}
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE alert_hosts SET stopped = '', next_at = ? WHERE host_id = ? AND workspace_id = ?`, s.now(), hostID, ws)
		if err != nil {
			return fmt.Errorf("trying a host again: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return errors.Join(ErrNotFound, err)
		}
		for _, l := range names {
			if _, err := tx.ExecContext(ctx, `DELETE FROM alert_logins WHERE workspace_id = ? AND login = ?`, ws, l); err != nil {
				return fmt.Errorf("trying a host again: %w", err)
			}
		}
		return s.cfg.Audit.AppendTx(ctx, tx, ev)
	})
	if err != nil {
		return s.refused(ctx, ev, err)
	}
	s.allowAgain(ws, names)
	return nil
}

func event(action, actorID, ws, target string) audit.Event {
	return audit.Event{UserID: actorID, WorkspaceID: ws, Target: target, Action: action, Result: "success", Details: map[string]any{}}
}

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
	switch {
	case errors.Is(cause, rbac.ErrForbidden), errors.Is(cause, rbac.ErrNotMember):
		word = "permission_denied"
	case errors.Is(cause, ErrInvalid):
		word = "invalid"
	case errors.Is(cause, ErrNotFound):
		word = "not_found"
	}
	ev.Result, ev.Details["error"] = "failure", word
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if err := s.cfg.Audit.Append(ctx, ev); err != nil {
		return errors.Join(cause, fmt.Errorf("writing audit event: %w", err))
	}
	return cause
}

// Restored takes the checks of a database that came from a backup away from
// their admin: the one it was made from may still make them (T202). They pause
// until an admin takes them over.
func Restored(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `UPDATE alert_settings SET owner_id = '' WHERE enabled = 1`); err != nil {
		return fmt.Errorf("pausing the checks: %w", err)
	}
	return nil
}
