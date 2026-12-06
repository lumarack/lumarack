package update

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
)

const (
	// settingKey is the instance_settings key of the user's answer; no row
	// means the user was not asked yet, and nothing is checked.
	settingKey = "update_check"
	// ActionSettings is the audit action for a change of the setting.
	ActionSettings = "instance.update_check"

	interval = 24 * time.Hour
	retryMin = time.Hour
	minGap   = time.Minute
)

var (
	// ErrNoUpdate is returned by OpenRelease when no newer release is known.
	ErrNoUpdate = errors.New("no newer release is known")
	// ErrNoOpener is returned by OpenRelease when the shell gave no opener.
	ErrNoOpener = errors.New("no browser to open the release page in")
)

// Settings is the user's answer.
type Settings struct {
	// Enabled turns the daily check on.
	Enabled bool `json:"enabled"`
	// Prereleases includes prereleases in the check.
	Prereleases bool `json:"prereleases"`
}

// Status is what the UI shows.
type Status struct {
	// Supported is false for a build without a release version, which
	// never checks.
	Supported bool
	// Asked is false until the user answered.
	Asked bool
	Settings
	// Current is the build's version.
	Current string
	// Latest is the newer release, nil when none is known.
	Latest *Version
	// CheckedAt is the time of the last successful check, zero if none.
	CheckedAt time.Time
}

// Auditor writes the setting's audit event in the setting's transaction.
type Auditor interface {
	AppendTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// Config holds a Service's dependencies.
type Config struct {
	DB    *sql.DB
	Audit Auditor
	// Current is the build's version, as the release build stamps it.
	Current string
	// Open opens a URL in the default browser (desktop.OpenReleasePage).
	Open   func(string) error
	Logger *slog.Logger
}

// Service checks for updates when the user said yes, and keeps the
// result in memory.
type Service struct {
	db      *sql.DB
	audit   Auditor
	open    func(string) error
	logger  *slog.Logger
	current Version
	// supported is false when Current is not strict SemVer.
	supported bool
	check     *checker
	kick      chan struct{}
	now       func() time.Time
	// interval, retryMin and minGap are the constants, shortened in tests.
	interval, retryMin, minGap time.Duration

	mu        sync.Mutex
	latest    *Version
	checkedAt time.Time
}

// New returns a Service. Run starts its checks.
func New(cfg Config) *Service {
	s := &Service{db: cfg.DB, audit: cfg.Audit, open: cfg.Open, logger: cfg.Logger, check: newChecker(),
		kick: make(chan struct{}, 1), now: time.Now, interval: interval, retryMin: retryMin, minGap: minGap}
	if v, err := ParseVersion(cfg.Current); err == nil {
		s.current, s.supported = v, true
	}
	return s
}

// settings reads the stored answer. A value that does not decode counts as
// answered and off: nothing is checked on a value nobody wrote.
func (s *Service) settings(ctx context.Context) (Settings, bool, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM instance_settings WHERE key = ?`, settingKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Settings{}, false, nil
	}
	if err != nil {
		return Settings{}, false, fmt.Errorf("reading the update setting: %w", err)
	}
	var v Settings
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return Settings{}, true, nil
	}
	return v, true, nil
}

// Status returns the setting and the last result. A result is shown only
// while the check is on, and a prerelease only while prereleases are.
func (s *Service) Status(ctx context.Context) (Status, error) {
	v, asked, err := s.settings(ctx)
	if err != nil {
		return Status{}, err
	}
	st := Status{Supported: s.supported, Asked: asked, Settings: v}
	if s.supported {
		st.Current = s.current.String()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if v.Enabled && s.supported {
		st.CheckedAt = s.checkedAt
		if s.latest != nil && (v.Prereleases || !s.latest.Prerelease()) {
			l := *s.latest
			st.Latest = &l
		}
	}
	return st, nil
}

// Set stores the user's answer on behalf of actorID, audited in the same
// transaction, and wakes the checker.
func (s *Service) Set(ctx context.Context, actorID string, v Settings) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encoding the update setting: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storing the update setting: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO instance_settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
		settingKey, string(raw)); err != nil {
		return fmt.Errorf("storing the update setting: %w", err)
	}
	if err := s.audit.AppendTx(ctx, tx, audit.Event{UserID: actorID, Target: "instance", Action: ActionSettings,
		Result: "success", Details: map[string]any{"enabled": v.Enabled, "prereleases": v.Prereleases}}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storing the update setting: %w", err)
	}
	select {
	case s.kick <- struct{}{}:
	default:
	}
	return nil
}

// OpenRelease opens the newer release's page in the default browser. The
// URL is rebuilt from the version and checked again here; no URL from the
// response is used (T8.D6 Decision 4).
func (s *Service) OpenRelease(ctx context.Context) error {
	st, err := s.Status(ctx)
	if err != nil {
		return err
	}
	if st.Latest == nil {
		return ErrNoUpdate
	}
	if s.open == nil {
		return ErrNoOpener
	}
	u := ReleaseURL(*st.Latest)
	if !ValidReleaseURL(u) {
		return fmt.Errorf("refusing release URL for %s", st.Latest)
	}
	return s.open(u)
}

// Run checks at start and then once a day while the setting is on, and
// after a failure in 1 h, doubling to a day. A change of the setting
// checks at once, but not sooner than a minute after the last attempt.
// It returns when ctx ends. A build without a release version never
// checks.
func (s *Service) Run(ctx context.Context) {
	if !s.supported {
		return
	}
	var last time.Time // the last attempt
	delay := time.Duration(0)
	failures := 0
	for {
		v, _, err := s.settings(ctx)
		var timer *time.Timer
		var fire <-chan time.Time
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// Read again later: a transient error must not end the checks
			// for the session (security review, low).
			s.logger.Warn("update check: reading the setting", "err", err)
			timer = time.NewTimer(s.retryMin)
			fire = timer.C
		} else if v.Enabled {
			if last.IsZero() || !s.now().Before(last.Add(delay)) {
				last = s.now()
				if err := s.checkOnce(ctx, v.Prereleases); err != nil {
					if ctx.Err() != nil {
						return
					}
					failures++
					delay = backoff(s.retryMin, s.interval, failures)
					s.logger.Warn("update check failed", "err", err, "retry_in", delay.String())
				} else {
					failures = 0
					delay = s.interval
				}
			}
			timer = time.NewTimer(max(last.Add(delay).Sub(s.now()), 0))
			fire = timer.C
		}
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-s.kick:
			if !last.IsZero() {
				delay = min(delay, s.minGap)
			}
		case <-fire:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// backoff is base doubled for each failure after the first, capped at
// limit.
func backoff(base, limit time.Duration, failures int) time.Duration {
	d := base
	for i := 1; i < failures && d < limit; i++ {
		d *= 2
	}
	return min(d, limit)
}

// checkOnce runs one check and keeps its result.
func (s *Service) checkOnce(ctx context.Context, prereleases bool) error {
	v, found, err := s.check.latest(ctx, prereleases)
	if err != nil {
		return err
	}
	var newer *Version
	if found && v.Compare(s.current) > 0 {
		newer = &v
	}
	s.mu.Lock()
	s.latest, s.checkedAt = newer, s.now()
	s.mu.Unlock()
	if newer != nil {
		s.logger.Info("update check: a newer release exists", "current", s.current.String(), "latest", newer.String())
	} else {
		s.logger.Info("update check: up to date", "current", s.current.String())
	}
	return nil
}
