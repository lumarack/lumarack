package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// SessionPolicy sets how long sessions live.
type SessionPolicy struct {
	// Idle ends a session after this long without activity.
	Idle time.Duration
	// Max ends a session this long after login, whatever the activity.
	Max time.Duration
}

// Session policy defaults and bounds.
var (
	DefaultSessionPolicy = SessionPolicy{Idle: time.Hour, Max: 12 * time.Hour}

	minIdle, maxIdle = 15 * time.Minute, 24 * time.Hour
	minMax, maxMax   = time.Hour, 30 * 24 * time.Hour
)

// SessionPolicyPresets are offered by the settings screen.
var SessionPolicyPresets = []SessionPolicy{
	{Idle: 30 * time.Minute, Max: 8 * time.Hour},
	DefaultSessionPolicy,
	{Idle: 8 * time.Hour, Max: 24 * time.Hour},
}

// Validate checks the policy against the bounds.
func (p SessionPolicy) Validate() error {
	if p.Idle < minIdle || p.Idle > maxIdle || p.Max < minMax || p.Max > maxMax || p.Idle > p.Max {
		return ErrInvalidPolicy
	}
	return nil
}

const policyKey = "session_policy"

type policyJSON struct {
	IdleSeconds int64 `json:"idle_seconds"`
	MaxSeconds  int64 `json:"max_seconds"`
}

// SessionPolicy returns the stored policy, or the default if none is set.
// A stored policy outside the bounds falls back to the default.
func (s *Service) SessionPolicy(ctx context.Context) (SessionPolicy, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM instance_settings WHERE key = ?`, policyKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultSessionPolicy, nil
	}
	if err != nil {
		return SessionPolicy{}, fmt.Errorf("reading session policy: %w", err)
	}
	var j policyJSON
	if err := json.Unmarshal([]byte(raw), &j); err != nil {
		return DefaultSessionPolicy, nil
	}
	// Bound the seconds before converting, so a huge stored value cannot
	// overflow into the valid range.
	maxSeconds := int64(maxMax / time.Second)
	if j.IdleSeconds <= 0 || j.IdleSeconds > maxSeconds || j.MaxSeconds <= 0 || j.MaxSeconds > maxSeconds {
		return DefaultSessionPolicy, nil
	}
	p := SessionPolicy{Idle: time.Duration(j.IdleSeconds) * time.Second, Max: time.Duration(j.MaxSeconds) * time.Second}
	if p.Validate() != nil {
		return DefaultSessionPolicy, nil
	}
	return p, nil
}

// ActionSessionPolicy is the audit action for a session policy change.
const ActionSessionPolicy = "instance.session_policy"

// SetSessionPolicy stores a new policy on behalf of actorID. It applies to
// existing sessions too: they end when the stricter of their original and
// the new limits is hit. The change and its audit event commit together; a
// rejected policy is audited as a failure.
func (s *Service) SetSessionPolicy(ctx context.Context, actorID string, p SessionPolicy) error {
	ev := audit.Event{UserID: actorID, Target: "instance", Action: ActionSessionPolicy, Result: "success",
		Details: map[string]any{"idle_seconds": int64(p.Idle / time.Second), "max_seconds": int64(p.Max / time.Second)}}
	if err := p.Validate(); err != nil {
		ev.Result = "failure"
		if aerr := s.audit.Append(ctx, ev); aerr != nil {
			return errors.Join(err, aerr)
		}
		return err
	}
	raw, err := json.Marshal(policyJSON{IdleSeconds: int64(p.Idle / time.Second), MaxSeconds: int64(p.Max / time.Second)})
	if err != nil {
		return fmt.Errorf("encoding session policy: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storing session policy: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO instance_settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
		policyKey, string(raw)); err != nil {
		return fmt.Errorf("storing session policy: %w", err)
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storing session policy: %w", err)
	}
	return nil
}
