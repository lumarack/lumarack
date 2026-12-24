package rbac

// The workspace requirement of two-factor login (T1.8 Decision 10). It is a
// property of the account, so it holds for every decision, whoever asks: a
// request, a recheck of an open terminal or a stored job.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lumarack/lumarack/internal/core/audit"
)

var (
	// ErrTOTPRequired means the workspace requires two-factor login and the
	// member's account has a password but none. It wraps ErrForbidden.
	ErrTOTPRequired = fmt.Errorf("%w: the workspace requires two-factor login", ErrForbidden)
	// ErrEnrolFirst means the account turning the requirement on would be refused
	// by it.
	ErrEnrolFirst = errors.New("enable two-factor login on your own account first")
)

// ActionRequireTOTP is the audit action for changing the requirement.
const ActionRequireTOTP = "workspace.require_totp"

// lacksFactor is true for an account with a password, here or in the
// directory, and no second factor (u is the users table). A single sign-on
// provider owns the second factor of an account without a password; the
// desktop's local user signs in nowhere.
const lacksFactor = `(u.password_hash <> '' OR u.external_provider IS 'directory') AND u.totp_secret_ref IS NULL`

// secondFactor refuses a member of workspaceID who must enrol first. Callers
// have established the membership, so it tells a stranger nothing.
func (s *Service) secondFactor(ctx context.Context, userID, workspaceID string) error {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM workspaces w JOIN users u
		WHERE w.id = ? AND u.id = ? AND w.require_totp = 1 AND `+lacksFactor, workspaceID, userID).Scan(&n); err != nil {
		return fmt.Errorf("reading two-factor requirement: %w", err)
	}
	if n != 0 {
		return ErrTOTPRequired
	}
	return nil
}

// anySecondFactor refuses the events of every workspace to an account that a
// workspace's own requirement would keep out (T177).
func (s *Service) anySecondFactor(ctx context.Context, userID string) error {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM users u WHERE u.id = ? AND (`+lacksFactor+`)
		AND EXISTS (SELECT 1 FROM workspaces WHERE require_totp = 1)`, userID).Scan(&n); err != nil {
		return fmt.Errorf("reading two-factor requirement: %w", err)
	}
	if n != 0 {
		return ErrTOTPRequired
	}
	return nil
}

// RequireTOTP reports whether the workspace requires two-factor login, or
// ErrNotFound.
func (s *Service) RequireTOTP(ctx context.Context, workspaceID string) (bool, error) {
	var on int
	err := s.db.QueryRowContext(ctx, `SELECT require_totp FROM workspaces WHERE id = ?`, workspaceID).Scan(&on)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, fmt.Errorf("reading two-factor requirement: %w", err)
	}
	return on == 1, nil
}

// SetRequireTOTP turns the workspace's requirement on or off on behalf of
// actorID, whom the caller has authorized. Turning it on is refused with
// ErrEnrolFirst when actorID's own account would be refused by it, so an
// admin cannot lock themself out. The change and its event commit together;
// refusals are audited.
func (s *Service) SetRequireTOTP(ctx context.Context, actorID, workspaceID string, on bool) error {
	ev := audit.Event{UserID: auditID(actorID), WorkspaceID: auditID(workspaceID),
		Target: "workspace:" + auditID(workspaceID), Action: ActionRequireTOTP, Result: "success",
		Details: map[string]any{"required": on}}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return s.auditFailure(ctx, ev, fmt.Errorf("starting transaction: %w", err))
	}
	defer func() { _ = tx.Rollback() }()
	fail := func(err error) error {
		_ = tx.Rollback()
		return s.auditFailure(ctx, ev, err)
	}
	var previous int
	err = tx.QueryRowContext(ctx, `SELECT require_totp FROM workspaces WHERE id = ?`, workspaceID).Scan(&previous)
	if errors.Is(err, sql.ErrNoRows) {
		return fail(ErrNotFound)
	}
	if err != nil {
		return fail(fmt.Errorf("reading workspace: %w", err))
	}
	ev.Details["previous"] = previous == 1
	if on {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users u WHERE u.id = ? AND `+lacksFactor, actorID).
			Scan(&n); err != nil {
			return fail(fmt.Errorf("reading user: %w", err))
		}
		if n != 0 {
			return fail(ErrEnrolFirst)
		}
	}
	value := 0
	if on {
		value = 1
	}
	if _, err := tx.ExecContext(ctx, `UPDATE workspaces SET require_totp = ? WHERE id = ?`, value, workspaceID); err != nil {
		return fail(fmt.Errorf("storing two-factor requirement: %w", err))
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return s.auditFailure(ctx, ev, fmt.Errorf("storing two-factor requirement: %w", err))
	}
	return nil
}

// RequiringWorkspace is a workspace that requires two-factor login.
type RequiringWorkspace struct {
	ID, Name string
}

// TOTPRequiredBy returns userID's workspaces that require two-factor login.
func (s *Service) TOTPRequiredBy(ctx context.Context, userID string) ([]RequiringWorkspace, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT w.id, w.name FROM effective_memberships m JOIN workspaces w ON w.id = m.workspace_id
		WHERE m.user_id = ? AND w.require_totp = 1 ORDER BY w.name`, userID)
	if err != nil {
		return nil, fmt.Errorf("listing workspaces: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []RequiringWorkspace
	for rows.Next() {
		var w RequiringWorkspace
		if err := rows.Scan(&w.ID, &w.Name); err != nil {
			return nil, fmt.Errorf("listing workspaces: %w", err)
		}
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing workspaces: %w", err)
	}
	return out, nil
}
