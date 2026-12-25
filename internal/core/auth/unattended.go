package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrInactive means that the account may not act now, also not through something that
// runs without it.
var ErrInactive = errors.New("the account is disabled, must change its password, or was not used for a long time")

// unusedFor is how long an account from a directory or sign-in provider may go
// without a sign-in before nothing runs for it any more: nobody tells
// Lumarack that it was closed there (R0.17, T202, T207).
const unusedFor = 30 * 24 * time.Hour

// Unattended reports whether something may run on behalf of userID while they
// are not there: checks for alerts, and schedules. What they may do is rbac's
// question, asked beside this one.
func (s *Service) Unattended(ctx context.Context, userID string) error {
	var disabled, change, external bool
	var at sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT u.disabled, u.password_change_required, u.external_provider IS NOT NULL, i.at FROM users u
		LEFT JOIN user_signins i ON i.user_id = u.id WHERE u.id = ?`, userID).Scan(&disabled, &change, &external, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInactive
	}
	if err != nil {
		return fmt.Errorf("reading the account: %w", err)
	}
	if disabled || change {
		return ErrInactive
	}
	if external {
		last, err := parseTime(at.String)
		if err != nil || s.now().Sub(last) > unusedFor {
			return ErrInactive
		}
	}
	return nil
}
