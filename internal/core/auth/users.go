package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/id"
)

// Audit actions for user management by instance admins (T2.1c). Password
// resets by an admin use ActionPasswordReset with the admin as actor.
const (
	ActionUserCreate    = "user.create"
	ActionInstanceAdmin = "user.instance_admin"
)

var (
	// ErrSelf is returned for an admin reset of the caller's own password;
	// they use the password change instead.
	ErrSelf = errors.New("use the password change for your own account")
	// ErrLastAdmin is returned for demoting the only instance admin, which
	// would lock the instance out of its own administration.
	ErrLastAdmin = errors.New("the last instance admin cannot be demoted")
)

// failureAuditTimeout bounds writing a failure event after the request is
// gone.
const failureAuditTimeout = 5 * time.Second

// newOneTimePassword returns a random password for an admin to hand over
// once: 192 bits, base32 without padding.
func newOneTimePassword() string {
	raw := make([]byte, oneTimePasswordBytes)
	_, _ = rand.Read(raw)
	return oneTimeEncoding.EncodeToString(raw)
}

// Users returns every account, ordered by username.
func (s *Service) Users(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, username, instance_admin, password_change_required FROM users ORDER BY username`)
	if err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []User
	for rows.Next() {
		var (
			u             User
			admin, change int
		)
		if err := rows.Scan(&u.ID, &u.Username, &admin, &change); err != nil {
			return nil, fmt.Errorf("listing users: %w", err)
		}
		u.InstanceAdmin, u.PasswordChangeRequired = admin == 1, change == 1
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	return out, nil
}

// AdminCreateUser creates an account on behalf of actorID, an instance
// admin the caller has authorized, with a one-time password that is
// returned once and must be changed at first login (T1.6). The account and
// its user.create event commit together; refusals are audited as failures.
// New accounts are never instance admins: SetInstanceAdmin grants that.
func (s *Service) AdminCreateUser(ctx context.Context, actorID, username string) (string, User, error) {
	ev := userEvent(ActionUserCreate, actorID, "")
	otp, u, err := s.adminCreateUser(ctx, &ev, username)
	return otp, u, s.internal(ctx, ev, err)
}

func (s *Service) adminCreateUser(ctx context.Context, ev *audit.Event, username string) (string, User, error) {
	if !usernamePattern.MatchString(username) {
		return "", User{}, s.failed(ctx, *ev, "invalid_username", ErrInvalidUsername)
	}
	ev.Details["username"] = username
	otp := newOneTimePassword()
	hash, err := s.hash(ctx, []byte(otp))
	if err != nil {
		return "", User{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", User{}, fmt.Errorf("creating user: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var taken int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE username = ?`, username).Scan(&taken); err != nil {
		return "", User{}, fmt.Errorf("creating user: %w", err)
	}
	if taken > 0 {
		_ = tx.Rollback()
		return "", User{}, s.failed(ctx, *ev, "username_taken", ErrUsernameTaken)
	}
	u := User{ID: id.New(), Username: username, PasswordChangeRequired: true}
	if _, err := tx.ExecContext(ctx, `INSERT INTO users (id, username, password_hash, instance_admin,
		password_change_required) VALUES (?, ?, ?, 0, 1)`, u.ID, u.Username, hash); err != nil {
		return "", User{}, fmt.Errorf("creating user: %w", err)
	}
	ev.Target = "user:" + u.ID
	if err := s.audit.AppendTx(ctx, tx, *ev); err != nil {
		return "", User{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", User{}, fmt.Errorf("creating user: %w", err)
	}
	return otp, u, nil
}

// AdminResetPassword is ResetPassword for an instance admin: it resets
// userID's password, ends their sessions and returns the one-time
// password, recording actorID as the actor. Admins cannot reset their own
// password (ErrSelf); they use the password change.
func (s *Service) AdminResetPassword(ctx context.Context, actorID, userID string) (string, User, error) {
	ev := userEvent(ActionPasswordReset, actorID, userID)
	if actorID == userID {
		return "", User{}, s.failed(ctx, ev, "self", ErrSelf)
	}
	otp := newOneTimePassword()
	hash, err := s.hash(ctx, []byte(otp))
	if err != nil {
		return "", User{}, s.internal(ctx, ev, err)
	}
	user, err := s.applyReset(ctx, `id = ?`, userID, hash, ev)
	if errors.Is(err, ErrNotFound) {
		return "", User{}, s.failed(ctx, ev, "not_found", err)
	}
	if err != nil {
		return "", User{}, s.internal(ctx, ev, err)
	}
	return otp, user, nil
}

// SetInstanceAdmin grants or removes instance admin rights. Removing them
// ends every session of the user in the same transaction as the change and
// its user.instance_admin event (T4). The last instance admin cannot be
// demoted (ErrLastAdmin), so the instance cannot lock itself out.
func (s *Service) SetInstanceAdmin(ctx context.Context, actorID, userID string, admin bool) error {
	ev := userEvent(ActionInstanceAdmin, actorID, userID)
	ev.Details["instance_admin"] = admin
	return s.internal(ctx, ev, s.setInstanceAdmin(ctx, &ev, userID, admin))
}

func (s *Service) setInstanceAdmin(ctx context.Context, ev *audit.Event, userID string, admin bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("setting instance admin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var was int
	err = tx.QueryRowContext(ctx, `SELECT instance_admin FROM users WHERE id = ?`, userID).Scan(&was)
	if errors.Is(err, sql.ErrNoRows) {
		_ = tx.Rollback()
		return s.failed(ctx, *ev, "not_found", ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("setting instance admin: %w", err)
	}
	ev.Details["previous"] = was == 1
	demote := !admin && was == 1
	if demote {
		// The transaction holds the write lock (_txlock=immediate), so
		// two demotions cannot both see two admins.
		var admins int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE instance_admin = 1`).Scan(&admins); err != nil {
			return fmt.Errorf("setting instance admin: %w", err)
		}
		if admins <= 1 {
			_ = tx.Rollback()
			return s.failed(ctx, *ev, "last_admin", ErrLastAdmin)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET instance_admin = ? WHERE id = ?`, boolInt(admin), userID); err != nil {
		return fmt.Errorf("setting instance admin: %w", err)
	}
	if demote {
		res, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
		if err != nil {
			return fmt.Errorf("ending sessions: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("ending sessions: %w", err)
		}
		ev.Details["sessions_ended"] = n
	}
	if err := s.audit.AppendTx(ctx, tx, *ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("setting instance admin: %w", err)
	}
	return nil
}

// userEvent builds the success event of a user management action by
// actorID on userID (empty while unknown).
func userEvent(action, actorID, userID string) audit.Event {
	ev := audit.Event{UserID: auditID(actorID), Target: "user", Action: action, Result: "success",
		Details: map[string]any{"actor": auditID(actorID)}}
	if userID != "" {
		ev.Target = "user:" + auditID(userID)
	}
	return ev
}

// auditID returns v, or "invalid" if the audit log would reject it.
func auditID(v string) string {
	if len(v) > 64 || !utf8.ValidString(v) {
		return "invalid"
	}
	return v
}

// internal audits err, unless it is nil or a refusal that failed already
// audited, as a failure with reason "internal", never with the error text.
func (s *Service) internal(ctx context.Context, ev audit.Event, err error) error {
	for _, refusal := range []error{nil, ErrInvalidUsername, ErrUsernameTaken, ErrSelf, ErrNotFound, ErrLastAdmin, ErrNotAudited} {
		if errors.Is(err, refusal) {
			return err
		}
	}
	return s.failed(ctx, ev, "internal", err)
}

// failed audits a refused action with reason and returns cause, joined
// with ErrNotAudited if the event could not be written. The event is
// written even if the request's context is cancelled.
func (s *Service) failed(ctx context.Context, ev audit.Event, reason string, cause error) error {
	ev.Result = "failure"
	ev.Details["reason"] = reason
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := s.audit.Append(actx, ev); err != nil {
		return fmt.Errorf("%w (%w: %w)", cause, ErrNotAudited, err)
	}
	return cause
}
