package auth

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base32"
	"errors"
	"fmt"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// Audit actions for password recovery and change.
const (
	// ActionPasswordReset: `lumarack admin reset-password` (T1.6).
	ActionPasswordReset = "user.password_reset"
	// ActionPasswordChange: a user changed their own password. The HTTP
	// layer reports refused and failed attempts under the same action.
	ActionPasswordChange = "auth.password_change"
)

// ErrSamePassword is returned when the new password equals the current one.
var ErrSamePassword = errors.New("new password must differ from the current one")

// ErrPasswordChanged is returned when the password was reset or changed
// while ChangePassword ran; nothing was changed.
var ErrPasswordChanged = errors.New("password was changed by someone else meanwhile")

// oneTimePasswordBytes is the entropy of a reset password: 192 bits.
const oneTimePasswordBytes = 24

// oneTimeEncoding has no 0, 1, 8 or 9 to mistype, and no padding.
var oneTimeEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// ResetPassword gives username a new random password and returns it, for
// the operator to hand over once. The caller must not log or store it. In
// one transaction it replaces the hash, requires a password change, ends
// every session of the user and writes the audit event. It is for the local
// admin CLI (boundary B6): it does no authorization, and the event has no
// acting user. Invalid and unknown usernames are audited as failures.
func (s *Service) ResetPassword(ctx context.Context, username string) (string, User, error) {
	if !usernamePattern.MatchString(username) {
		return "", User{}, s.resetFailed(ctx, "invalid_username", ErrInvalidUsername)
	}
	otp := newOneTimePassword()
	hash, err := s.hash(ctx, []byte(otp))
	if err != nil {
		return "", User{}, err
	}
	ev := audit.Event{Target: "user", Action: ActionPasswordReset, Result: "success",
		Details: map[string]any{"actor": "cli"}}
	user, err := s.applyReset(ctx, `username = ?`, username, hash, ev, false)
	if errors.Is(err, ErrNotFound) {
		return "", User{}, s.resetFailed(ctx, "not_found", err)
	}
	if err != nil {
		return "", User{}, err
	}
	return otp, user, nil
}

// applyReset runs the reset transaction for the user matching cond (a
// constant) and arg, writing ev with the user as target. It returns
// ErrNotFound, after rolling back, for an unknown user.
func (s *Service) applyReset(ctx context.Context, cond, arg, hash string, ev audit.Event, refuseSSOOnly bool) (User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, fmt.Errorf("resetting password: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users u WHERE u.`+cond, arg).Scan) // #nosec G202 -- cond is a constant from this package
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("resetting password: %w", err)
	}
	// An admin cannot give an SSO-only user a password while the link
	// stands: they clear it first (T10.3 decision 4). The CLI can (B6).
	if refuseSSOOnly && u.External != nil && !u.HasPassword {
		return User{}, ErrSSOOnly
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET password_hash = ?, password_change_required = 1 WHERE id = ?`, hash, u.ID); err != nil {
		return User{}, fmt.Errorf("resetting password: %w", err)
	}
	u.PasswordChangeRequired, u.HasPassword = true, true
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, u.ID); err != nil {
		return User{}, fmt.Errorf("ending sessions: %w", err)
	}
	ev.Target = "user:" + u.ID
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return User{}, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("resetting password: %w", err)
	}
	return u, nil
}

// resetFailed audits a refused reset and returns cause, joined with
// ErrNotAudited if the event could not be written. The username is not
// recorded: it may be anything the operator typed.
func (s *Service) resetFailed(ctx context.Context, reason string, cause error) error {
	if err := s.audit.Append(ctx, audit.Event{Target: "user", Action: ActionPasswordReset, Result: "failure",
		Details: map[string]any{"actor": "cli", "reason": reason}}); err != nil {
		return fmt.Errorf("%w (%w: %w)", cause, ErrNotAudited, err)
	}
	return cause
}

// ChangePassword replaces userID's password after checking the current one,
// for the user themself. In one transaction it sets the new hash, clears
// "password change required", ends every session of the user, starts a new
// one and writes the success event; it returns the new session's token. The
// new session takes the place of the one that asks (sessionRef): it keeps how
// that one signed in, the directory's recheck and its end, so that a password
// change never makes a session last longer (T169). ErrSessionInvalid if that
// one has ended meanwhile. A wrong current password returns ErrInvalidCredentials and is not audited
// here: the HTTP layer throttles and reports failed attempts.
func (s *Service) ChangePassword(ctx context.Context, userID, sessionRef string, current, next []byte, ip string) (string, Session, error) {
	if err := checkPassword(next); err != nil {
		return "", Session{}, err
	}
	if len(current) > MaxPasswordLen {
		return "", Session{}, ErrInvalidCredentials
	}
	user, oldHash, err := s.userWhere(ctx, `id = ?`, userID)
	if errors.Is(err, ErrNotFound) {
		return "", Session{}, ErrInvalidCredentials
	}
	if err != nil {
		return "", Session{}, err
	}
	// Read before the slow hashing: an enrolment or TOTP reset meanwhile
	// ends the caller's session, so no new one may follow (T95).
	var factor sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT totp_secret_ref FROM users WHERE id = ?`, userID).Scan(&factor); err != nil {
		return "", Session{}, fmt.Errorf("changing password: %w", err)
	}
	ok, err := s.verifyPassword(ctx, oldHash, current)
	if err != nil {
		return "", Session{}, err
	}
	if !ok {
		return "", Session{}, ErrInvalidCredentials
	}
	if bytes.Equal(current, next) {
		return "", Session{}, ErrSamePassword
	}
	if s.afterVerify != nil {
		s.afterVerify()
	}
	newHash, err := s.hash(ctx, next)
	if err != nil {
		return "", Session{}, err
	}
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return "", Session{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", Session{}, fmt.Errorf("changing password: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// Only if the hash is still the one verified above: a reset or another
	// change in between wins, and this attempt fails.
	res, err := tx.ExecContext(ctx,
		`UPDATE users SET password_hash = ?, password_change_required = 0
		WHERE id = ? AND password_hash = ? AND totp_secret_ref IS ?`,
		newHash, userID, oldHash, factor)
	if err != nil {
		return "", Session{}, fmt.Errorf("changing password: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return "", Session{}, fmt.Errorf("changing password: %w", err)
	} else if n == 0 {
		return "", Session{}, ErrPasswordChanged
	}
	open, live, err := sessionOpening(ctx, tx, sessionRef, userID)
	if err != nil {
		return "", Session{}, err
	}
	if !live {
		return "", Session{}, ErrSessionInvalid
	}
	var begun, end string
	if err := tx.QueryRowContext(ctx, `SELECT created_at, expires_at FROM sessions WHERE id = ?`, sessionRef).Scan(&begun, &end); err != nil {
		return "", Session{}, fmt.Errorf("reading session: %w", err)
	}
	if open.until, err = parseTime(end); err != nil {
		return "", Session{}, fmt.Errorf("reading session: %w", err)
	}
	createdAt, err := parseTime(begun)
	if err != nil {
		return "", Session{}, fmt.Errorf("reading session: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
		return "", Session{}, fmt.Errorf("ending sessions: %w", err)
	}
	user.PasswordChangeRequired = false
	token, sess, err := s.insertSession(ctx, tx, policy, user, ip, open)
	if err != nil {
		return "", Session{}, err
	}
	// The maximum counts from the sign-in, also one shortened since.
	if _, err := tx.ExecContext(ctx, `UPDATE sessions SET created_at = ? WHERE id = ?`, begun, tokenHash(token)); err != nil {
		return "", Session{}, fmt.Errorf("starting session: %w", err)
	}
	sess.CreatedAt = createdAt
	if err := s.audit.AppendTx(ctx, tx, audit.Event{UserID: userID, Target: "user:" + userID,
		Action: ActionPasswordChange, Result: "success", Details: map[string]any{"ip": truncate(ip, 64)}}); err != nil {
		return "", Session{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", Session{}, fmt.Errorf("changing password: %w", err)
	}
	return token, sess, nil
}
