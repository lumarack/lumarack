package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/id"
)

// External sign-in (T10.3b). The OIDC flow in internal/core/oidc verifies
// the ID token; these methods are the account side: a session for a linked
// identity, a provisioned user, and a link made by the signed-in user.

// Sentinel errors of external sign-in.
var (
	// ErrUnknownIdentity: no user is linked to the identity.
	ErrUnknownIdentity = errors.New("no user is linked to this identity")
	// ErrIssuerChanged: the identity's provider is linked, but to another
	// issuer; an admin must relink.
	ErrIssuerChanged = errors.New("the identity provider's issuer changed since the link")
	// ErrDisabled: the linked user is disabled.
	ErrDisabled = errors.New("user is disabled")
	// ErrAlreadyLinked: the user already has an identity; only an admin
	// replaces it.
	ErrAlreadyLinked = errors.New("user already has a linked identity")
)

// ActionUserProvision is the event of a user created at first sign-in.
const ActionUserProvision = "user.provision"

// LoginExternal starts the session of the user linked to identity (provider,
// issuer and subject, as the provider's verified ID token gave them), exactly
// the session a password login gives. The lookup, the checks and the session
// share one transaction, so a disable, unlink or relink that commits first
// wins. It returns ErrUnknownIdentity, ErrIssuerChanged or ErrDisabled; the
// caller audits the outcome.
func (s *Service) LoginExternal(ctx context.Context, identity Identity, ip string) (string, Session, error) {
	if err := identity.Validate(); err != nil {
		return "", Session{}, ErrUnknownIdentity
	}
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return "", Session{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", Session{}, fmt.Errorf("starting session: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	row := tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users u
		WHERE u.external_provider = ? AND u.external_subject = ?`, identity.Provider, identity.Subject)
	user, err := scanUser(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return "", Session{}, ErrUnknownIdentity
	}
	if err != nil {
		return "", Session{}, fmt.Errorf("reading user: %w", err)
	}
	if user.External == nil || user.External.Issuer != identity.Issuer {
		return "", Session{}, ErrIssuerChanged
	}
	if user.Disabled {
		return "", Session{}, ErrDisabled
	}
	token, sess, err := s.insertSession(ctx, tx, policy, user, ip)
	if err != nil {
		return "", Session{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", Session{}, fmt.Errorf("starting session: %w", err)
	}
	return token, sess, nil
}

// ProvisionExternal creates the user of identity at its first sign-in, with
// no password, no memberships and no admin rights, marked with its provider
// and subject (T10.3 decision 3). A username that is invalid or taken is
// refused (ErrInvalidUsername, ErrUsernameTaken), never linked to the
// existing user; an identity that is linked already, ErrIdentityTaken. The
// user and its user.provision event commit together.
func (s *Service) ProvisionExternal(ctx context.Context, identity Identity, username string) (User, error) {
	if err := identity.Validate(); err != nil {
		return User{}, err
	}
	if !usernamePattern.MatchString(username) {
		return User{}, ErrInvalidUsername
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, fmt.Errorf("provisioning user: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var taken, linked int
	if err := tx.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM users WHERE username = ?),
		(SELECT count(*) FROM users WHERE external_provider = ? AND external_subject = ?)`,
		username, identity.Provider, identity.Subject).Scan(&taken, &linked); err != nil {
		return User{}, fmt.Errorf("provisioning user: %w", err)
	}
	if linked > 0 {
		return User{}, ErrIdentityTaken
	}
	if taken > 0 {
		return User{}, ErrUsernameTaken
	}
	u := User{ID: id.New(), Username: username, External: &identity}
	if _, err := tx.ExecContext(ctx, `INSERT INTO users (id, username, password_hash, instance_admin,
		external_provider, external_issuer, external_subject) VALUES (?, ?, '', 0, ?, ?, ?)`,
		u.ID, u.Username, identity.Provider, identity.Issuer, identity.Subject); err != nil {
		return User{}, fmt.Errorf("provisioning user: %w", err)
	}
	ev := audit.Event{Target: "user:" + u.ID, Action: ActionUserProvision, Result: "success",
		Details: map[string]any{"provider": identity.Provider, "subject": identity.Subject, "username": username}}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return User{}, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("provisioning user: %w", err)
	}
	return u, nil
}

// VerifyPassword checks userID's current password, at the cost of a login
// (Argon2id, also for an account without a password) and without starting a
// session. It returns ErrInvalidCredentials when it does not match. The
// caller throttles it like a login.
func (s *Service) VerifyPassword(ctx context.Context, userID string, password []byte) error {
	if len(password) > MaxPasswordLen {
		// Refused like Login and ChangePassword do, never truncated, at the
		// cost of an attempt.
		if _, err := s.verifyPassword(ctx, "", password[:MaxPasswordLen]); err != nil {
			return err
		}
		return ErrInvalidCredentials
	}
	_, hash, err := s.userWhere(ctx, `id = ?`, userID)
	if errors.Is(err, ErrNotFound) {
		hash = ""
	} else if err != nil {
		return err
	}
	ok, err := s.verifyPassword(ctx, hash, password)
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidCredentials
	}
	return nil
}

// LinkOwnIdentity links userID, who confirmed it themself in the session
// sessionRef, to identity. That session must still exist in the transaction,
// so an enrolment that ended it wins. It
// never replaces a link (ErrAlreadyLinked; an admin relinks) and never moves
// an identity linked to another user (ErrIdentityTaken); a disabled user
// links nothing (ErrDisabled). The link and its user.link event (self) commit
// together; refusals are audited.
func (s *Service) LinkOwnIdentity(ctx context.Context, userID, sessionRef string, identity Identity) error {
	ev := userEvent(ActionUserLink, userID, userID)
	if err := identity.Validate(); err != nil {
		return s.failed(ctx, ev, "invalid_identity", err)
	}
	ev.Details["provider"] = identity.Provider
	ev.Details["subject"] = identity.Subject
	ev.Details["self"] = true
	return s.internal(ctx, ev, s.linkOwn(ctx, &ev, userID, sessionRef, identity))
}

func (s *Service) linkOwn(ctx context.Context, ev *audit.Event, userID, sessionRef string, identity Identity) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("linking identity: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	t, err := readTarget(ctx, tx, userID)
	if errors.Is(err, ErrNotFound) {
		_ = tx.Rollback()
		return s.failed(ctx, *ev, "not_found", err)
	}
	if err != nil {
		return err
	}
	var disabled, other, live int
	if err := tx.QueryRowContext(ctx, `SELECT u.disabled, (SELECT count(*) FROM users
		WHERE external_provider = ? AND external_subject = ?),
		(SELECT count(*) FROM sessions WHERE id = ? AND user_id = u.id) FROM users u WHERE u.id = ?`,
		identity.Provider, identity.Subject, sessionRef, userID).Scan(&disabled, &other, &live); err != nil {
		return fmt.Errorf("linking identity: %w", err)
	}
	switch {
	case disabled == 1:
		_ = tx.Rollback()
		return s.failed(ctx, *ev, "disabled", ErrDisabled)
	case live == 0:
		_ = tx.Rollback()
		return s.failed(ctx, *ev, "session_ended", ErrSessionInvalid)
	case t.external != nil:
		_ = tx.Rollback()
		return s.failed(ctx, *ev, "already_linked", ErrAlreadyLinked)
	case other > 0:
		_ = tx.Rollback()
		return s.failed(ctx, *ev, "identity_taken", ErrIdentityTaken)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET external_provider = ?, external_issuer = ?,
		external_subject = ? WHERE id = ?`, identity.Provider, identity.Issuer, identity.Subject, userID); err != nil {
		return fmt.Errorf("linking identity: %w", err)
	}
	if err := s.audit.AppendTx(ctx, tx, *ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("linking identity: %w", err)
	}
	return nil
}
