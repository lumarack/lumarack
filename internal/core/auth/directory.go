package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// Sign-in with an LDAP directory or Active Directory (R0.13, T168, T169).
// internal/core/directory checks the password there; these methods are the
// account side. Unlike a single sign-on provider the directory has only a
// password, so the account's second factor counts here.

// How a session was opened.
const (
	ViaPassword  = "password"
	ViaOIDC      = "oidc"
	ViaDirectory = "directory"
)

const (
	// ProviderDirectory is Identity.Provider of a directory account; no
	// single sign-on provider may be named so.
	ProviderDirectory = "directory"
	// DirectoryIssuerPrefix begins Identity.Issuer of one, followed by the
	// random name of the configuration it was linked with.
	DirectoryIssuerPrefix = "directory:"
)

// ActionDirectoryEnd is the event of sessions ended because the directory no
// longer confirms their user.
const ActionDirectoryEnd = "auth.directory_end"

// opening is how a session starts. Until and RecheckBy are zero when the
// policy alone limits it.
type opening struct {
	via string
	// until ends the session at the latest.
	until time.Time
	// recheckBy ends it unless the directory confirmed the user before.
	recheckBy time.Time
}

// DirectoryLimits bound a session opened through the directory. One of them
// is set: Until without a service account to ask again, RecheckBy with one.
type DirectoryLimits struct{ Until, RecheckBy time.Time }

// ErrDirectoryUnavailable means the directory gave no answer about a
// password.
var ErrDirectoryUnavailable = errors.New("the directory cannot be asked now")

// DirectoryVerifier checks the password of user's directory account
// (User.External) again. It returns ErrInvalidCredentials when it is wrong
// and ErrDirectoryUnavailable without an answer.
type DirectoryVerifier func(ctx context.Context, user User, password []byte) error

// SetDirectoryVerifier lets an account whose only password is the
// directory's change its second factor. It is called once, before serving.
func (s *Service) SetDirectoryVerifier(v DirectoryVerifier) { s.directory = v }

func isDirectory(i *Identity) bool { return i != nil && i.Provider == ProviderDirectory }

// credential names what a password check proved, for comparing it with the
// account later: the hash, or the directory account.
func credential(user User, hash string) string {
	if hash == "" && isDirectory(user.External) {
		return "\x00" + user.External.Issuer + "\x00" + user.External.Subject
	}
	return hash
}

// ExternalUser returns the user linked to identity, or ErrUnknownIdentity,
// ErrIssuerChanged or ErrDisabled.
func (s *Service) ExternalUser(ctx context.Context, identity Identity) (User, error) {
	return externalUser(ctx, s.db, identity)
}

func externalUser(ctx context.Context, q queryRower, identity Identity) (User, error) {
	if identity.Validate() != nil {
		return User{}, ErrUnknownIdentity
	}
	user, err := scanUser(q.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users u
		WHERE u.external_provider = ? AND u.external_subject = ?`, identity.Provider, identity.Subject).Scan)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return User{}, ErrUnknownIdentity
	case err != nil:
		return User{}, fmt.Errorf("reading user: %w", err)
	case user.External == nil || user.External.Issuer != identity.Issuer:
		return User{}, ErrIssuerChanged
	case user.Disabled:
		return User{}, ErrDisabled
	}
	return user, nil
}

// LoginDirectory starts the session of the user linked to identity, whose
// password the directory has just accepted, or, for an account with a second
// factor, a pending login for CompleteLogin. The password login policy does
// not apply: it is about passwords kept here.
func (s *Service) LoginDirectory(ctx context.Context, identity Identity, limits DirectoryLimits, ip string) (LoginResult, error) {
	open := opening{via: ViaDirectory, until: limits.Until, recheckBy: limits.RecheckBy}
	if identity.Provider != ProviderDirectory || open.until.IsZero() == open.recheckBy.IsZero() {
		return LoginResult{}, ErrUnknownIdentity
	}
	policy, err := s.SessionPolicy(ctx)
	if err != nil {
		return LoginResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return LoginResult{}, fmt.Errorf("starting session: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	user, err := externalUser(ctx, tx, identity)
	if err != nil {
		return LoginResult{}, err
	}
	if user.TOTPEnabled {
		_ = tx.Rollback()
		challenge, err := s.addPending(ctx, user, "", &open)
		if err != nil {
			return LoginResult{}, err
		}
		return LoginResult{Challenge: challenge}, nil
	}
	token, sess, err := s.insertSession(ctx, tx, policy, user, ip, open)
	if err != nil {
		return LoginResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return LoginResult{}, fmt.Errorf("starting session: %w", err)
	}
	return LoginResult{Token: token, Session: sess}, nil
}

// DirectoryUser is a user with a session opened through the directory.
type DirectoryUser struct {
	UserID   string
	Identity Identity
}

// DirectorySessions lists the users with such sessions.
func (s *Service) DirectorySessions(ctx context.Context) ([]DirectoryUser, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT u.id, ifnull(u.external_provider, ''), ifnull(u.external_issuer, ''),
		ifnull(u.external_subject, '') FROM users u
		WHERE EXISTS (SELECT 1 FROM sessions s WHERE s.user_id = u.id AND s.via = 'directory')
		ORDER BY (SELECT min(ifnull(s.recheck_by, s.expires_at)) FROM sessions s WHERE s.user_id = u.id AND s.via = 'directory'), u.id`)
	if err != nil {
		return nil, fmt.Errorf("listing directory sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []DirectoryUser
	for rows.Next() {
		var u DirectoryUser
		if err := rows.Scan(&u.UserID, &u.Identity.Provider, &u.Identity.Issuer, &u.Identity.Subject); err != nil {
			return nil, fmt.Errorf("listing directory sessions: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing directory sessions: %w", err)
	}
	return out, nil
}

// ConfirmDirectory lets userID's directory sessions go on until recheckBy,
// after the directory confirmed identity, if the account is still linked to
// it. Sessions that have another end keep it.
func (s *Service) ConfirmDirectory(ctx context.Context, userID string, identity Identity, recheckBy time.Time) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE sessions SET recheck_by = ?1 WHERE user_id = ?2 AND via = 'directory'
		AND recheck_by IS NOT NULL AND EXISTS (SELECT 1 FROM users u WHERE u.id = ?2 AND u.external_provider = ?3
			AND u.external_issuer = ?4 AND u.external_subject = ?5)`,
		formatTime(recheckBy), userID, identity.Provider, identity.Issuer, identity.Subject); err != nil {
		return fmt.Errorf("confirming directory sessions: %w", err)
	}
	return nil
}

// EndDirectorySessions ends the directory sessions of userID, or everyone's
// when it is empty, for the constant reason. Pending logins through the
// directory end too.
func (s *Service) EndDirectorySessions(ctx context.Context, userID, reason string) error {
	s.factor.dropDirectory(userID)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("ending directory sessions: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	n, err := execRows(ctx, tx, `DELETE FROM sessions WHERE via = 'directory' AND (?1 = '' OR user_id = ?1)`, userID)
	if err != nil {
		return fmt.Errorf("ending directory sessions: %w", err)
	}
	if n > 0 {
		ev := audit.Event{Target: "directory", Action: ActionDirectoryEnd, Result: "success",
			Details: map[string]any{"reason": reason, "sessions_ended": n}}
		if userID != "" {
			ev.Target = "user:" + userID
		}
		if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("ending directory sessions: %w", err)
	}
	return nil
}

// dropDirectory forgets pending directory logins of userID, or all.
func (f *secondFactor) dropDirectory(userID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, p := range f.pending {
		if p.open.via == ViaDirectory && (userID == "" || p.userID == userID) {
			delete(f.pending, k)
		}
	}
}

// sessionOpening reads how the session id of userID was opened, for a
// session that takes its place. ok is false when it is gone.
func sessionOpening(ctx context.Context, q queryRower, id, userID string) (open opening, ok bool, err error) {
	var until string
	var recheck sql.NullString
	err = q.QueryRowContext(ctx, `SELECT via, expires_at, recheck_by FROM sessions WHERE id = ? AND user_id = ?`, id, userID).
		Scan(&open.via, &until, &recheck)
	if errors.Is(err, sql.ErrNoRows) {
		return opening{}, false, nil
	}
	if err == nil && open.via == ViaDirectory {
		if open.until, err = parseTime(until); err == nil && recheck.Valid {
			open.recheckBy, err = parseTime(recheck.String)
		}
	}
	if err != nil {
		return opening{}, false, fmt.Errorf("reading session: %w", err)
	}
	return open, true, nil
}

// sameCredential compares what credential returned.
func sameCredential(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// validIssuer: an https URL, or the name of a directory configuration for
// the directory provider and for nothing else.
func (i Identity) validIssuer() bool {
	if i.Provider == ProviderDirectory {
		return strings.HasPrefix(i.Issuer, DirectoryIssuerPrefix) && len(i.Issuer) > len(DirectoryIssuerPrefix)
	}
	return strings.HasPrefix(i.Issuer, "https://")
}
