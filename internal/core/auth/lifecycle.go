package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// Audit actions for the user lifecycle (T10.3a).
const (
	ActionUserDisable   = "user.disable"
	ActionUserEnable    = "user.enable"
	ActionUserLink      = "user.link"
	ActionUserUnlink    = "user.unlink"
	ActionPasswordLogin = "instance.password_login"
)

var (
	// ErrLastPasswordAdmin is returned for a change that would leave no
	// enabled instance admin with a password while password login is
	// admins_only: the break-glass path (T10.3 decision 4).
	ErrLastPasswordAdmin = errors.New("the last instance admin with a password must keep it while password login is for admins only")
	// ErrIdentityTaken is returned for linking an identity that another
	// user has.
	ErrIdentityTaken = errors.New("that identity is linked to another user")
	// ErrInvalidIdentity is returned for a malformed provider, issuer or
	// subject.
	ErrInvalidIdentity = errors.New("invalid identity")
	// ErrNotLinked is returned for unlinking a user without an identity.
	ErrNotLinked = errors.New("the user has no linked identity")
	// ErrSSOOnly is returned for an admin password reset of a user who can
	// only sign in through their identity provider: clear the link first.
	ErrSSOOnly = errors.New("the user signs in only through their identity provider")
	// ErrInvalidPasswordLogin is returned for an unknown policy value.
	ErrInvalidPasswordLogin = errors.New("invalid password login policy")
	// ErrSelfLinkSecondFactor is returned for an enrolled admin linking
	// their own account on the admin route, which asks for no code (T99).
	ErrSelfLinkSecondFactor = errors.New("link your own account under your account settings, with your code")
)

// PasswordLoginPolicy says who may log in with a password.
type PasswordLoginPolicy string

// Password login policies. All is the default; AdminsOnly keeps passwords
// for instance admins only, as a break-glass path beside single sign-on.
const (
	PasswordLoginAll        PasswordLoginPolicy = "all"
	PasswordLoginAdminsOnly PasswordLoginPolicy = "admins_only"
)

const passwordLoginKey = "password_login"

// queryRower is a *sql.DB or a *sql.Tx.
type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// PasswordLogin returns the password login policy; PasswordLoginAll if
// none is set.
func (s *Service) PasswordLogin(ctx context.Context) (PasswordLoginPolicy, error) {
	return passwordLogin(ctx, s.db)
}

// passwordLogin reads the policy through q. A stored value that does not
// parse is read as admins_only: a damaged setting fails closed for
// non-admins and never locks out instance admins.
func passwordLogin(ctx context.Context, q queryRower) (PasswordLoginPolicy, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT value FROM instance_settings WHERE key = ?`, passwordLoginKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return PasswordLoginAll, nil
	}
	if err != nil {
		return "", fmt.Errorf("reading password login policy: %w", err)
	}
	var j struct {
		Mode PasswordLoginPolicy `json:"mode"`
	}
	if json.Unmarshal([]byte(raw), &j) != nil || (j.Mode != PasswordLoginAll && j.Mode != PasswordLoginAdminsOnly) {
		return PasswordLoginAdminsOnly, nil
	}
	return j.Mode, nil
}

// SetPasswordLogin stores the policy on behalf of actorID, an instance admin
// the caller has authorized. AdminsOnly is refused with
// ErrLastPasswordAdmin unless an enabled instance admin has a password. The
// change and its event commit together; refusals are audited.
func (s *Service) SetPasswordLogin(ctx context.Context, actorID string, p PasswordLoginPolicy) error {
	ev := audit.Event{UserID: auditID(actorID), Target: "instance", Action: ActionPasswordLogin, Result: "success",
		Details: map[string]any{"actor": auditID(actorID)}}
	if p != PasswordLoginAll && p != PasswordLoginAdminsOnly {
		return s.failed(ctx, ev, "invalid", ErrInvalidPasswordLogin)
	}
	ev.Details["mode"] = string(p)
	return s.internal(ctx, ev, s.setPasswordLogin(ctx, ev, p))
}

func (s *Service) setPasswordLogin(ctx context.Context, ev audit.Event, p PasswordLoginPolicy) error {
	raw, err := json.Marshal(map[string]string{"mode": string(p)})
	if err != nil {
		return fmt.Errorf("encoding password login policy: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("storing password login policy: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	prev, err := passwordLogin(ctx, tx)
	if err != nil {
		return err
	}
	ev.Details["previous"] = string(prev)
	if p == PasswordLoginAdminsOnly {
		n, err := countAdmins(ctx, tx, "", true)
		if err != nil {
			return err
		}
		if n == 0 {
			_ = tx.Rollback()
			return s.failed(ctx, ev, "no_password_admin", ErrLastPasswordAdmin)
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO instance_settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
		passwordLoginKey, string(raw)); err != nil {
		return fmt.Errorf("storing password login policy: %w", err)
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("storing password login policy: %w", err)
	}
	return nil
}

// countAdmins counts the enabled instance admins other than exceptID (empty
// for none), only those with a password if withPassword.
func countAdmins(ctx context.Context, q queryRower, exceptID string, withPassword bool) (int, error) {
	query := `SELECT count(*) FROM users WHERE instance_admin = 1 AND disabled = 0 AND id <> ?`
	if withPassword {
		query += ` AND password_hash <> ''`
	}
	var n int
	if err := q.QueryRowContext(ctx, query, exceptID).Scan(&n); err != nil {
		return 0, fmt.Errorf("counting instance admins: %w", err)
	}
	return n, nil
}

// targetState is what the admin guards need to know about a user before a
// change, read inside the change's transaction.
type targetState struct {
	admin, disabled, password bool
	external                  *Identity
}

func readTarget(ctx context.Context, tx *sql.Tx, userID string) (targetState, error) {
	var (
		t                         targetState
		admin, off, pass          int
		provider, issuer, subject sql.NullString
	)
	err := tx.QueryRowContext(ctx, `SELECT instance_admin, disabled, password_hash <> '',
		external_provider, external_issuer, external_subject FROM users WHERE id = ?`, userID).
		Scan(&admin, &off, &pass, &provider, &issuer, &subject)
	if errors.Is(err, sql.ErrNoRows) {
		return targetState{}, ErrNotFound
	}
	if err != nil {
		return targetState{}, fmt.Errorf("reading user: %w", err)
	}
	t.admin, t.disabled, t.password = admin == 1, off == 1, pass == 1
	if provider.Valid {
		t.external = &Identity{Provider: provider.String, Issuer: issuer.String, Subject: subject.String}
	}
	return t, nil
}

// guardAdmins refuses a change that takes userID, an enabled instance
// admin (t), out of the admins (losesAdmin: demoted or disabled) or out of
// the password-holding admins while password login is admins_only, or
// whatever the policy with breakGlass (removing the password itself). It
// returns the refusal reason and error, or "" and nil. The caller's
// transaction holds the write lock (_txlock=immediate), so two changes
// cannot both see a second admin.
func guardAdmins(ctx context.Context, tx *sql.Tx, userID string, t targetState, losesAdmin, breakGlass bool) (string, error) {
	if !t.admin || t.disabled {
		return "", nil
	}
	if losesAdmin {
		n, err := countAdmins(ctx, tx, userID, false)
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "last_admin", ErrLastAdmin
		}
	}
	if !t.password {
		return "", nil
	}
	mode, err := passwordLogin(ctx, tx)
	if err != nil {
		return "", err
	}
	if mode != PasswordLoginAdminsOnly && !breakGlass {
		return "", nil
	}
	n, err := countAdmins(ctx, tx, userID, true)
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "last_password_admin", ErrLastPasswordAdmin
	}
	return "", nil
}

// endSessions deletes every session of userID and records how many ended.
func endSessions(ctx context.Context, tx *sql.Tx, ev *audit.Event, userID string) error {
	res, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	if err != nil {
		return fmt.Errorf("ending sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("ending sessions: %w", err)
	}
	ev.Details["sessions_ended"] = n
	return nil
}

// SetDisabled disables or enables userID on behalf of actorID, an instance
// admin the caller has authorized. Disabling ends every session of the user
// in the same transaction as the change and its user.disable event. Admins
// cannot disable themselves (ErrSelf), the last enabled instance admin
// cannot be disabled (ErrLastAdmin), nor the last one with a password while
// password login is admins_only (ErrLastPasswordAdmin).
func (s *Service) SetDisabled(ctx context.Context, actorID, userID string, disabled bool) error {
	action := ActionUserEnable
	if disabled {
		action = ActionUserDisable
	}
	ev := userEvent(action, actorID, userID)
	if disabled && actorID == userID {
		return s.failed(ctx, ev, "self", ErrSelf)
	}
	return s.internal(ctx, ev, s.setDisabled(ctx, &ev, userID, disabled))
}

func (s *Service) setDisabled(ctx context.Context, ev *audit.Event, userID string, disabled bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("disabling user: %w", err)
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
	ev.Details["previous"] = t.disabled
	if disabled {
		reason, err := guardAdmins(ctx, tx, userID, t, true, false)
		if reason != "" {
			_ = tx.Rollback()
			return s.failed(ctx, *ev, reason, err)
		}
		if err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET disabled = ? WHERE id = ?`, boolInt(disabled), userID); err != nil {
		return fmt.Errorf("disabling user: %w", err)
	}
	if disabled {
		if err := endSessions(ctx, tx, ev, userID); err != nil {
			return err
		}
	}
	if err := s.audit.AppendTx(ctx, tx, *ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("disabling user: %w", err)
	}
	return nil
}

// Identity bounds (T10.3 decisions 2, 6).
var providerPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

const (
	maxSubjectLen = 255
	maxIssuerLen  = 2048
)

// Validate checks the identity's form: a provider ID, an https issuer URL
// (or the directory's name for itself) and a subject of 1 to 255 bytes, all printable UTF-8.
func (i Identity) Validate() error {
	if !providerPattern.MatchString(i.Provider) ||
		len(i.Issuer) > maxIssuerLen || !i.validIssuer() || !printable(i.Issuer) ||
		len(i.Subject) == 0 || len(i.Subject) > maxSubjectLen || !printable(i.Subject) {
		return ErrInvalidIdentity
	}
	return nil
}

func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// LinkIdentity links userID to identity on behalf of actorID, an instance
// admin the caller has authorized, replacing any earlier link. An identity
// linked to another user is refused (ErrIdentityTaken); it is never moved.
// With ssoOnly the user's password is removed, so they can only sign in
// through the identity provider; that ends their sessions and is refused
// for the caller's own account (ErrSelf) and for the last enabled admin
// with a password, whatever the policy, so a password break-glass path
// always remains (T10.3a review L1). An identity that does not validate,
// including one whose provider is not configured (empty issuer), is
// refused and audited. The change and its user.link event commit together.
func (s *Service) LinkIdentity(ctx context.Context, actorID, userID string, identity Identity, ssoOnly bool) error {
	ev := userEvent(ActionUserLink, actorID, userID)
	if err := identity.Validate(); err != nil {
		return s.failed(ctx, ev, "invalid_identity", err)
	}
	if ssoOnly && actorID == userID {
		return s.failed(ctx, ev, "self", ErrSelf)
	}
	ev.Details["provider"] = identity.Provider
	ev.Details["subject"] = identity.Subject
	ev.Details["sso_only"] = ssoOnly
	return s.internal(ctx, ev, s.linkIdentity(ctx, &ev, userID, identity, ssoOnly))
}

func (s *Service) linkIdentity(ctx context.Context, ev *audit.Event, userID string, identity Identity, ssoOnly bool) error {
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
	// Single sign-on skips the second factor, so adding it to one's own
	// account needs that factor: link mode asks for it (T99).
	if ev.UserID == userID {
		var enrolled int
		if err := tx.QueryRowContext(ctx, `SELECT totp_secret_ref IS NOT NULL FROM users WHERE id = ?`, userID).
			Scan(&enrolled); err != nil {
			return fmt.Errorf("linking identity: %w", err)
		}
		if enrolled == 1 {
			_ = tx.Rollback()
			return s.failed(ctx, *ev, "self_second_factor", ErrSelfLinkSecondFactor)
		}
	}
	var other int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users
		WHERE external_provider = ? AND external_subject = ? AND id <> ?`,
		identity.Provider, identity.Subject, userID).Scan(&other); err != nil {
		return fmt.Errorf("linking identity: %w", err)
	}
	if other > 0 {
		_ = tx.Rollback()
		return s.failed(ctx, *ev, "identity_taken", ErrIdentityTaken)
	}
	if t.external != nil {
		ev.Details["previous_provider"] = t.external.Provider
		ev.Details["previous_subject"] = t.external.Subject
	}
	removePassword := ssoOnly && t.password
	if removePassword {
		reason, err := guardAdmins(ctx, tx, userID, t, false, true)
		if reason != "" {
			_ = tx.Rollback()
			return s.failed(ctx, *ev, reason, err)
		}
		if err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET external_provider = ?, external_issuer = ?,
		external_subject = ? WHERE id = ?`, identity.Provider, identity.Issuer, identity.Subject, userID); err != nil {
		return fmt.Errorf("linking identity: %w", err)
	}
	// Replacing an existing identity with a different one ends the
	// sessions the old one may have started; removing the password does
	// too. A first link keeps them: it adds a way in, not removes one.
	relinked := t.external != nil && *t.external != identity
	if removePassword {
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET password_hash = '', password_change_required = 0 WHERE id = ?`, userID); err != nil {
			return fmt.Errorf("removing password: %w", err)
		}
		// The second factor belongs to the password; the identity provider
		// owns it from here (T1.8 Decision 11).
		var enrolled int
		if err := tx.QueryRowContext(ctx, `SELECT totp_secret_ref IS NOT NULL FROM users WHERE id = ?`, userID).
			Scan(&enrolled); err != nil {
			return fmt.Errorf("linking identity: %w", err)
		}
		// The directory has only a password, so there the factor stays.
		if enrolled == 1 && identity.Provider != ProviderDirectory {
			ev.Details["totp_removed"] = true
			if err := removeTOTP(ctx, tx, userID); err != nil {
				return err
			}
		}
	}
	if removePassword || relinked {
		if err := endSessions(ctx, tx, ev, userID); err != nil {
			return err
		}
	}
	if err := s.audit.AppendTx(ctx, tx, *ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("linking identity: %w", err)
	}
	return nil
}

// UnlinkIdentity removes userID's identity on behalf of actorID, an
// instance admin the caller has authorized, and ends the user's sessions in
// the same transaction as the change and its user.unlink event. A user
// without a password can then not sign in until an admin resets it.
func (s *Service) UnlinkIdentity(ctx context.Context, actorID, userID string) error {
	ev := userEvent(ActionUserUnlink, actorID, userID)
	return s.internal(ctx, ev, s.unlinkIdentity(ctx, &ev, userID))
}

func (s *Service) unlinkIdentity(ctx context.Context, ev *audit.Event, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("unlinking identity: %w", err)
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
	if t.external == nil {
		_ = tx.Rollback()
		return s.failed(ctx, *ev, "not_linked", ErrNotLinked)
	}
	// An admin without a password cannot sign in once unlinked: the last
	// enabled admin must not end up like that (T10.3a review L1).
	if !t.password {
		reason, err := guardAdmins(ctx, tx, userID, t, true, false)
		if reason != "" {
			_ = tx.Rollback()
			return s.failed(ctx, *ev, reason, err)
		}
		if err != nil {
			return err
		}
	}
	ev.Details["provider"] = t.external.Provider
	ev.Details["subject"] = t.external.Subject
	if _, err := tx.ExecContext(ctx, `UPDATE users SET external_provider = NULL, external_issuer = NULL,
		external_subject = NULL WHERE id = ?`, userID); err != nil {
		return fmt.Errorf("unlinking identity: %w", err)
	}
	if err := endSessions(ctx, tx, ev, userID); err != nil {
		return err
	}
	if err := s.audit.AppendTx(ctx, tx, *ev); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("unlinking identity: %w", err)
	}
	return nil
}
