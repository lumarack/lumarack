package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// A desktop app signs in through the browser (T145): the signed-in user
// approves on the server's page, which hands the app a one-time code, and
// only the holder of the PKCE verifier (RFC 7636) can turn that code into a
// session.

// ActionDesktopGrant is the audit action for both halves.
const ActionDesktopGrant = "auth.desktop_grant"

const (
	grantLife = 2 * time.Minute
	maxGrants = 100
)

var (
	// ErrGrantInvalid says that the code, the verifier or the session that
	// approved is not, or no longer, good.
	ErrGrantInvalid = errors.New("the sign-in code is not valid any more")
	// ErrGrantBusy says that too many approvals are waiting.
	ErrGrantBusy = errors.New("too many sign-ins are waiting")
)

// grant is one approval waiting to be redeemed, kept in memory only.
type grant struct {
	challenge string
	// session is the reference of the session that approved, userID whose.
	session, userID string
	expires         time.Time
}

// IssueDesktopGrant returns a code for the session sessionRef (the hex
// SHA-256 of its token) to hand to the app whose verifier hashes to
// challenge.
func (s *Service) IssueDesktopGrant(ctx context.Context, sessionRef, userID, challenge, ip string) (string, error) {
	if b, err := base64.RawURLEncoding.DecodeString(challenge); err != nil || len(b) != sha256.Size ||
		!validSessionRef(sessionRef) {
		return "", ErrGrantInvalid
	}
	raw := make([]byte, tokenSize)
	_, _ = rand.Read(raw)
	code := base64.RawURLEncoding.EncodeToString(raw)
	s.grantMu.Lock()
	defer s.grantMu.Unlock()
	now := s.now()
	for k, g := range s.grants {
		if !now.Before(g.expires) || g.session == sessionRef {
			delete(s.grants, k)
		}
	}
	if len(s.grants) >= maxGrants {
		return "", ErrGrantBusy
	}
	// Recorded first: an approval that cannot be recorded does not exist.
	if err := s.auditGrant(ctx, userID, "approved", "success", ip); err != nil {
		return "", err
	}
	if s.grants == nil {
		s.grants = map[string]grant{}
	}
	s.grants[tokenHash(code)] = grant{challenge: challenge, session: sessionRef, userID: userID, expires: now.Add(grantLife)}
	return code, nil
}

// RedeemDesktopGrant starts the app's session. It works once, while the
// approving session still lives, and the new session ends no later than
// that one would, so that a stolen session cannot lengthen itself this way.
func (s *Service) RedeemDesktopGrant(ctx context.Context, code, verifier, ip string) (token string, sess Session, err error) {
	s.grantMu.Lock()
	key := tokenHash(code)
	g, ok := s.grants[key]
	delete(s.grants, key)
	s.grantMu.Unlock()
	sum := sha256.Sum256([]byte(verifier))
	defer func() {
		// A known code that bought nothing is what a stolen one looks like.
		if ok && err != nil {
			_ = s.auditGrant(ctx, g.userID, "redeemed", "failure", ip)
		}
	}()
	if !ok || !s.now().Before(g.expires) ||
		subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(g.challenge)) != 1 {
		return "", Session{}, ErrGrantInvalid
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
	var created, lastSeen, expires string
	user, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+`, s.created_at, s.last_seen, s.expires_at
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?`, g.session).Scan, &created, &lastSeen, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return "", Session{}, ErrGrantInvalid
	}
	if err != nil {
		return "", Session{}, fmt.Errorf("reading session: %w", err)
	}
	if user.Disabled || user.PasswordChangeRequired || s.expired(ctx, created, lastSeen, expires) {
		return "", Session{}, ErrGrantInvalid
	}
	createdAt, err := parseTime(created)
	if err != nil {
		return "", Session{}, fmt.Errorf("reading session: %w", err)
	}
	ends, err := parseTime(expires)
	if err != nil {
		return "", Session{}, fmt.Errorf("reading session: %w", err)
	}
	open, ok, err := sessionOpening(ctx, tx, g.session, user.ID)
	if err != nil {
		return "", Session{}, err
	}
	if !ok || !open.recheckBy.IsZero() && !s.now().Before(open.recheckBy) {
		return "", Session{}, ErrGrantInvalid
	}
	token, sess, err = s.insertSession(ctx, tx, policy, user, ip, open)
	if err != nil {
		return "", Session{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sessions SET created_at = ?, expires_at = ? WHERE id = ?`,
		formatTime(createdAt), formatTime(ends), tokenHash(token)); err != nil {
		return "", Session{}, fmt.Errorf("starting session: %w", err)
	}
	sess.CreatedAt, sess.ExpiresAt = createdAt, ends
	if err := tx.Commit(); err != nil {
		return "", Session{}, fmt.Errorf("starting session: %w", err)
	}
	if err := s.auditGrant(ctx, user.ID, "redeemed", "success", ip); err != nil {
		_ = s.Revoke(context.WithoutCancel(ctx), token)
		return "", Session{}, err
	}
	return token, sess, nil
}

func (s *Service) auditGrant(ctx context.Context, userID, stage, result, ip string) error {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), endSessionTimeout)
	defer cancel()
	if err := s.audit.Append(actx, audit.Event{UserID: userID, Target: "user:" + userID, Action: ActionDesktopGrant,
		Result: result, Details: map[string]any{"stage": stage, "ip": truncate(ip, 64)}}); err != nil {
		return fmt.Errorf("%w: %w", ErrNotAudited, err)
	}
	return nil
}
