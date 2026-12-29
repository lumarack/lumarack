package credential

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// KeepPrevious is how long the login before a change can be restored
// (T160): the vault may hold the only copy of a password replaced by
// mistake, and three days cover a weekend.
const KeepPrevious = 72 * time.Hour

// Audit actions of the kept login.
const (
	ActionRestore       = "credential.restore"
	ActionPreviousEnded = "credential.previous.expire"
	ActionForget        = "credential.previous.forget"
)

// Previous is the login a profile had before its last change. Its secret is
// never shown, not even to an admin: it can only be put back.
type Previous struct {
	Username              string
	ReplacedAt, ExpiresAt time.Time

	// restored says that the profile's present login was put back.
	restored bool
}

// previousBinding ties a kept secret to its profile and to being a kept
// one, so that it never opens as the profile's current secret (T8).
func previousBinding(p Profile) []byte {
	return append([]byte("previous:"), binding(p.WorkspaceID, p.ID, p.Kind, p.SecretType)...)
}

// unproven says that p's login replaced a kept one and has not logged in
// anywhere since. Replacing it again keeps that earlier login, so that two
// wrong passwords in a row do not lose the last one that worked. The use of
// a BMC profile is recorded only for driver logins, not for Redfish, so there
// every login counts as proven. So does a login that was put back. A change
// is recorded to the second: a use within that second proves nothing.
func (p Profile) unproven() bool {
	return p.Previous != nil && !p.Previous.restored && p.Kind != KindBMC &&
		(p.LastUsedAt == nil || p.LastUsedAt.Before(p.Previous.ReplacedAt.Add(time.Second)))
}

// keepPrevious stores p's current login as the restorable one, in place of
// an older one, and says whether one is kept now. A secret that cannot be
// read is not kept: there is nothing to go back to, and an older one stays.
// restoring says that the login being replaced gives way to the kept one.
func (s *Service) keepPrevious(ctx context.Context, tx *sql.Tx, p Profile, secretRef sql.NullString, username string,
	restoring bool) (bool, error) {
	secret, err := s.open(ctx, tx, p, secretRef)
	if errors.Is(err, ErrUnreadable) {
		return p.Previous != nil, nil
	}
	if err != nil {
		return false, err
	}
	defer clear(secret)
	return true, s.putPrevious(ctx, tx, p, username, secret, restoring)
}

func (s *Service) putPrevious(ctx context.Context, tx *sql.Tx, p Profile, username string, secret []byte,
	restoring bool) error {
	if err := s.dropPrevious(ctx, tx, p.WorkspaceID, p.ID); err != nil {
		return err
	}
	ref, err := s.vault.PutBoundSecretTx(ctx, tx, previousBinding(p), secret)
	if err != nil {
		return fmt.Errorf("keeping the earlier login: %w", err)
	}
	now := s.now()
	if _, err := tx.ExecContext(ctx, `INSERT INTO credential_previous
		(profile_id, workspace_id, username, secret_ref, replaced_at, expires_at, restored) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.WorkspaceID, username, ref, now.Unix(), now.Add(KeepPrevious).Unix(), restoring); err != nil {
		return fmt.Errorf("keeping the earlier login: %w", err)
	}
	return nil
}

// dropPrevious deletes a profile's kept login with its secret, if any.
func (s *Service) dropPrevious(ctx context.Context, tx *sql.Tx, workspaceID, profileID string) error {
	var ref string
	err := tx.QueryRowContext(ctx, `DELETE FROM credential_previous WHERE workspace_id = ? AND profile_id = ?
		RETURNING secret_ref`, workspaceID, profileID).Scan(&ref)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("deleting the earlier login: %w", err)
	}
	if err := s.vault.ExpireSecretTx(ctx, tx, ref); err != nil {
		return fmt.Errorf("deleting the earlier login: %w", err)
	}
	return nil
}

// dropUnlockedCopy deletes p's kept login if it is the key of locked, without
// a passphrase, and says whether it did (T221).
func (s *Service) dropUnlockedCopy(ctx context.Context, tx *sql.Tx, p Profile, locked []byte) (bool, error) {
	var ref string
	err := tx.QueryRowContext(ctx, `SELECT secret_ref FROM credential_previous WHERE workspace_id = ? AND profile_id = ?`,
		p.WorkspaceID, p.ID).Scan(&ref)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading the earlier login: %w", err)
	}
	old, err := s.vault.BoundSecret(ctx, tx, ref, previousBinding(p))
	if errors.Is(err, vault.ErrCorrupt) || errors.Is(err, vault.ErrNotFound) {
		return false, nil // unreadable, so it is no copy either
	}
	if err != nil {
		return false, fmt.Errorf("reading the earlier login: %w", err)
	}
	defer clear(old)
	if isLocked(old) || !sameKey(old, locked) {
		return false, nil
	}
	return true, s.dropPrevious(ctx, tx, p.WorkspaceID, p.ID)
}

// RestorePrevious puts back the login a profile had before its last change.
// The login it replaces becomes the restorable one, so that this can be
// undone too. revision is the one the user saw. It needs
// manage_credentials.
func (s *Service) RestorePrevious(ctx context.Context, actorID, workspaceID, profileID string, revision int) (Profile, error) {
	var p Profile
	ev := newEvent(ActionRestore, actorID, workspaceID, target(profileID))
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := s.authorize(ctx, actorID, rbac.PermManageCredentials, workspaceID); err != nil {
			return err
		}
		cur, secretRef, err := profileRow(ctx, tx, workspaceID, profileID)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["kind"] = cur.Name, string(cur.Kind)
		if revision != cur.Revision {
			return ErrChanged
		}
		var username, ref string
		err = tx.QueryRowContext(ctx, `SELECT username, secret_ref FROM credential_previous
			WHERE workspace_id = ? AND profile_id = ? AND expires_at > ?`, workspaceID, cur.ID, s.now().Unix()).Scan(&username, &ref)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoPrevious
		}
		if err != nil {
			return fmt.Errorf("reading the earlier login: %w", err)
		}
		old, err := s.vault.BoundSecret(ctx, tx, ref, previousBinding(cur))
		if err != nil {
			return fmt.Errorf("reading the earlier login: %w", err)
		}
		defer clear(old)
		// The kept one goes first: it is the login in use again.
		// Undoing an undo puts back the login that was left, which is not
		// known to be a good one.
		if err := s.dropPrevious(ctx, tx, workspaceID, cur.ID); err != nil {
			return err
		}
		if _, err := s.keepPrevious(ctx, tx, cur, secretRef, cur.Username, cur.Previous == nil || !cur.Previous.restored); err != nil {
			return err
		}
		bind := binding(workspaceID, cur.ID, cur.Kind, cur.SecretType)
		if secretRef.Valid {
			err = s.vault.ReplaceBoundSecretTx(ctx, tx, secretRef.String, bind, old)
		} else {
			secretRef.String, err = s.vault.PutBoundSecretTx(ctx, tx, bind, old)
			secretRef.Valid = err == nil
		}
		if err != nil {
			return fmt.Errorf("storing secret: %w", err)
		}
		ev.Details["old_username"], ev.Details["username"] = cur.Username, username
		if ev.Details["used_by_folders"], ev.Details["used_by_hosts"], err = references(ctx, tx, workspaceID, cur.ID); err != nil {
			return err
		}
		// Whether a locked one was ever opened is not kept: it proves itself again.
		locked := cur.SecretType == SecretPrivateKey && isLocked(old)
		if _, err := tx.ExecContext(ctx, `UPDATE credential_profiles SET username = ?1, secret_ref = ?2, revision = revision + 1,
			key_locked = ?3, key_unproven = ?3 WHERE workspace_id = ?4 AND id = ?5`, username, secretRef, locked, workspaceID, cur.ID); err != nil {
			return fmt.Errorf("restoring the earlier login: %w", err)
		}
		p, err = profile(ctx, tx, workspaceID, cur.ID)
		return err
	})
	if err != nil {
		return Profile{}, err
	}
	return p, nil
}

// ForgetPrevious deletes the kept login at once, for a secret that must not
// stay anywhere, such as a leaked one. It works while the vault is sealed
// and needs manage_credentials.
func (s *Service) ForgetPrevious(ctx context.Context, actorID, workspaceID, profileID string, revision int) error {
	ev := newEvent(ActionForget, actorID, workspaceID, target(profileID))
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := s.authorize(ctx, actorID, rbac.PermManageCredentials, workspaceID); err != nil {
			return err
		}
		p, _, err := profileRow(ctx, tx, workspaceID, profileID)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["kind"] = p.Name, string(p.Kind)
		if p.Previous == nil {
			return ErrNoPrevious
		}
		if p.Revision != revision {
			return ErrChanged // the kept login is not the one the actor saw
		}
		return s.dropPrevious(ctx, tx, workspaceID, p.ID)
	})
}

// maxExpired bounds one round of ExpirePrevious.
const maxExpired = 500

// ExpirePrevious deletes the kept logins whose time is over, each with an
// audit event that names no user. It works while the vault is sealed.
func (s *Service) ExpirePrevious(ctx context.Context) (int, error) {
	// Looked up first: most rounds find nothing and take no write lock.
	var due bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM credential_previous WHERE expires_at <= ?)`,
		s.now().Unix()).Scan(&due); err != nil {
		return 0, fmt.Errorf("reading earlier logins: %w", err)
	}
	if !due {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	type row struct{ ws, profile string }
	rows, err := tx.QueryContext(ctx, `SELECT workspace_id, profile_id FROM credential_previous
		WHERE expires_at <= ? ORDER BY expires_at LIMIT ?`, s.now().Unix(), maxExpired)
	if err != nil {
		return 0, fmt.Errorf("reading earlier logins: %w", err)
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.ws, &r.profile); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("reading earlier logins: %w", err)
		}
		list = append(list, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, fmt.Errorf("reading earlier logins: %w", err)
	}
	for _, r := range list {
		if err := s.dropPrevious(ctx, tx, r.ws, r.profile); err != nil {
			return 0, err
		}
		if err := s.audit.AppendTx(ctx, tx, audit.Event{WorkspaceID: r.ws, Target: target(r.profile),
			Action: ActionPreviousEnded, Result: "success", Details: map[string]any{}}); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("committing: %w", err)
	}
	return len(list), nil
}

// expireInterval is how often RunExpiry looks.
const expireInterval = 10 * time.Minute

// RunExpiry calls ExpirePrevious now and then until ctx ends. onError gets
// each failure, for the log.
func (s *Service) RunExpiry(ctx context.Context, onError func(error)) {
	t := time.NewTicker(expireInterval)
	defer t.Stop()
	for {
		if _, err := s.ExpirePrevious(ctx); err != nil && ctx.Err() == nil {
			onError(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
