// Package vaultkeys changes how the vault is unsealed: it replaces the
// passphrase and makes, replaces and revokes the recovery key (R0.15, T190,
// T191). Each change commits together with its audit event. The callers check
// manage_vault, limit attempts and record refusals; nothing here formats,
// logs or records a secret.
package vaultkeys

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Audit actions.
const (
	ActionPassphrase     = "vault.passphrase.change"
	ActionRecoveryCreate = "vault.recovery_key.create"
	ActionRecoveryRevoke = "vault.recovery_key.revoke"
	// ActionConfirm is a user who proved with the passphrase who they are.
	ActionConfirm = "vault.reveal_confirm"
)

// Actor is who asks, for the event.
type Actor struct{ UserID, IP string }

// Service changes the unseal methods of one vault.
type Service struct {
	vault *vault.Service
	audit *audit.Log
	rekey Rekeying
}

// New returns a service for v that writes its events to log.
func New(v *vault.Service, log *audit.Log) *Service { return &Service{vault: v, audit: log} }

func (s *Service) record(a Actor, action string, details map[string]any) vault.TxHook {
	return func(ctx context.Context, tx *sql.Tx) error {
		details["ip"] = a.IP
		return s.audit.AppendTx(ctx, tx, audit.Event{UserID: a.UserID, Target: "vault", Action: action, Result: "success",
			Details: details})
	}
}

// HasRecoveryKey reports whether a recovery key unseals the vault.
func (s *Service) HasRecoveryKey(ctx context.Context) (bool, error) {
	st, err := s.vault.Status(ctx)
	return slices.Contains(st.Modes, vault.ModeRecovery), err
}

// ConfirmPassphrase is vault.CheckPassphrase as a proof of who the user is
// (T189). Its success is an event too, or it does not count (G4).
func (s *Service) ConfirmPassphrase(ctx context.Context, a Actor, passphrase []byte) error {
	if err := s.vault.CheckPassphrase(ctx, passphrase); err != nil {
		return err
	}
	return s.audit.Append(ctx, audit.Event{UserID: a.UserID, Target: "vault", Action: ActionConfirm, Result: "success",
		Details: map[string]any{"ip": a.IP}})
}

// PrepareUnseal is vault.PrepareUnsealWithRecoveryKey.
func (s *Service) PrepareUnseal(ctx context.Context, recoveryKey []byte) (*vault.PendingUnseal, error) {
	return s.vault.PrepareUnsealWithRecoveryKey(ctx, recoveryKey)
}

// ChangePassphrase replaces the unseal passphrase current by next.
func (s *Service) ChangePassphrase(ctx context.Context, a Actor, current, next []byte) error {
	return s.vault.ChangePassphrase(ctx, current, next, s.record(a, ActionPassphrase, map[string]any{"with": "passphrase"}))
}

// ResetPassphrase sets the unseal passphrase next with the recovery key.
func (s *Service) ResetPassphrase(ctx context.Context, a Actor, recoveryKey, next []byte) error {
	return s.vault.SetPassphraseWithRecoveryKey(ctx, recoveryKey, next,
		s.record(a, ActionPassphrase, map[string]any{"with": "recovery_key"}))
}

// CreateRecoveryKey makes a recovery key, in place of an earlier one, and
// returns it once. The caller clears it. Where the one before was never shown,
// that stays noted until RecoveryKeyShown: this answer can get lost, too.
func (s *Service) CreateRecoveryKey(ctx context.Context, a Actor, passphrase []byte) (vault.RecoveryKey, error) {
	return s.vault.CreateRecoveryKey(ctx, passphrase, func(replaced bool) vault.TxHook {
		return s.record(a, ActionRecoveryCreate, map[string]any{"replaced": replaced})
	})
}

// RevokeRecoveryKey removes the recovery key.
func (s *Service) RevokeRecoveryKey(ctx context.Context, a Actor, passphrase []byte) error {
	return s.vault.RemoveRecoveryKey(ctx, passphrase, also(s.record(a, ActionRecoveryRevoke, map[string]any{}), seen))
}

// ActionRekey is a new data key.
const ActionRekey = "vault.rekey"

// Rekeying is what a new data key needs besides the vault (T212).
type Rekeying struct {
	// Key reads the raw key of the key slot, from the key file or the keychain.
	// Nil, or an error, means that it is not at hand.
	Key func(ctx context.Context) ([]byte, error)
	// Before takes a backup and then runs fn; without the backup fn does not
	// run. It returns the backup's name.
	Before func(ctx context.Context, actorID string, fn func(context.Context) error) (string, error)
	// Owners name every stored secret.
	Owners []vault.SecretOwner
	// After has what is left of the old rows removed from the database file. It
	// does not wait for that.
	After func(ctx context.Context)
	// Cleaning reports whether that is still to be done; nil means no.
	Cleaning func(ctx context.Context) (bool, error)
	// DB keeps whether a new recovery key was shown.
	DB *sql.DB
}

// Enable lets Rekey work.
func (s *Service) Enable(r Rekeying) { s.rekey = r }

// Rekeyed says what a new data key did.
type Rekeyed struct {
	vault.RekeyResult
	Backup string
	// RecoveryKey is the new recovery key, empty where there was none. The
	// caller shows it once and clears it.
	RecoveryKey vault.RecoveryKey
}

// ErrNoRekey means that this build has nothing to make a new data key with.
var ErrNoRekey = errors.New("a new data key cannot be made here")

// Rekey gives the vault a new data key, after a backup. The passphrase is
// checked first, so that a wrong one makes no backup. dropKey removes the key
// slot when its key is not at hand.
func (s *Service) Rekey(ctx context.Context, a Actor, passphrase []byte, dropKey bool) (Rekeyed, error) {
	out, err := s.newDataKey(ctx, a, passphrase, dropKey)
	if err == nil || errors.Is(err, vault.ErrUnsealFailed) { // the caller records a wrong passphrase
		return out, err
	}
	// The backup before it has an event, so this must say how it went on (G4).
	word := "internal"
	for _, c := range []struct {
		err  error
		word string
	}{{vault.ErrKeyNeeded, "key_needed"}, {vault.ErrUnclaimed, "unclaimed_secret"}, {vault.ErrSlotChanged, "slot_changed"}, {vault.ErrSealed, "sealed"}, {ErrNoRekey, "not_available"}} {
		if errors.Is(err, c.err) {
			word = c.word
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if aerr := s.audit.Append(ctx, audit.Event{UserID: a.UserID, Target: "vault", Action: ActionRekey, Result: "failure", Details: map[string]any{"ip": a.IP, "error": word}}); aerr != nil {
		err = errors.Join(err, aerr)
	}
	return out, err
}

func (s *Service) newDataKey(ctx context.Context, a Actor, passphrase []byte, dropKey bool) (Rekeyed, error) {
	var out Rekeyed
	if s.rekey.Before == nil || len(s.rekey.Owners) == 0 {
		return out, ErrNoRekey
	}
	if err := s.vault.CheckPassphrase(ctx, passphrase); err != nil {
		return out, err
	}
	st, err := s.vault.Status(ctx)
	if err != nil {
		return out, err
	}
	var key []byte
	if slices.Contains(st.Modes, vault.ModeKey) && !dropKey {
		if s.rekey.Key == nil {
			return out, vault.ErrKeyNeeded
		}
		if key, err = s.rekey.Key(ctx); err != nil {
			return out, fmt.Errorf("%w: %w", vault.ErrKeyNeeded, err)
		}
		defer clear(key)
	}
	out.Backup, err = s.rekey.Before(ctx, a.UserID, func(ctx context.Context) error {
		var err error
		out.RekeyResult, out.RecoveryKey, err = s.vault.Rekey(ctx, vault.RekeyOptions{Passphrase: passphrase, Key: key, DropKey: dropKey, Owners: s.rekey.Owners,
			Record: func(r vault.RekeyResult) vault.TxHook {
				rec := s.record(a, ActionRekey, map[string]any{"secrets": r.Secrets, "unreadable": r.Unreadable, "key_slot": r.KeySlot, "dropped_key_slot": r.DroppedKey,
					"new_recovery_key": r.New, "number": r.Epoch})
				if !r.New {
					return also(rec, seen)
				}
				return also(rec, func(ctx context.Context, tx *sql.Tx) error { return mark(ctx, tx, true) })
			}})
		return err
	})
	if err != nil {
		return Rekeyed{}, err
	}
	if s.rekey.After != nil {
		s.rekey.After(ctx)
	}
	return out, nil
}

// Cleaning reports whether the database file still holds rows from before the
// last new data key. Lumarack tries to write it anew until that worked.
func (s *Service) Cleaning(ctx context.Context) (bool, error) {
	if s.rekey.Cleaning == nil {
		return false, nil
	}
	return s.rekey.Cleaning(ctx)
}

// also runs two hooks of one transaction.
func also(a, b vault.TxHook) vault.TxHook {
	return func(ctx context.Context, tx *sql.Tx) error { return errors.Join(a(ctx, tx), b(ctx, tx)) }
}

// mark keeps whether the recovery key of the last new data key is still to be
// shown. It holds nothing of the key.
func mark(ctx context.Context, q *sql.Tx, unseen bool) error {
	if _, err := q.ExecContext(ctx, `UPDATE vault_rekeys SET recovery_unseen = ? WHERE id = 1`, unseen); err != nil {
		return fmt.Errorf("recording the recovery key's state: %w", err)
	}
	return nil
}

func seen(ctx context.Context, tx *sql.Tx) error { return mark(ctx, tx, false) }

// RecoveryKeyShown records that a page shows the recovery key that came with
// data key number.
func (s *Service) RecoveryKeyShown(ctx context.Context, number int) error {
	if s.rekey.DB == nil {
		return nil
	}
	if _, err := s.rekey.DB.ExecContext(ctx, `UPDATE vault_rekeys SET recovery_unseen = 0 WHERE id = 1 AND epoch = ?`, number); err != nil {
		return fmt.Errorf("recording the recovery key's state: %w", err)
	}
	return nil
}

// RecoveryKeyUnseen returns the number of the data key whose recovery key was
// never shown, or 0: the old one no longer works then, and nobody has the new one.
func (s *Service) RecoveryKeyUnseen(ctx context.Context) (int, error) {
	if s.rekey.DB == nil {
		return 0, nil
	}
	var n int
	if err := s.rekey.DB.QueryRowContext(ctx, `SELECT coalesce(max(epoch), 0) FROM vault_rekeys WHERE recovery_unseen = 1`).Scan(&n); err != nil {
		return 0, fmt.Errorf("reading the recovery key's state: %w", err)
	}
	return n, nil
}
