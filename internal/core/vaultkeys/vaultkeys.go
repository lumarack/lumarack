// Package vaultkeys changes how the vault is unsealed: it replaces the
// passphrase and makes, replaces and revokes the recovery key (R0.15, T190,
// T191). Each change commits together with its audit event. The callers check
// manage_vault, limit attempts and record refusals; nothing here formats,
// logs or records a secret.
package vaultkeys

import (
	"context"
	"database/sql"
	"slices"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Audit actions.
const (
	ActionPassphrase     = "vault.passphrase.change"
	ActionRecoveryCreate = "vault.recovery_key.create"
	ActionRecoveryRevoke = "vault.recovery_key.revoke"
)

// Actor is who asks, for the event.
type Actor struct{ UserID, IP string }

// Service changes the unseal methods of one vault.
type Service struct {
	vault *vault.Service
	audit *audit.Log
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

// CheckPassphrase is vault.CheckPassphrase.
func (s *Service) CheckPassphrase(ctx context.Context, passphrase []byte) error {
	return s.vault.CheckPassphrase(ctx, passphrase)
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
// returns it once. The caller clears it.
func (s *Service) CreateRecoveryKey(ctx context.Context, a Actor, passphrase []byte) (vault.RecoveryKey, error) {
	return s.vault.CreateRecoveryKey(ctx, passphrase, func(replaced bool) vault.TxHook {
		return s.record(a, ActionRecoveryCreate, map[string]any{"replaced": replaced})
	})
}

// RevokeRecoveryKey removes the recovery key.
func (s *Service) RevokeRecoveryKey(ctx context.Context, a Actor, passphrase []byte) error {
	return s.vault.RemoveRecoveryKey(ctx, passphrase, s.record(a, ActionRecoveryRevoke, map[string]any{}))
}
