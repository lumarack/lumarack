package vault

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/id"
)

// Mode is an unseal method.
type Mode string

// Unseal modes.
const (
	ModePassphrase Mode = "passphrase"
	ModeKey        Mode = "key"
	// ModeRecovery is the recovery key's slot (R0.15): a random key kept
	// offline, beside the key slot that the keychain and key files use.
	ModeRecovery Mode = "recovery"
)

// State is the vault's lifecycle state.
type State int

// Vault states.
const (
	StateUninitialized State = iota
	StateSealed
	StateUnsealed
)

func (s State) String() string {
	switch s {
	case StateUninitialized:
		return "uninitialized"
	case StateSealed:
		return "sealed"
	case StateUnsealed:
		return "unsealed"
	}
	return "unknown"
}

const (
	// MinPassphraseLen and MaxPassphraseLen bound the unseal passphrase in
	// bytes. A stolen database is protected only by the passphrase (and the
	// KDF cost), so short passphrases are refused.
	MinPassphraseLen = 12
	// MaxPassphraseLen is the upper bound; see MinPassphraseLen.
	MaxPassphraseLen = 1024
	// MaxSecretSize bounds one secret: enough for an RSA-4096 key and its
	// certificate.
	MaxSecretSize = 64 << 10
	// kdfConcurrency bounds parallel Argon2id runs (64 MiB each), so unseal
	// requests cannot exhaust memory.
	kdfConcurrency = 2
)

// Status describes the vault without revealing anything secret.
type Status struct {
	State State
	Modes []Mode // enabled unseal modes
}

// InitOptions selects the unseal methods for a new vault. At least one must
// be set. Key is the raw 32-byte key (see ParseKey). The caller owns both
// slices and should clear them after the call.
type InitOptions struct {
	Passphrase []byte
	Key        []byte
}

// String keeps the passphrase and key out of formatted output (T10); it
// shows only which methods are set.
func (o InitOptions) String() string {
	return fmt.Sprintf("vault.InitOptions{Passphrase:%s Key:%s}", setOrEmpty(o.Passphrase), setOrEmpty(o.Key))
}

// GoString implements fmt.GoStringer for %#v.
func (o InitOptions) GoString() string { return o.String() }

// LogValue implements slog.LogValuer.
func (o InitOptions) LogValue() slog.Value {
	return slog.GroupValue(slog.String("passphrase", setOrEmpty(o.Passphrase)), slog.String("key", setOrEmpty(o.Key)))
}

// Format writes the redacted form for every verb (%d, %x and the rest).
func (o InitOptions) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, o.String()) }

// MarshalJSON encodes the redacted form.
func (o InitOptions) MarshalJSON() ([]byte, error) { return json.Marshal(o.String()) }

func setOrEmpty(b []byte) string {
	if len(b) == 0 {
		return "[EMPTY]"
	}
	return "[REDACTED]"
}

// Service owns the DEK. It starts sealed; the DEK exists only in memory
// while unsealed. It is safe for concurrent use.
//
// Byte slices passed in (passphrases, keys, plaintext) and plaintext returned
// stay owned by the caller, who should clear them when done.
type Service struct {
	repo  repository
	cost  kdfCost // for new passphrase slots
	floor kdfCost // minimum accepted when unsealing
	now   func() time.Time
	kdf   chan struct{} // semaphore for Argon2id runs
	// backupGap is the least time between WriteBackup attempts that reach
	// the unseal-secret comparison, so that it is no fast guessing oracle.
	backupGap time.Duration
	backupMu  sync.Mutex
	lastCheck time.Time // guarded by backupMu

	mu  sync.RWMutex
	dek []byte // nil while sealed
	// epoch says which data key dek is (vault_rekeys).
	epoch int64
	// onSeal runs after every seal (OnSeal).
	onSeal func()
}

// New returns a sealed vault backed by db.
func New(db *sql.DB) *Service {
	return &Service{
		repo:  newSQLRepository(db),
		cost:  defaultCost,
		floor: minCost,
		now:   time.Now,
		kdf:   make(chan struct{}, kdfConcurrency),

		backupGap: backupAttemptGap,
	}
}

// String and GoString keep the DEK out of any formatted output.
func (s *Service) String() string { return "vault.Service" }

// GoString implements fmt.GoStringer for %#v.
func (s *Service) GoString() string { return "vault.Service" }

// Status reports whether the vault is initialized and unsealed.
func (s *Service) Status(ctx context.Context) (Status, error) {
	slots, err := s.repo.keySlots(ctx)
	if err != nil {
		return Status{}, err
	}
	st := Status{State: StateUninitialized}
	for _, slot := range slots {
		st.Modes = append(st.Modes, slot.Mode)
	}
	if len(slots) > 0 {
		st.State = StateSealed
		if s.unsealed() {
			st.State = StateUnsealed
		}
	}
	return st, nil
}

func (s *Service) unsealed() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dek != nil
}

func checkPassphrase(p []byte) error {
	switch {
	case len(p) == 0:
		return ErrEmptyPassphrase
	case len(p) < MinPassphraseLen:
		return ErrWeakPassphrase
	case len(p) > MaxPassphraseLen:
		return ErrPassphraseTooLong
	}
	return nil
}

// Initialize creates the DEK, stores it wrapped for each requested unseal
// method, and leaves the vault unsealed.
func (s *Service) Initialize(ctx context.Context, opts InitOptions) error {
	if opts.Passphrase == nil && opts.Key == nil {
		return ErrNoUnsealMethod
	}
	if opts.Passphrase != nil {
		if err := checkPassphrase(opts.Passphrase); err != nil {
			return err
		}
	}
	if opts.Key != nil && len(opts.Key) != keySize {
		return ErrInvalidKey
	}

	dek := make([]byte, keySize)
	_, _ = rand.Read(dek)

	var slots []keySlot
	if opts.Passphrase != nil {
		slot, err := s.passphraseSlot(ctx, id.New(), opts.Passphrase, dek)
		if err != nil {
			zero(dek)
			return err
		}
		slots = append(slots, slot)
	}
	if opts.Key != nil {
		wrapped, err := wrapDEK(opts.Key, dek, ModeKey)
		if err != nil {
			zero(dek)
			return fmt.Errorf("wrapping key: %w", err)
		}
		slots = append(slots, keySlot{ID: id.New(), Mode: ModeKey, WrappedDEK: wrapped, KDFParams: []byte("{}")})
	}

	if err := s.repo.initialize(ctx, slots); err != nil {
		zero(dek)
		return err
	}
	epoch, err := s.repo.epoch(ctx)
	if err != nil {
		zero(dek)
		return err
	}
	s.setDEK(dek, epoch)
	return nil
}

// deriveKEK runs Argon2id under the concurrency limit.
func (s *Service) deriveKEK(ctx context.Context, params kdfParams, passphrase []byte) ([]byte, error) {
	select {
	case s.kdf <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("waiting for key derivation: %w", ctx.Err())
	}
	defer func() { <-s.kdf }()
	return params.deriveKEK(passphrase), nil
}

// passphraseSlot wraps dek under a new passphrase with a fresh salt.
func (s *Service) passphraseSlot(ctx context.Context, slotID string, passphrase, dek []byte) (keySlot, error) {
	params := newKDFParams(s.cost)
	kek, err := s.deriveKEK(ctx, params, passphrase)
	if err != nil {
		return keySlot{}, err
	}
	defer zero(kek)
	wrapped, err := wrapDEK(kek, dek, ModePassphrase)
	if err != nil {
		return keySlot{}, fmt.Errorf("wrapping key: %w", err)
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return keySlot{}, fmt.Errorf("encoding kdf params: %w", err)
	}
	return keySlot{ID: slotID, Mode: ModePassphrase, WrappedDEK: wrapped, KDFParams: raw}, nil
}

// UnsealWithPassphrase unseals the vault with the unseal passphrase. It
// returns ErrAlreadyUnsealed without checking the passphrase when the vault
// is already unsealed, so it cannot be used to guess while running.
func (s *Service) UnsealWithPassphrase(ctx context.Context, passphrase []byte) error {
	p, err := s.PrepareUnsealWithPassphrase(ctx, passphrase)
	if err != nil {
		return err
	}
	return p.Commit()
}

// PrepareUnsealWithPassphrase checks the passphrase and unwraps the DEK
// without installing it, so a caller can record the unseal before it takes
// effect. It returns the same errors as UnsealWithPassphrase. The caller
// must call Commit or Discard on the result.
func (s *Service) PrepareUnsealWithPassphrase(ctx context.Context, passphrase []byte) (*PendingUnseal, error) {
	if s.unsealed() {
		return nil, ErrAlreadyUnsealed
	}
	epoch, err := s.repo.epoch(ctx)
	if err != nil {
		return nil, err
	}
	slot, err := s.slot(ctx, ModePassphrase)
	if err != nil {
		return nil, err
	}
	if len(passphrase) == 0 || len(passphrase) > MaxPassphraseLen {
		return nil, ErrUnsealFailed
	}
	dek, err := s.unwrapPassphrase(ctx, slot, passphrase)
	if err != nil {
		return nil, err
	}
	return &PendingUnseal{s: s, dek: dek, epoch: epoch}, nil
}

// PendingUnseal holds a DEK that unwrapped correctly but is not installed
// yet. It formats and logs redacted.
type PendingUnseal struct {
	s     *Service
	mu    sync.Mutex
	dek   []byte
	epoch int64
}

// Commit installs the DEK. It returns ErrAlreadyUnsealed if the vault was
// unsealed in the meantime, and ErrSealed if the pending unseal was already
// committed or discarded.
func (p *PendingUnseal) Commit() error {
	p.mu.Lock()
	dek := p.dek
	p.dek = nil
	p.mu.Unlock()
	if dek == nil {
		return ErrSealed
	}
	return p.s.setDEKIfSealed(dek, p.epoch)
}

// Discard zeroes the DEK without installing it.
func (p *PendingUnseal) Discard() {
	p.mu.Lock()
	defer p.mu.Unlock()
	zero(p.dek)
	p.dek = nil
}

func (p *PendingUnseal) String() string { return "vault.PendingUnseal" }

// GoString implements fmt.GoStringer for %#v.
func (p *PendingUnseal) GoString() string { return p.String() }

// Format writes the redacted form for every verb (%d, %x and the rest).
func (p *PendingUnseal) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, p.String()) }

// LogValue implements slog.LogValuer.
func (p *PendingUnseal) LogValue() slog.Value { return slog.StringValue(p.String()) }

// MarshalJSON encodes the redacted form.
func (p *PendingUnseal) MarshalJSON() ([]byte, error) { return json.Marshal(p.String()) }

// UnsealWithKey unseals the vault with the raw 32-byte key (see ParseKey).
func (s *Service) UnsealWithKey(ctx context.Context, key []byte) error {
	p, err := s.PrepareUnsealWithKey(ctx, key)
	if err != nil {
		return err
	}
	return p.Commit()
}

// PrepareUnsealWithKey checks the key and unwraps the DEK without
// installing it, like PrepareUnsealWithPassphrase. The caller must call
// Commit or Discard on the result.
func (s *Service) PrepareUnsealWithKey(ctx context.Context, key []byte) (*PendingUnseal, error) {
	if s.unsealed() {
		return nil, ErrAlreadyUnsealed
	}
	epoch, err := s.repo.epoch(ctx)
	if err != nil {
		return nil, err
	}
	slot, err := s.slot(ctx, ModeKey)
	if err != nil {
		return nil, err
	}
	if len(key) != keySize {
		return nil, ErrUnsealFailed
	}
	dek, err := unwrapDEK(key, slot.WrappedDEK, ModeKey)
	if err != nil {
		return nil, ErrUnsealFailed
	}
	return &PendingUnseal{s: s, dek: dek, epoch: epoch}, nil
}

func (s *Service) unwrapPassphrase(ctx context.Context, slot keySlot, passphrase []byte) ([]byte, error) {
	params, err := parseKDFParams(slot.KDFParams, s.floor)
	if err != nil {
		return nil, err
	}
	kek, err := s.deriveKEK(ctx, params, passphrase)
	if err != nil {
		return nil, err
	}
	defer zero(kek)
	dek, err := unwrapDEK(kek, slot.WrappedDEK, ModePassphrase)
	if err != nil {
		return nil, ErrUnsealFailed
	}
	return dek, nil
}

// slot returns the key slot for mode.
func (s *Service) slot(ctx context.Context, mode Mode) (keySlot, error) {
	slots, err := s.repo.keySlots(ctx)
	if err != nil {
		return keySlot{}, err
	}
	if len(slots) == 0 {
		return keySlot{}, ErrNotInitialized
	}
	for _, slot := range slots {
		if slot.Mode == mode {
			return slot, nil
		}
	}
	return keySlot{}, ErrModeNotEnabled
}

// Seal drops the DEK from memory. Secret operations fail until the next
// unseal.
func (s *Service) Seal() {
	s.setDEK(nil, 0)
	if s.onSeal != nil {
		s.onSeal()
	}
}

// OnSeal has f run after every Seal, for what others keep in memory only
// while the vault is open (T221). It is set once, before the vault is used.
func (s *Service) OnSeal(f func()) { s.onSeal = f }

// setDEK replaces the in-memory DEK and zeroes the old one.
func (s *Service) setDEK(dek []byte, epoch int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dek != nil {
		zero(s.dek)
	}
	s.dek, s.epoch = dek, epoch
}

// setDEKIfSealed installs dek unless another unseal won the race; an
// unsealed vault never has its DEK swapped.
func (s *Service) setDEKIfSealed(dek []byte, epoch int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dek != nil {
		zero(dek)
		return ErrAlreadyUnsealed
	}
	s.dek, s.epoch = dek, epoch
	return nil
}

// SetupWithPassphrase initializes the vault with a passphrase during
// first-run setup. If the vault is already initialized (an earlier setup
// attempt stopped before its user was created), it checks the passphrase
// instead: a sealed vault is unsealed with it; an unsealed vault is never
// sealed, and the passphrase must unwrap the DEK already in memory. A
// different passphrase fails with ErrUnsealFailed. Only call it while no
// user exists.
func (s *Service) SetupWithPassphrase(ctx context.Context, passphrase []byte) error {
	err := s.Initialize(ctx, InitOptions{Passphrase: passphrase})
	if !errors.Is(err, ErrAlreadyInitialized) {
		return err
	}
	if !s.unsealed() {
		return s.UnsealWithPassphrase(ctx, passphrase)
	}
	slot, err := s.slot(ctx, ModePassphrase)
	if err != nil {
		return err
	}
	stored, err := s.unwrapPassphrase(ctx, slot, passphrase)
	if err != nil {
		return err
	}
	defer zero(stored)
	return s.withDEK(func(dek []byte) error {
		if subtle.ConstantTimeCompare(stored, dek) != 1 {
			return ErrUnsealFailed
		}
		return nil
	})
}

// TxHook runs inside the transaction that changes a slot, before it commits:
// an audit event written there stands or falls with the change (T18).
type TxHook func(ctx context.Context, tx *sql.Tx) error

// ChangePassphrase rewraps the DEK under a new passphrase with a fresh salt.
// Secrets are not re-encrypted. The vault must be unsealed, and current must
// unwrap the same DEK that is in memory. While sealed it returns ErrSealed
// before looking at either passphrase. record, if not nil, runs in the
// change's transaction.
func (s *Service) ChangePassphrase(ctx context.Context, current, next []byte, record TxHook) error {
	if !s.unsealed() {
		return ErrSealed
	}
	if err := checkPassphrase(next); err != nil {
		return err
	}
	slot, stored, err := s.provePassphrase(ctx, current)
	if err != nil {
		return err
	}
	defer zero(stored)
	if subtle.ConstantTimeCompare(current, next) == 1 {
		return ErrSamePassphrase
	}
	return s.rewrapPassphrase(ctx, slot, slot, stored, next, record)
}

// CheckPassphrase returns nil if passphrase is the vault's unseal
// passphrase. The vault must be unsealed (ErrSealed), so that this is no way
// to guess at a sealed vault; the caller limits attempts as for an unseal.
func (s *Service) CheckPassphrase(ctx context.Context, passphrase []byte) error {
	_, stored, err := s.provePassphrase(ctx, passphrase)
	if err != nil {
		return err
	}
	zero(stored)
	return nil
}

// provePassphrase returns the passphrase slot and the DEK that passphrase
// unwraps from it, which is the one in memory. The caller zeroes the DEK.
func (s *Service) provePassphrase(ctx context.Context, passphrase []byte) (keySlot, []byte, error) {
	if !s.unsealed() {
		return keySlot{}, nil, ErrSealed
	}
	if len(passphrase) == 0 || len(passphrase) > MaxPassphraseLen {
		return keySlot{}, nil, ErrUnsealFailed
	}
	slot, err := s.slot(ctx, ModePassphrase)
	if err != nil {
		return keySlot{}, nil, err
	}
	stored, err := s.unwrapPassphrase(ctx, slot, passphrase)
	if err != nil {
		return keySlot{}, nil, err
	}
	if err := s.matchesDEK(stored); err != nil {
		zero(stored)
		return keySlot{}, nil, err
	}
	return slot, stored, nil
}

// matchesDEK returns ErrUnsealFailed unless stored is the DEK in memory.
func (s *Service) matchesDEK(stored []byte) error {
	return s.withDEK(func(dek []byte) error {
		if subtle.ConstantTimeCompare(stored, dek) != 1 {
			return ErrUnsealFailed
		}
		return nil
	})
}

// rewrapPassphrase replaces slot, a passphrase slot, by one that wraps dek
// under next. When it, or proof, the slot whose secret allowed this, changed
// since it was read, that is ErrSlotChanged.
func (s *Service) rewrapPassphrase(ctx context.Context, proof, slot keySlot, dek, next []byte, record TxHook) error {
	// The slow KDF runs outside the DEK's lock, so Seal is never blocked by
	// Argon2id or the database.
	fresh, err := s.passphraseSlot(ctx, slot.ID, next, dek)
	if err != nil {
		return err
	}
	return s.repo.replaceSlot(ctx, proof, slot, fresh, record)
}

// AddKeySlot wraps the DEK under key (the raw 32-byte unseal key, see
// ParseKey) and stores it as the vault's key slot, so key alone unseals the
// vault from then on. The vault must be unsealed, and passphrase must unwrap
// the DEK in memory: enabling a new way in needs the existing secret, not
// just an unlocked app. While sealed it returns ErrSealed before looking at
// either secret. A vault that already has a key slot returns ErrSlotExists.
func (s *Service) AddKeySlot(ctx context.Context, passphrase, key []byte) error {
	if !s.unsealed() {
		return ErrSealed
	}
	if len(key) != keySize {
		return ErrInvalidKey
	}
	if _, err := s.slot(ctx, ModeKey); err == nil {
		// Before the passphrase, so that the answer says nothing about it.
		return ErrSlotExists
	}
	proof, dek, err := s.provePassphrase(ctx, passphrase)
	if err != nil {
		return err
	}
	defer zero(dek)
	wrapped, err := wrapDEK(key, dek, ModeKey)
	if err != nil {
		return fmt.Errorf("wrapping key: %w", err)
	}
	return s.repo.insertSlot(ctx, proof, keySlot{ID: id.New(), Mode: ModeKey, WrappedDEK: wrapped, KDFParams: []byte("{}")}, nil)
}

// RemoveKeySlot deletes the vault's key slot, so the key no longer unseals
// it. The vault must be unsealed (ErrSealed), and the passphrase slot stays:
// the last unseal method is never removed (ErrLastSlot). Without a key slot
// it returns ErrModeNotEnabled.
func (s *Service) RemoveKeySlot(ctx context.Context) error {
	if !s.unsealed() {
		return ErrSealed
	}
	return s.repo.deleteSlot(ctx, nil, ModeKey, nil)
}

// withDEK runs fn with the DEK held under a read lock, or returns ErrSealed.
func (s *Service) withDEK(fn func(dek []byte) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.dek == nil {
		return ErrSealed
	}
	return fn(s.dek)
}

// PutSecret encrypts plaintext and stores it as a new secret.
func (s *Service) PutSecret(ctx context.Context, plaintext []byte) (string, error) {
	// In a transaction of its own, so that a new data key cannot come between
	// the encryption and the write.
	tx, err := s.repo.begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	secretID, err := s.PutSecretTx(ctx, tx, plaintext)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("storing secret: %w", err)
	}
	return secretID, nil
}

// PutSecretTx is PutSecret inside the caller's transaction, so that the
// secret commits or rolls back with the record that owns it.
func (s *Service) PutSecretTx(ctx context.Context, tx *sql.Tx, plaintext []byte) (string, error) {
	return s.putSecret(ctx, secretStore{q: tx}, nil, plaintext)
}

// PutBoundSecretTx is PutSecretTx for a secret bound to its owner: binding
// (for example the owning record's workspace, ID and kind) is authenticated
// with the ciphertext, so the secret opens only through BoundSecret with
// the same binding (T8). binding must not be empty.
func (s *Service) PutBoundSecretTx(ctx context.Context, tx *sql.Tx, binding, plaintext []byte) (string, error) {
	if len(binding) == 0 {
		return "", ErrNoBinding
	}
	return s.putSecret(ctx, secretStore{q: tx}, binding, plaintext)
}

func (s *Service) putSecret(ctx context.Context, repo secretRepository, binding, plaintext []byte) (string, error) {
	if len(plaintext) > MaxSecretSize {
		return "", ErrSecretTooLarge
	}
	row := secretRow{ID: id.New(), CreatedAt: s.now()}
	err := s.withDEK(func(dek []byte) error {
		var err error
		row.Nonce, row.Ciphertext, err = encrypt(dek, plaintext, secretAAD(row.ID, binding))
		return err
	})
	if err != nil {
		return "", err
	}
	if err := repo.insertSecret(ctx, row); err != nil {
		return "", err
	}
	return row.ID, nil
}

// GetSecret returns the plaintext of secret id. It is for core packages
// only: the credential service built on it (T1.4, T2.3) authorizes and
// audits every reveal of credential contents.
func (s *Service) GetSecret(ctx context.Context, secretID string) ([]byte, error) {
	if !s.unsealed() {
		return nil, ErrSealed
	}
	var plaintext []byte
	err := s.reading(func() error {
		row, err := s.repo.secret(ctx, secretID)
		if err != nil {
			return err
		}
		return s.withDEK(func(dek []byte) error {
			var err error
			plaintext, err = decrypt(dek, row.Nonce, row.Ciphertext, []byte(row.ID))
			if err != nil {
				return ErrCorrupt
			}
			return nil
		})
	})
	return plaintext, err
}

// BoundSecret returns the plaintext of a secret written with
// PutBoundSecretTx or ReplaceBoundSecretTx, reading it through q (the
// database or the caller's transaction). A secret written with another
// binding, or without one, returns ErrCorrupt. Like GetSecret it is for
// core packages only; the caller clears the plaintext after use.
func (s *Service) BoundSecret(ctx context.Context, q Querier, secretID string, binding []byte) ([]byte, error) {
	if len(binding) == 0 {
		return nil, ErrNoBinding
	}
	if !s.unsealed() {
		return nil, ErrSealed
	}
	var plaintext []byte
	err := s.reading(func() error {
		row, err := readSecret(ctx, q, secretID)
		if err != nil {
			return err
		}
		return s.withDEK(func(dek []byte) error {
			var err error
			if plaintext, err = decrypt(dek, row.Nonce, row.Ciphertext, secretAAD(row.ID, binding)); err != nil {
				return ErrCorrupt
			}
			return nil
		})
	})
	return plaintext, err
}

// Querier reads through a *sql.DB or a *sql.Tx.
type Querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// secretAAD is the associated data of a secret: its record ID alone for an
// unbound secret, as written before T2.3b, or a versioned prefix, the ID
// and the owner's binding for a bound one. The prefix keeps the two forms
// apart, and IDs never contain NUL.
func secretAAD(secretID string, binding []byte) []byte {
	if binding == nil {
		return []byte(secretID)
	}
	aad := make([]byte, 0, len(boundAADPrefix)+len(secretID)+1+len(binding))
	aad = append(aad, boundAADPrefix...)
	aad = append(aad, secretID...)
	aad = append(aad, 0)
	return append(aad, binding...)
}

const boundAADPrefix = "lumarack/vault/secret/v1/"

// ReplaceSecret re-encrypts secret id with new plaintext and a new nonce.
func (s *Service) ReplaceSecret(ctx context.Context, secretID string, plaintext []byte) error {
	tx, err := s.repo.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.ReplaceSecretTx(ctx, tx, secretID, plaintext); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("updating secret: %w", err)
	}
	return nil
}

// ReplaceSecretTx is ReplaceSecret inside the caller's transaction.
func (s *Service) ReplaceSecretTx(ctx context.Context, tx *sql.Tx, secretID string, plaintext []byte) error {
	return s.replaceSecret(ctx, secretStore{q: tx}, secretID, nil, plaintext)
}

// ReplaceBoundSecretTx is ReplaceSecretTx for a bound secret (see
// PutBoundSecretTx). It also binds a secret written without one.
func (s *Service) ReplaceBoundSecretTx(ctx context.Context, tx *sql.Tx, secretID string, binding, plaintext []byte) error {
	if len(binding) == 0 {
		return ErrNoBinding
	}
	return s.replaceSecret(ctx, secretStore{q: tx}, secretID, binding, plaintext)
}

func (s *Service) replaceSecret(ctx context.Context, repo secretRepository, secretID string, binding, plaintext []byte) error {
	if len(plaintext) > MaxSecretSize {
		return ErrSecretTooLarge
	}
	row := secretRow{ID: secretID}
	err := s.withDEK(func(dek []byte) error {
		var err error
		row.Nonce, row.Ciphertext, err = encrypt(dek, plaintext, secretAAD(row.ID, binding))
		return err
	})
	if err != nil {
		return err
	}
	now := s.now()
	row.RotatedAt = &now
	return repo.updateSecret(ctx, row)
}

// DeleteSecret removes secret id.
func (s *Service) DeleteSecret(ctx context.Context, secretID string) error {
	if !s.unsealed() {
		return ErrSealed
	}
	return s.repo.deleteSecret(ctx, secretID)
}

// ExpireSecretTx is DeleteSecretTx for a secret whose time is over: it needs
// no key, so that a sealed vault does not keep it longer than promised.
func (s *Service) ExpireSecretTx(ctx context.Context, tx *sql.Tx, secretID string) error {
	return secretStore{q: tx}.deleteSecret(ctx, secretID)
}

// DeleteSecretTx is DeleteSecret inside the caller's transaction.
func (s *Service) DeleteSecretTx(ctx context.Context, tx *sql.Tx, secretID string) error {
	if !s.unsealed() {
		return ErrSealed
	}
	return secretStore{q: tx}.deleteSecret(ctx, secretID)
}
