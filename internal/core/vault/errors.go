package vault

import "errors"

// Sentinel errors. None of them carries secret material.
var (
	ErrNotInitialized     = errors.New("vault is not initialized")
	ErrAlreadyInitialized = errors.New("vault is already initialized")
	ErrSealed             = errors.New("vault is sealed")
	ErrAlreadyUnsealed    = errors.New("vault is already unsealed")
	// ErrUnsealFailed is returned for a wrong passphrase or key alike, with
	// no detail about which part was wrong.
	ErrUnsealFailed       = errors.New("unseal failed")
	ErrModeNotEnabled     = errors.New("unseal mode is not enabled")
	ErrSlotExists         = errors.New("unseal mode is already enabled")
	ErrLastSlot           = errors.New("the last unseal method cannot be removed")
	ErrNoUnsealMethod     = errors.New("at least one unseal method is required")
	ErrSlotChanged        = errors.New("the unseal method was changed meanwhile")
	ErrSamePassphrase     = errors.New("the new passphrase is the current one")
	ErrInvalidRecoveryKey = errors.New("not a recovery key: a character is missing, wrong or in the wrong place")
	ErrEmptyPassphrase    = errors.New("passphrase must not be empty")
	ErrWeakPassphrase     = errors.New("passphrase is too short")
	ErrPassphraseTooLong  = errors.New("passphrase is too long")
	ErrSecretTooLarge     = errors.New("secret is too large")
	ErrInvalidKey         = errors.New("key must be base64 of exactly 32 bytes")
	ErrWeakKDF            = errors.New("stored key derivation parameters are below the minimum")
	ErrInvalidKDF         = errors.New("stored key derivation parameters are invalid")
	ErrNotFound           = errors.New("secret not found")
	// ErrCorrupt means a stored secret failed authentication: it was
	// tampered with, moved to another record, or encrypted under another DEK.
	ErrCorrupt = errors.New("secret failed integrity check")
	// ErrNoBinding means a bound-secret method was called without a
	// binding; it is a programming error.
	ErrNoBinding = errors.New("bound secret needs a binding")
)

// errDecrypt is the internal result of any failed AES-GCM open.
var errDecrypt = errors.New("decryption failed")
