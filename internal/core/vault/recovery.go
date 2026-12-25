package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/lumarack/lumarack/internal/id"
)

// The recovery key (R0.15) is 32 random bytes that wrap the DEK with
// AES-256-GCM, as a key file's key does, in a slot of its own. It is written
// for people: "LRK1", then the key and the first 3 bytes of a SHA-256 over
// it, in Crockford's base32 (no I, L, O or U), in groups of four. The check
// catches a typing error before the slot is tried; a wrong key passes it
// once in 16 million.
const (
	recoveryPrefix    = "LRK1"
	recoveryAlphabet  = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	recoveryCheckSize = 3
	recoveryChars     = (keySize + recoveryCheckSize) * 8 / 5 // 56, with no bits left over
	recoveryCheckInfo = "lumarack/vault/recovery-key/v1/"
	// maxRecoveryInput bounds what is parsed: the key with room for spaces.
	maxRecoveryInput = 256
)

// RecoveryKey is a new recovery key in its written form. It is shown once;
// it formats, logs and marshals redacted, and the holder calls Clear.
type RecoveryKey struct{ text []byte }

// Text is the written form. The slice is the key's own: Clear overwrites it.
func (k RecoveryKey) Text() []byte { return k.text }

// Clear overwrites the key.
func (k RecoveryKey) Clear() { zero(k.text) }

func (k RecoveryKey) String() string { return "vault.RecoveryKey{[REDACTED]}" }

// GoString implements fmt.GoStringer for %#v.
func (k RecoveryKey) GoString() string { return k.String() }

// Format writes the redacted form for every verb (%d, %x and the rest).
func (k RecoveryKey) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, k.String()) }

// LogValue implements slog.LogValuer.
func (k RecoveryKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

// MarshalJSON encodes the redacted form.
func (k RecoveryKey) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }

func recoveryCheck(key []byte) []byte {
	h := sha256.New()
	h.Write([]byte(recoveryCheckInfo))
	h.Write(key)
	return h.Sum(nil)[:recoveryCheckSize]
}

// formatRecoveryKey writes key as LRK1-XXXX-…, 14 groups of four.
func formatRecoveryKey(key []byte) []byte {
	raw := append(bytes.Clone(key), recoveryCheck(key)...)
	defer zero(raw)
	out := make([]byte, 0, len(recoveryPrefix)+recoveryChars*5/4)
	out = append(out, recoveryPrefix...)
	var acc uint32
	bits, n := 0, 0
	for _, b := range raw {
		acc = acc<<8 | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			if n%4 == 0 {
				out = append(out, '-')
			}
			out = append(out, recoveryAlphabet[acc>>bits&31])
			n++
		}
	}
	return out
}

// ParseRecoveryKey reads a written recovery key into its 32 bytes, which the
// caller clears. Upper and lower case, spaces, line breaks and dashes do not
// matter, the prefix may be missing, and O reads as 0, I and L as 1.
// Everything else is ErrInvalidRecoveryKey, with no hint at the place.
func ParseRecoveryKey(text []byte) ([]byte, error) {
	if len(text) > maxRecoveryInput {
		return nil, ErrInvalidRecoveryKey
	}
	chars := make([]byte, 0, len(text))
	defer func() { zero(chars[:cap(chars)]) }()
	for _, c := range text {
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-':
			continue
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		}
		chars = append(chars, c)
	}
	digits := chars
	if len(digits) == recoveryChars+len(recoveryPrefix) {
		if !bytes.HasPrefix(digits, []byte(recoveryPrefix)) {
			return nil, ErrInvalidRecoveryKey
		}
		digits = digits[len(recoveryPrefix):]
	}
	if len(digits) != recoveryChars {
		return nil, ErrInvalidRecoveryKey
	}
	raw := make([]byte, 0, keySize+recoveryCheckSize)
	defer func() { zero(raw[:cap(raw)]) }()
	var acc uint32
	bits := 0
	for _, c := range digits {
		switch c {
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		v := bytes.IndexByte([]byte(recoveryAlphabet), c)
		if v < 0 {
			return nil, ErrInvalidRecoveryKey
		}
		acc = acc<<5 | uint32(v) // #nosec G115 -- 0 to 31
		if bits += 5; bits >= 8 {
			bits -= 8
			raw = append(raw, byte(acc>>bits)) // #nosec G115 -- the low byte is meant
		}
	}
	if subtle.ConstantTimeCompare(raw[keySize:], recoveryCheck(raw[:keySize])) != 1 {
		return nil, ErrInvalidRecoveryKey
	}
	return bytes.Clone(raw[:keySize]), nil
}

// CreateRecoveryKey makes a new recovery key, which unseals the vault from
// then on, and returns it for the only time. An earlier one stops working.
// The vault must be unsealed (ErrSealed), and passphrase must be its unseal
// passphrase (ErrUnsealFailed): a new way in needs the existing secret, not
// just an unlocked app. record runs in the change's transaction and learns
// whether a key was replaced.
func (s *Service) CreateRecoveryKey(ctx context.Context, passphrase []byte, record func(replaced bool) TxHook) (RecoveryKey, error) {
	proof, dek, err := s.provePassphrase(ctx, passphrase)
	if err != nil {
		return RecoveryKey{}, err
	}
	defer zero(dek)
	key := make([]byte, keySize)
	defer zero(key)
	_, _ = rand.Read(key) // never fails; see crypto/rand
	wrapped, err := wrapDEK(key, dek, ModeRecovery)
	if err != nil {
		return RecoveryKey{}, fmt.Errorf("wrapping key: %w", err)
	}
	slot := keySlot{ID: id.New(), Mode: ModeRecovery, WrappedDEK: wrapped, KDFParams: []byte("{}")}
	if err := s.repo.putSlot(ctx, proof, slot, record); err != nil {
		return RecoveryKey{}, err
	}
	return RecoveryKey{text: formatRecoveryKey(key)}, nil
}

// RemoveRecoveryKey deletes the recovery key's slot, with the same proof as
// creating it. Without a recovery key it returns ErrModeNotEnabled.
func (s *Service) RemoveRecoveryKey(ctx context.Context, passphrase []byte, record TxHook) error {
	proof, dek, err := s.provePassphrase(ctx, passphrase)
	if err != nil {
		return err
	}
	zero(dek)
	return s.repo.deleteSlot(ctx, &proof, ModeRecovery, record)
}

// PrepareUnsealWithRecoveryKey checks a written recovery key and unwraps the
// DEK without installing it, like PrepareUnsealWithPassphrase. A text that
// is no recovery key is ErrInvalidRecoveryKey, one that is not this vault's
// ErrUnsealFailed. The caller must call Commit or Discard on the result.
func (s *Service) PrepareUnsealWithRecoveryKey(ctx context.Context, text []byte) (*PendingUnseal, error) {
	if s.unsealed() {
		return nil, ErrAlreadyUnsealed
	}
	epoch, err := s.repo.epoch(ctx)
	if err != nil {
		return nil, err
	}
	_, dek, err := s.unwrapRecovery(ctx, text)
	if err != nil {
		return nil, err
	}
	return &PendingUnseal{s: s, dek: dek, epoch: epoch}, nil
}

// SetPassphraseWithRecoveryKey sets a new unseal passphrase for someone who
// has the recovery key instead of the current one. The vault must be
// unsealed (ErrSealed). The recovery key stays valid.
func (s *Service) SetPassphraseWithRecoveryKey(ctx context.Context, text, next []byte, record TxHook) error {
	if !s.unsealed() {
		return ErrSealed
	}
	if err := checkPassphrase(next); err != nil {
		return err
	}
	proof, dek, err := s.unwrapRecovery(ctx, text)
	if err != nil {
		return err
	}
	defer zero(dek)
	if err := s.matchesDEK(dek); err != nil {
		return err
	}
	slot, err := s.slot(ctx, ModePassphrase)
	if errors.Is(err, ErrModeNotEnabled) {
		// A vault restored for a key file only gets its first passphrase.
		fresh, err := s.passphraseSlot(ctx, id.New(), next, dek)
		if err != nil {
			return err
		}
		return s.repo.insertSlot(ctx, proof, fresh, record)
	}
	if err != nil {
		return err
	}
	return s.rewrapPassphrase(ctx, proof, slot, dek, next, record)
}

// unwrapRecovery returns the recovery slot and the DEK that the written key
// unwraps from it.
func (s *Service) unwrapRecovery(ctx context.Context, text []byte) (keySlot, []byte, error) {
	slot, err := s.slot(ctx, ModeRecovery)
	if err != nil {
		return keySlot{}, nil, err
	}
	key, err := ParseRecoveryKey(text)
	if err != nil {
		return keySlot{}, nil, err
	}
	defer zero(key)
	dek, err := unwrapDEK(key, slot.WrappedDEK, ModeRecovery)
	if err != nil {
		return keySlot{}, nil, ErrUnsealFailed
	}
	return slot, dek, nil
}
