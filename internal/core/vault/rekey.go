package vault

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lumarack/lumarack/internal/id"
)

// A new data key (R0.17, T212). Changing the passphrase or revoking the
// recovery key does not change the DEK, so an old secret together with an old
// copy of its slot still opens the database as it is today. Rekey encrypts
// every secret again under a new DEK, with the same primitives, in one
// transaction: afterwards nothing that opened the vault before opens what is
// stored from then on. It cannot reach copies made before.

// Errors of Rekey.
var (
	// ErrUnclaimed: a stored secret that no part of Lumarack claims, or that
	// two claim. It could not be bound again, so nothing was changed.
	ErrUnclaimed = errors.New("a stored secret has no known owner")
	// ErrKeyNeeded: the vault has a key slot, and the key that opens it was
	// not given: the slot would be lost.
	ErrKeyNeeded = errors.New("the key of the vault's key slot is needed")
	// ErrStaleKey: the vault got a new data key since this was begun.
	ErrStaleKey = errors.New("the vault got a new data key meanwhile")
)

// SecretRef names a stored secret and what it is bound to; Binding is nil for
// one without.
type SecretRef struct {
	ID      string
	Binding []byte
}

// SecretOwner lists every secret a package has stored, read through q.
type SecretOwner func(ctx context.Context, q SecretQuerier) ([]SecretRef, error)

// SecretQuerier reads through a *sql.DB or a *sql.Tx.
type SecretQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// ListSecrets is a SecretOwner's helper: query selects an ID and up to six
// texts, from which bind makes the binding.
func ListSecrets(ctx context.Context, q SecretQuerier, query string, parts int, bind func(p []string) []byte) ([]SecretRef, error) {
	rows, err := q.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("listing secrets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []SecretRef
	for rows.Next() {
		var ref SecretRef
		p := make([]string, parts)
		dest := []any{&ref.ID}
		for i := range p {
			dest = append(dest, &p[i])
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, fmt.Errorf("listing secrets: %w", err)
		}
		ref.Binding = bind(p)
		out = append(out, ref)
	}
	return out, rows.Err()
}

// RekeyOptions are what a new data key needs. The caller owns the slices.
type RekeyOptions struct {
	// Passphrase is the unseal passphrase, which stays.
	Passphrase []byte
	// Key is the raw key of the key slot (a key file or the keychain), which
	// stays, too. DropKey removes the slot instead.
	Key     []byte
	DropKey bool
	Owners  []SecretOwner
	// Record runs in the change's transaction.
	Record func(RekeyResult) TxHook
}

// RekeyResult says what a new data key covered. Unreadable counts secrets that
// could not be read before either; they stay as they are.
type RekeyResult struct {
	Secrets, Unreadable      int
	KeySlot, DroppedKey, New bool // New: there is a new recovery key
	Epoch                    int64
}

// Rekey gives the vault a new data key. The vault must be unsealed and the
// passphrase right. All of it happens in one transaction, or nothing: every
// secret is encrypted again and checked, every way to unseal wraps the new key,
// and a recovery key is replaced by the one returned (empty when there was
// none).
func (s *Service) Rekey(ctx context.Context, o RekeyOptions) (RekeyResult, RecoveryKey, error) {
	var res RekeyResult
	proof, old, err := s.provePassphrase(ctx, o.Passphrase)
	if err != nil {
		return res, RecoveryKey{}, err
	}
	defer zero(old)
	slots, err := s.repo.keySlots(ctx)
	if err != nil {
		return res, RecoveryKey{}, err
	}
	next := make([]byte, keySize)
	_, _ = rand.Read(next) // never fails; see crypto/rand
	installed := false
	defer func() {
		if !installed {
			zero(next)
		}
	}()
	var recovery RecoveryKey
	fresh := make([]keySlot, 0, len(slots))
	for _, slot := range slots {
		n := keySlot{ID: id.New(), Mode: slot.Mode, KDFParams: []byte("{}")}
		switch slot.Mode {
		case ModePassphrase:
			if n, err = s.passphraseSlot(ctx, n.ID, o.Passphrase, next); err != nil {
				return res, RecoveryKey{}, err
			}
		case ModeKey:
			if o.DropKey {
				res.DroppedKey = true
				continue
			}
			have, err := unwrapDEK(o.Key, slot.WrappedDEK, ModeKey)
			if len(o.Key) != keySize || err != nil || subtle.ConstantTimeCompare(have, old) != 1 {
				zero(have)
				return res, RecoveryKey{}, ErrKeyNeeded
			}
			zero(have)
			if n.WrappedDEK, err = wrapDEK(o.Key, next, ModeKey); err != nil {
				return res, RecoveryKey{}, fmt.Errorf("wrapping key: %w", err)
			}
			res.KeySlot = true
		case ModeRecovery:
			key := make([]byte, keySize)
			_, _ = rand.Read(key)
			n.WrappedDEK, err = wrapDEK(key, next, ModeRecovery)
			recovery, res.New = RecoveryKey{text: formatRecoveryKey(key)}, true
			zero(key)
			if err != nil {
				return res, RecoveryKey{}, fmt.Errorf("wrapping key: %w", err)
			}
		default:
			return res, RecoveryKey{}, fmt.Errorf("vault mode %q: %w", slot.Mode, ErrModeNotEnabled)
		}
		fresh = append(fresh, n)
	}
	tx, err := s.repo.begin(ctx)
	if err != nil {
		recovery.Clear()
		return res, RecoveryKey{}, err
	}
	fail := func(err error) (RekeyResult, RecoveryKey, error) {
		_ = tx.Rollback()
		recovery.Clear()
		return RekeyResult{}, RecoveryKey{}, err
	}
	// From here on nobody else writes: a secret stored a moment ago is seen, and
	// the next one waits until the new key is in place.
	if err := replaceSlots(ctx, tx, proof, slots, fresh); err != nil {
		return fail(err)
	}
	if res.Secrets, res.Unreadable, err = reencrypt(ctx, tx, o.Owners, old, next); err != nil {
		return fail(err)
	}
	if err := tx.QueryRowContext(ctx, `INSERT INTO vault_rekeys (id, epoch, at) VALUES (1, 1, ?1)
		ON CONFLICT (id) DO UPDATE SET epoch = epoch + 1, at = ?1, compacted = 0 RETURNING epoch`, s.now().UTC().Format(time.RFC3339)).Scan(&res.Epoch); err != nil {
		return fail(fmt.Errorf("counting a new data key: %w", err))
	}
	if o.Record != nil {
		if err := o.Record(res)(ctx, tx); err != nil {
			return fail(fmt.Errorf("recording a new data key: %w", err))
		}
	}
	// Whoever encrypts holds this lock only while they do, never while they
	// wait for the database, so waiting for it here cannot end in a deadlock.
	s.mu.Lock()
	defer s.mu.Unlock()
	if subtle.ConstantTimeCompare(s.dek, old) != 1 { // sealed meanwhile
		return fail(ErrSealed)
	}
	if err := tx.Commit(); err != nil {
		return fail(fmt.Errorf("committing a new data key: %w", err))
	}
	zero(s.dek)
	s.dek, s.epoch, installed = next, res.Epoch, true
	return res, recovery, nil
}

func replaceSlots(ctx context.Context, tx *sql.Tx, proof keySlot, was, fresh []keySlot) error {
	for _, slot := range was {
		res, err := tx.ExecContext(ctx, `DELETE FROM vault_keys WHERE id = ? AND mode = ? AND wrapped_dek = ?`, slot.ID, string(slot.Mode), slot.WrappedDEK)
		if err != nil {
			return fmt.Errorf("replacing the vault's keys: %w", err)
		}
		if err := requireOneRow(res, ErrSlotChanged); err != nil {
			return err
		}
	}
	var left int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vault_keys`).Scan(&left); err != nil {
		return fmt.Errorf("replacing the vault's keys: %w", err)
	}
	if left != 0 { // a way to unseal that was added meanwhile
		return ErrSlotChanged
	}
	found := false
	for _, slot := range was {
		found = found || slot.ID == proof.ID && subtle.ConstantTimeCompare(slot.WrappedDEK, proof.WrappedDEK) == 1
	}
	if !found {
		return ErrSlotChanged
	}
	for _, slot := range fresh {
		if _, err := tx.ExecContext(ctx, `INSERT INTO vault_keys (id, mode, wrapped_dek, kdf_params) VALUES (?, ?, ?, ?)`,
			slot.ID, string(slot.Mode), slot.WrappedDEK, string(slot.KDFParams)); err != nil {
			return fmt.Errorf("replacing the vault's keys: %w", err)
		}
	}
	return nil
}

// reencrypt encrypts every row of secrets again. Each must have exactly one
// owner: a row nobody knows is not left behind unreadable, it stops everything.
func reencrypt(ctx context.Context, tx *sql.Tx, owners []SecretOwner, old, next []byte) (done, unreadable int, err error) {
	refs := map[string][]byte{}
	for _, owner := range owners {
		list, err := owner(ctx, tx)
		if err != nil {
			return 0, 0, err
		}
		for _, r := range list {
			if _, twice := refs[r.ID]; twice {
				return 0, 0, ErrUnclaimed
			}
			refs[r.ID] = r.Binding
		}
	}
	var ids []string
	rows, err := tx.QueryContext(ctx, `SELECT id FROM secrets ORDER BY id`)
	if err != nil {
		return 0, 0, fmt.Errorf("listing secrets: %w", err)
	}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			_ = rows.Close()
			return 0, 0, fmt.Errorf("listing secrets: %w", err)
		}
		ids = append(ids, v)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, 0, fmt.Errorf("listing secrets: %w", err)
	}
	for _, secretID := range ids {
		bind, known := refs[secretID]
		if !known {
			return 0, 0, ErrUnclaimed
		}
		row, err := readSecret(ctx, tx, secretID)
		if err != nil {
			return 0, 0, err
		}
		aad := secretAAD(secretID, bind)
		plain, err := decrypt(old, row.Nonce, row.Ciphertext, aad)
		if err != nil && bind != nil {
			// Written before secrets were bound to their owners (T2.3b); it stays
			// as it is, unbound.
			aad = secretAAD(secretID, nil)
			plain, err = decrypt(old, row.Nonce, row.Ciphertext, aad)
		}
		if err != nil {
			unreadable++
			continue
		}
		nonce, sealed, err := encrypt(next, plain, aad)
		if err == nil {
			var again []byte
			if again, err = decrypt(next, nonce, sealed, aad); err == nil && subtle.ConstantTimeCompare(again, plain) != 1 {
				err = ErrCorrupt
			}
			zero(again)
		}
		zero(plain)
		if err != nil {
			return 0, 0, fmt.Errorf("encrypting a secret again: %w", err)
		}
		// Not rotated_at: the secret itself is no newer than before.
		if _, err := tx.ExecContext(ctx, `UPDATE secrets SET ciphertext = ?, nonce = ? WHERE id = ?`, sealed, nonce, secretID); err != nil {
			return 0, 0, fmt.Errorf("storing a secret again: %w", err)
		}
		done++
	}
	return done, unreadable, nil
}

func (r sqlRepository) begin(ctx context.Context) (*sql.Tx, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("starting transaction: %w", err)
	}
	return tx, nil
}

// epoch reads how often the vault got a new data key.
func (r sqlRepository) epoch(ctx context.Context) (int64, error) {
	var n int64
	// A backup of an older version is opened before it is migrated.
	if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'vault_rekeys'`).Scan(&n); err != nil || n == 0 {
		return 0, err
	}
	n = 0
	err := r.db.QueryRowContext(ctx, `SELECT epoch FROM vault_rekeys WHERE id = 1`).Scan(&n)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("reading the data key's number: %w", err)
	}
	return n, nil
}

// current returns ErrStaleKey unless the data key in memory is the one the
// database uses now.
func (s *Service) current(ctx context.Context) error {
	n, err := s.repo.epoch(ctx)
	if err != nil {
		return err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.dek != nil && s.epoch != n {
		return ErrStaleKey
	}
	return nil
}

// reading runs open, which reads a secret and decrypts it, once more if the
// data key changed in between.
func (s *Service) reading(open func() error) error {
	at := func() int64 {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.epoch
	}
	before := at()
	err := open()
	if errors.Is(err, ErrCorrupt) && at() != before {
		return open()
	}
	return err
}
