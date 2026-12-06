package vault

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// keySlot is one wrapped copy of the DEK (a vault_keys row).
type keySlot struct {
	ID         string
	Mode       Mode
	WrappedDEK []byte
	KDFParams  []byte // JSON; "{}" for key mode
}

// secretRow is one encrypted secret (a secrets row).
type secretRow struct {
	ID         string
	Ciphertext []byte
	Nonce      []byte
	CreatedAt  time.Time
	RotatedAt  *time.Time
}

// repository is the vault's storage. Only the vault reads or writes the
// vault_keys and secrets tables.
type repository interface {
	keySlots(ctx context.Context) ([]keySlot, error)
	// initialize inserts the first slots, or returns ErrAlreadyInitialized
	// if any slot exists. The check and the insert are one transaction.
	initialize(ctx context.Context, slots []keySlot) error
	updateSlot(ctx context.Context, slot keySlot) error
	// insertSlot adds a slot to an initialized vault, or returns
	// ErrSlotExists if its mode already has one.
	insertSlot(ctx context.Context, slot keySlot) error
	// deleteSlot removes the slot of mode, refusing to remove the last
	// slot (ErrLastSlot) or a mode without one (ErrModeNotEnabled).
	deleteSlot(ctx context.Context, mode Mode) error
	secretRepository
}

// secretRepository stores secrets rows, through the database or a
// caller's transaction (the ...Tx methods of Service).
type secretRepository interface {
	insertSecret(ctx context.Context, s secretRow) error
	secret(ctx context.Context, id string) (secretRow, error)
	updateSecret(ctx context.Context, s secretRow) error
	deleteSecret(ctx context.Context, id string) error
}

// dbtx is a *sql.DB or a *sql.Tx.
type dbtx interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// secretStore implements secretRepository on q.
type secretStore struct {
	q dbtx
}

type sqlRepository struct {
	secretStore
	db *sql.DB
}

func newSQLRepository(db *sql.DB) sqlRepository {
	return sqlRepository{secretStore: secretStore{q: db}, db: db}
}

const timeFormat = time.RFC3339Nano

func (r sqlRepository) keySlots(ctx context.Context) ([]keySlot, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id, mode, wrapped_dek, kdf_params FROM vault_keys ORDER BY mode`)
	if err != nil {
		return nil, fmt.Errorf("reading vault keys: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var slots []keySlot
	for rows.Next() {
		var (
			s    keySlot
			kdf  string
			mode string
		)
		if err := rows.Scan(&s.ID, &mode, &s.WrappedDEK, &kdf); err != nil {
			return nil, fmt.Errorf("reading vault keys: %w", err)
		}
		s.Mode, s.KDFParams = Mode(mode), []byte(kdf)
		slots = append(slots, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading vault keys: %w", err)
	}
	return slots, nil
}

func (r sqlRepository) initialize(ctx context.Context, slots []keySlot) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("initializing vault: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vault_keys`).Scan(&n); err != nil {
		return fmt.Errorf("initializing vault: %w", err)
	}
	if n > 0 {
		return ErrAlreadyInitialized
	}
	for _, s := range slots {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO vault_keys (id, mode, wrapped_dek, kdf_params) VALUES (?, ?, ?, ?)`,
			s.ID, string(s.Mode), s.WrappedDEK, string(s.KDFParams)); err != nil {
			return fmt.Errorf("initializing vault: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("initializing vault: %w", err)
	}
	return nil
}

func (r sqlRepository) updateSlot(ctx context.Context, s keySlot) error {
	res, err := r.db.ExecContext(ctx,
		`UPDATE vault_keys SET wrapped_dek = ?, kdf_params = ? WHERE id = ? AND mode = ?`,
		s.WrappedDEK, string(s.KDFParams), s.ID, string(s.Mode))
	if err != nil {
		return fmt.Errorf("updating vault key: %w", err)
	}
	return requireOneRow(res, ErrModeNotEnabled)
}

func (r sqlRepository) insertSlot(ctx context.Context, s keySlot) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("adding vault key: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var total, same int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*), coalesce(sum(mode = ?), 0) FROM vault_keys`, string(s.Mode)).Scan(&total, &same); err != nil {
		return fmt.Errorf("adding vault key: %w", err)
	}
	switch {
	case total == 0:
		return ErrNotInitialized
	case same > 0:
		return ErrSlotExists
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO vault_keys (id, mode, wrapped_dek, kdf_params) VALUES (?, ?, ?, ?)`,
		s.ID, string(s.Mode), s.WrappedDEK, string(s.KDFParams)); err != nil {
		return fmt.Errorf("adding vault key: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("adding vault key: %w", err)
	}
	return nil
}

func (r sqlRepository) deleteSlot(ctx context.Context, mode Mode) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("removing vault key: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var total, same int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*), coalesce(sum(mode = ?), 0) FROM vault_keys`, string(mode)).Scan(&total, &same); err != nil {
		return fmt.Errorf("removing vault key: %w", err)
	}
	switch {
	case same == 0:
		return ErrModeNotEnabled
	case total <= 1:
		return ErrLastSlot
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vault_keys WHERE mode = ?`, string(mode)); err != nil {
		return fmt.Errorf("removing vault key: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("removing vault key: %w", err)
	}
	return nil
}

func (r secretStore) insertSecret(ctx context.Context, s secretRow) error {
	if _, err := r.q.ExecContext(ctx,
		`INSERT INTO secrets (id, ciphertext, nonce, created_at) VALUES (?, ?, ?, ?)`,
		s.ID, s.Ciphertext, s.Nonce, s.CreatedAt.UTC().Format(timeFormat)); err != nil {
		return fmt.Errorf("storing secret: %w", err)
	}
	return nil
}

func (r secretStore) secret(ctx context.Context, id string) (secretRow, error) {
	return readSecret(ctx, r.q, id)
}

// readSecret reads secret id through q.
func readSecret(ctx context.Context, q Querier, id string) (secretRow, error) {
	s := secretRow{ID: id}
	var created string
	var rotated sql.NullString
	err := q.QueryRowContext(ctx,
		`SELECT ciphertext, nonce, created_at, rotated_at FROM secrets WHERE id = ?`, id,
	).Scan(&s.Ciphertext, &s.Nonce, &created, &rotated)
	if errors.Is(err, sql.ErrNoRows) {
		return secretRow{}, ErrNotFound
	}
	if err != nil {
		return secretRow{}, fmt.Errorf("reading secret: %w", err)
	}
	if s.CreatedAt, err = time.Parse(timeFormat, created); err != nil {
		return secretRow{}, fmt.Errorf("reading secret: %w", err)
	}
	if rotated.Valid {
		t, err := time.Parse(timeFormat, rotated.String)
		if err != nil {
			return secretRow{}, fmt.Errorf("reading secret: %w", err)
		}
		s.RotatedAt = &t
	}
	return s, nil
}

func (r secretStore) updateSecret(ctx context.Context, s secretRow) error {
	var rotated any
	if s.RotatedAt != nil {
		rotated = s.RotatedAt.UTC().Format(timeFormat)
	}
	res, err := r.q.ExecContext(ctx,
		`UPDATE secrets SET ciphertext = ?, nonce = ?, rotated_at = ? WHERE id = ?`,
		s.Ciphertext, s.Nonce, rotated, s.ID)
	if err != nil {
		return fmt.Errorf("updating secret: %w", err)
	}
	return requireOneRow(res, ErrNotFound)
}

func (r secretStore) deleteSecret(ctx context.Context, id string) error {
	res, err := r.q.ExecContext(ctx, `DELETE FROM secrets WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("deleting secret: %w", err)
	}
	return requireOneRow(res, ErrNotFound)
}

func requireOneRow(res sql.Result, none error) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("checking result: %w", err)
	}
	if n == 0 {
		return none
	}
	return nil
}
