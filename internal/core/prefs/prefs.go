package prefs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Key names a preference.
type Key string

// The known keys.
const (
	// KeyLayouts is the user's saved window layouts in one workspace.
	KeyLayouts Key = "layouts"
	// KeyMacros is the user's macro state in one workspace (T9.5): the
	// revision of each shared macro they last sent, their shortcuts for
	// shared macros, and the macros pinned to the button bar.
	KeyMacros Key = "macros"
	// KeyHighlightRules is the user's keyword highlighting rules (T9.6),
	// global to all their workspaces.
	KeyHighlightRules Key = "highlight_rules"
	// KeySerialPorts is the user's remembered serial ports in one
	// workspace (T10.5): line settings and an optional host tie per port.
	KeySerialPorts Key = "serial_ports"
	// KeySettings is the user's own settings (R0.10), global.
	KeySettings Key = "settings"
	// KeyLastSession is what the user had open (R0.10), global.
	KeyLastSession Key = "last_session"
	// KeyFavorites and KeyRecent are the user's favourite and recently
	// opened hosts in one workspace (R0.10).
	KeyFavorites Key = "favorites"
	KeyRecent    Key = "recent"
)

// keySpec says where a key lives, how large its value may be and how it
// is checked.
type keySpec struct {
	workspace bool // per workspace; otherwise global
	maxBytes  int
	validate  func([]byte) error
}

// spec returns the key's spec. The list is fixed: a key that is not on it
// is never read or written.
func spec(k Key) (keySpec, bool) {
	switch k {
	case KeyLayouts:
		return keySpec{workspace: true, maxBytes: maxLayoutsValue, validate: validLayoutsValue}, true
	case KeyMacros:
		return keySpec{workspace: true, maxBytes: maxMacrosValue, validate: validMacrosValue}, true
	case KeyHighlightRules:
		return keySpec{maxBytes: maxHighlightValue, validate: validHighlightValue}, true
	case KeySerialPorts:
		return keySpec{workspace: true, maxBytes: maxSerialValue, validate: validSerialValue}, true
	case KeySettings:
		return keySpec{maxBytes: maxSettingsValue, validate: validSettingsValue}, true
	case KeyFavorites:
		return keySpec{workspace: true, maxBytes: maxHostListValue, validate: validHostList(MaxFavorites)}, true
	case KeyRecent:
		return keySpec{workspace: true, maxBytes: maxHostListValue, validate: validHostList(MaxRecent)}, true
	case KeyLastSession:
		return keySpec{maxBytes: maxSessionBytes, validate: validLastSessionValue}, true
	default:
		return keySpec{}, false
	}
}

// Errors.
var (
	// ErrNotFound means no such layout for this user in this workspace.
	ErrNotFound = errors.New("not found")
	// ErrInvalid means a refused value. It wraps a field name, never a value.
	ErrInvalid = errors.New("preference is not valid")
	// ErrTooMany means the user has the most layouts allowed in the workspace.
	ErrTooMany = errors.New("too many layouts")
	// ErrNameTaken means the user has a layout of that name in the workspace.
	ErrNameTaken = errors.New("a layout of that name exists")
	// ErrCorrupt means a stored value does not pass validation. The service
	// never writes one.
	ErrCorrupt = errors.New("stored preference is corrupt")
	// errUnknownKey is a programming error: a key not on the list.
	errUnknownKey = errors.New("unknown preference key")
)

// invalid is ErrInvalid for one field.
func invalid(field string) error { return fmt.Errorf("%w: %s", ErrInvalid, field) }

// Service reads and writes preferences.
type Service struct {
	db  *sql.DB
	now func() time.Time
}

// New returns a service on db.
func New(db *sql.DB) *Service {
	return &Service{db: db, now: time.Now}
}

// queryRower reads through a *sql.DB or a *sql.Tx.
type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// scope checks the key and the workspace argument against the key's spec.
func scope(k Key, workspaceID string) (keySpec, error) {
	sp, ok := spec(k)
	if !ok {
		return keySpec{}, errUnknownKey
	}
	if sp.workspace != (workspaceID != "") {
		return keySpec{}, fmt.Errorf("%w: workspace", ErrInvalid)
	}
	return sp, nil
}

// get reads the user's value of k, validated again; nil when unset.
func get(ctx context.Context, q queryRower, userID, workspaceID string, k Key) ([]byte, error) {
	sp, err := scope(k, workspaceID)
	if err != nil {
		return nil, err
	}
	var raw string
	if workspaceID != "" {
		err = q.QueryRowContext(ctx, `SELECT value FROM user_prefs WHERE user_id = ? AND workspace_id = ? AND key = ?`,
			userID, workspaceID, string(k)).Scan(&raw)
	} else {
		err = q.QueryRowContext(ctx, `SELECT value FROM user_prefs WHERE user_id = ? AND workspace_id IS NULL AND key = ?`,
			userID, string(k)).Scan(&raw)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading preference %s: %w", k, err)
	}
	if len(raw) > sp.maxBytes || sp.validate([]byte(raw)) != nil {
		return nil, fmt.Errorf("%w: %s", ErrCorrupt, k)
	}
	return []byte(raw), nil
}

// put validates value and stores it as the user's value of k.
func (s *Service) put(ctx context.Context, tx *sql.Tx, userID, workspaceID string, k Key, value []byte) error {
	sp, err := scope(k, workspaceID)
	if err != nil {
		return err
	}
	if len(value) > sp.maxBytes {
		return invalid(string(k))
	}
	if err := sp.validate(value); err != nil {
		return err
	}
	now := s.now().UTC().Format(time.RFC3339Nano)
	if workspaceID != "" {
		_, err = tx.ExecContext(ctx, `INSERT INTO user_prefs (user_id, workspace_id, key, value, updated_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (user_id, workspace_id, key) WHERE workspace_id IS NOT NULL
			DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			userID, workspaceID, string(k), string(value), now)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO user_prefs (user_id, workspace_id, key, value, updated_at) VALUES (?, NULL, ?, ?, ?)
			ON CONFLICT (user_id, key) WHERE workspace_id IS NULL
			DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			userID, string(k), string(value), now)
	}
	if err != nil {
		return fmt.Errorf("writing preference %s: %w", k, err)
	}
	return nil
}

// update reads the user's value of k, lets change replace it, and writes
// the result, in one transaction. A nil result deletes the row.
func (s *Service) update(ctx context.Context, userID, workspaceID string, k Key, change func(old []byte) ([]byte, error)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	old, err := get(ctx, tx, userID, workspaceID, k)
	// A corrupt value (never written by the service) is replaced, so that
	// the user can recover by saving again; reads keep refusing it.
	if errors.Is(err, ErrCorrupt) {
		old = nil
	} else if err != nil {
		return err
	}
	value, err := change(old)
	if err != nil {
		return err
	}
	if value == nil {
		var ws any // NULL for a global key; IS matches it
		if workspaceID != "" {
			ws = workspaceID
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_prefs WHERE user_id = ? AND workspace_id IS ? AND key = ?`,
			userID, ws, string(k)); err != nil {
			return fmt.Errorf("deleting preference %s: %w", k, err)
		}
	} else if err := s.put(ctx, tx, userID, workspaceID, k, value); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing preference %s: %w", k, err)
	}
	return nil
}
