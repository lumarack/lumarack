package macro

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/id"
)

// Audit actions. Events carry the name, the scope, the revision and the
// SHA-256 of the old and new body, never the body (Decision 2).
const (
	ActionCreate = "macro.create"
	ActionUpdate = "macro.update"
	ActionDelete = "macro.delete"
)

// Scope says whose a macro is.
type Scope string

// The scopes.
const (
	// Personal macros are seen and written only by their owner.
	Personal Scope = "personal"
	// Shared macros are read by every member of the workspace and written
	// only by its admins.
	Shared Scope = "shared"
)

// Errors. Callers branch on them; none carries a stored value.
var (
	// ErrNotFound means no such macro for this user in this workspace.
	ErrNotFound = errors.New("macro not found")
	// ErrInvalid means a refused field. It wraps the field's name only.
	ErrInvalid = errors.New("macro is not valid")
	// ErrNameTaken means a macro of that name exists in the same scope.
	ErrNameTaken = errors.New("a macro of that name exists")
	// ErrShortcutTaken means another personal macro of the user has that
	// shortcut in the workspace.
	ErrShortcutTaken = errors.New("another macro has that shortcut")
	// ErrTooMany means the scope holds the most macros allowed.
	ErrTooMany = errors.New("too many macros")
	// ErrChanged means the macro's revision is not the one named: someone
	// changed it since it was read.
	ErrChanged = errors.New("the macro changed")
	// ErrCorrupt means a stored row does not pass validation; the service
	// never writes one.
	ErrCorrupt = errors.New("stored macro is corrupt")
	// ErrNotAudited is joined to a refusal whose failure event could not
	// be written; callers log it.
	ErrNotAudited = errors.New("failure event not written")
)

func invalid(field string) error { return fmt.Errorf("%w: %s", ErrInvalid, field) }

// errorCode is the constant word a failure event records for err.
func errorCode(err error) string {
	switch {
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrInvalid):
		return "invalid"
	case errors.Is(err, ErrNameTaken):
		return "name_taken"
	case errors.Is(err, ErrShortcutTaken):
		return "shortcut_taken"
	case errors.Is(err, ErrTooMany):
		return "too_many"
	case errors.Is(err, ErrChanged):
		return "changed"
	default:
		return "internal"
	}
}

// Macro is a stored macro. OwnerID is "" for a shared macro. UpdatedBy is
// "" once that user was deleted; UpdatedByName is their username then.
type Macro struct {
	ID            string
	WorkspaceID   string
	OwnerID       string
	Name          string
	Body          string
	Params        []Param
	Shortcut      string
	Revision      int
	UpdatedBy     string
	UpdatedByName string
	UpdatedAt     time.Time
}

// Scope is the macro's scope.
func (m Macro) Scope() Scope {
	if m.OwnerID == "" {
		return Shared
	}
	return Personal
}

// Revision is a previous revision of a shared macro.
type Revision struct {
	Revision      int
	Name          string
	Body          string
	Params        []Param
	UpdatedBy     string
	UpdatedByName string
	UpdatedAt     time.Time
}

// Change is a new macro's fields, or a macro's changed fields: nil leaves
// a field as it is. Body and Params are checked together: a body that
// adds a placeholder needs its parameter in the same change. Shortcut is
// for personal macros only; "" clears it.
type Change struct {
	Name     *string
	Body     *string
	Params   *[]Param
	Shortcut *string
}

// Service reads and writes macros. Every write and its audit event commit
// in one transaction; a refused write is audited as a failure.
type Service struct {
	db    *sql.DB
	audit *audit.Log
	now   func() time.Time
}

// New returns a service on db that audits to log.
func New(db *sql.DB, log *audit.Log) *Service {
	return &Service{db: db, audit: log, now: time.Now}
}

// queryRower reads through a *sql.DB or a *sql.Tx.
type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// sum is the hex SHA-256 of a body.
func sum(body string) string {
	s := sha256.Sum256([]byte(body))
	return hex.EncodeToString(s[:])
}

// owner is the owner column for a scope: the user for personal, NULL for
// shared.
func owner(scope Scope, userID string) any {
	if scope == Personal {
		return userID
	}
	return nil
}

const selectMacro = `SELECT m.id, m.workspace_id, COALESCE(m.owner_id, ''), m.name, m.body, m.params,
	COALESCE(m.shortcut, ''), m.revision, COALESCE(m.updated_by, ''), COALESCE(u.username, ''), m.updated_at
	FROM macros m LEFT JOIN users u ON u.id = m.updated_by`

type scanner interface{ Scan(dest ...any) error }

func scanMacro(r scanner) (Macro, error) {
	var m Macro
	var params, at string
	if err := r.Scan(&m.ID, &m.WorkspaceID, &m.OwnerID, &m.Name, &m.Body, &params, &m.Shortcut, &m.Revision,
		&m.UpdatedBy, &m.UpdatedByName, &at); err != nil {
		return Macro{}, err
	}
	var err error
	if m.Params, err = decodeParams(params); err != nil {
		return Macro{}, err
	}
	if m.UpdatedAt, err = time.Parse(time.RFC3339Nano, at); err != nil {
		return Macro{}, ErrCorrupt
	}
	// Every row is checked again as it is read: a stored body the service
	// would refuse is never handed out to be sent.
	if !ValidName(m.Name) || !ValidBody(m.Body) || checkParams(m.Body, m.Params) != nil || !ValidShortcut(m.Shortcut) ||
		m.Revision < 1 {
		return Macro{}, ErrCorrupt
	}
	return m, nil
}

// List returns the workspace's shared macros and the user's personal ones
// in it, shared first, each by name.
func (s *Service) List(ctx context.Context, userID, workspaceID string) ([]Macro, error) {
	rows, err := s.db.QueryContext(ctx, selectMacro+`
		WHERE m.workspace_id = ? AND (m.owner_id IS NULL OR m.owner_id = ?)
		ORDER BY m.owner_id IS NOT NULL, m.name COLLATE NOCASE, m.id`, workspaceID, userID)
	if err != nil {
		return nil, fmt.Errorf("listing macros: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Macro{}
	for rows.Next() {
		m, err := scanMacro(rows)
		if errors.Is(err, ErrCorrupt) {
			continue // never handed out; repaired by deleting it
		}
		if err != nil {
			return nil, fmt.Errorf("reading macro: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing macros: %w", err)
	}
	return out, nil
}

// get reads one macro of the scope: a shared macro of the workspace, or a
// personal macro of the user in it.
func get(ctx context.Context, q queryRower, userID, workspaceID string, scope Scope, macroID string) (Macro, error) {
	var row *sql.Row
	if scope == Personal {
		row = q.QueryRowContext(ctx, selectMacro+` WHERE m.workspace_id = ? AND m.owner_id = ? AND m.id = ?`,
			workspaceID, userID, macroID)
	} else {
		row = q.QueryRowContext(ctx, selectMacro+` WHERE m.workspace_id = ? AND m.owner_id IS NULL AND m.id = ?`,
			workspaceID, macroID)
	}
	m, err := scanMacro(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Macro{}, ErrNotFound
	}
	if err != nil && !errors.Is(err, ErrCorrupt) {
		return Macro{}, fmt.Errorf("reading macro: %w", err)
	}
	return m, err
}

// Get returns one macro the user can see: a shared macro of the
// workspace or one of their personal macros in it.
func (s *Service) Get(ctx context.Context, userID, workspaceID, macroID string) (Macro, error) {
	m, err := get(ctx, s.db, userID, workspaceID, Shared, macroID)
	if errors.Is(err, ErrNotFound) {
		m, err = get(ctx, s.db, userID, workspaceID, Personal, macroID)
	}
	return m, err
}

// Check reports whether the user can see the macro in the workspace at
// revision: nil if so, ErrNotFound if they cannot see it, ErrChanged if it
// is at another revision. MultiExec and Run Command call it before they
// record a macro's ID and revision next to the final text they audit.
func (s *Service) Check(ctx context.Context, userID, workspaceID, macroID string, revision int) error {
	m, err := s.Get(ctx, userID, workspaceID, macroID)
	if err != nil {
		if errors.Is(err, ErrCorrupt) {
			return ErrNotFound
		}
		return err
	}
	if m.Revision != revision {
		return ErrChanged
	}
	return nil
}

// Revisions returns the kept previous revisions of a shared macro, newest
// first. A personal macro has none and answers ErrNotFound.
func (s *Service) Revisions(ctx context.Context, workspaceID, macroID string) ([]Revision, error) {
	if _, err := get(ctx, s.db, "", workspaceID, Shared, macroID); err != nil && !errors.Is(err, ErrCorrupt) {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT r.revision, r.name, r.body, r.params, COALESCE(r.updated_by, ''),
		COALESCE(u.username, ''), r.updated_at FROM macro_revisions r LEFT JOIN users u ON u.id = r.updated_by
		WHERE r.workspace_id = ? AND r.macro_id = ? ORDER BY r.revision DESC LIMIT ?`, workspaceID, macroID, KeepRevisions)
	if err != nil {
		return nil, fmt.Errorf("listing macro revisions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Revision{}
	for rows.Next() {
		var r Revision
		var params, at string
		if err := rows.Scan(&r.Revision, &r.Name, &r.Body, &params, &r.UpdatedBy, &r.UpdatedByName, &at); err != nil {
			return nil, fmt.Errorf("reading macro revision: %w", err)
		}
		ps, err := decodeParams(params)
		t, terr := time.Parse(time.RFC3339Nano, at)
		if err != nil || terr != nil || !ValidName(r.Name) || !ValidBody(r.Body) || checkParams(r.Body, ps) != nil {
			continue // a corrupt revision is skipped, never shown
		}
		r.Params, r.UpdatedAt = ps, t
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing macro revisions: %w", err)
	}
	return out, nil
}

// newEvent is a success event for the action on a macro.
func newEvent(action, actorID, workspaceID string, scope Scope, target string) audit.Event {
	return audit.Event{UserID: auditID(actorID), WorkspaceID: auditID(workspaceID), Target: target,
		Action: action, Result: "success", Details: map[string]any{"scope": string(scope)}}
}

// auditID returns v, or "invalid" if the audit log would refuse it or a
// viewer could misread it, so a refused change with bad input is still
// recorded.
func auditID(v string) string {
	if len(v) > 64 || !utf8.ValidString(v) {
		return "invalid"
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return "invalid"
		}
	}
	return v
}

// validScope refuses a scope that is neither personal nor shared.
func validScope(scope Scope, userID string) error {
	if (scope != Personal && scope != Shared) || userID == "" {
		return invalid("scope")
	}
	return nil
}

// Create stores a new macro of the scope in the workspace for the actor:
// theirs for personal, the workspace's for shared. Name and Body are
// required.
func (s *Service) Create(ctx context.Context, actorID, workspaceID string, scope Scope, c Change) (Macro, error) {
	m := Macro{ID: id.New(), WorkspaceID: workspaceID, Revision: 1, UpdatedBy: actorID}
	if scope == Personal {
		m.OwnerID = actorID
	}
	ev := newEvent(ActionCreate, actorID, workspaceID, scope, "macro:"+m.ID)
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := validScope(scope, actorID); err != nil {
			return err
		}
		if c.Name == nil || c.Body == nil {
			return invalid("macro")
		}
		if err := apply(&m, c); err != nil {
			return err
		}
		ev.Details["name"], ev.Details["revision"] = m.Name, m.Revision
		ev.Details["new_sha256"], ev.Details["body_bytes"], ev.Details["params"] = sum(m.Body), len(m.Body), len(m.Params)
		if err := s.checkLimit(ctx, tx, actorID, workspaceID, scope); err != nil {
			return err
		}
		if err := free(ctx, tx, m); err != nil {
			return err
		}
		params, err := encodeParams(m.Params)
		if err != nil {
			return err
		}
		m.UpdatedAt = s.now().UTC()
		if _, err := tx.ExecContext(ctx, `INSERT INTO macros (id, workspace_id, owner_id, name, body, params, shortcut,
			revision, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, NULLIF(?, ''), ?, ?, ?)`,
			m.ID, workspaceID, owner(scope, actorID), m.Name, m.Body, params, m.Shortcut, m.Revision, actorID,
			m.UpdatedAt.Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("creating macro: %w", err)
		}
		return nil
	})
	if err != nil {
		return Macro{}, err
	}
	return s.reread(ctx, actorID, workspaceID, scope, m)
}

// Update changes a macro of the scope at revision. A change to the name,
// the body or the parameters makes a new revision; for a shared macro, the
// one it replaces is kept with the previous ones, at most KeepRevisions.
func (s *Service) Update(ctx context.Context, actorID, workspaceID string, scope Scope, macroID string, revision int, c Change) (Macro, error) {
	var m Macro
	ev := newEvent(ActionUpdate, actorID, workspaceID, scope, "macro:"+auditID(macroID))
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := validScope(scope, actorID); err != nil {
			return err
		}
		old, err := get(ctx, tx, actorID, workspaceID, scope, macroID)
		if err != nil && !errors.Is(err, ErrCorrupt) {
			return err
		}
		corrupt := errors.Is(err, ErrCorrupt)
		ev.Details["name"], ev.Details["revision"] = old.Name, old.Revision
		if corrupt {
			// A row that does not read back is replaced only whole.
			if c.Name == nil || c.Body == nil || c.Params == nil {
				return ErrCorrupt
			}
			if old, err = rawRow(ctx, tx, actorID, workspaceID, scope, macroID); err != nil {
				return err
			}
		}
		if old.Revision != revision {
			return ErrChanged
		}
		m = old
		if err := apply(&m, c); err != nil {
			return err
		}
		content := m.Name != old.Name || m.Body != old.Body || !sameParams(m.Params, old.Params) || corrupt
		if content {
			m.Revision = old.Revision + 1
		}
		ev.Details["name"], ev.Details["revision"] = m.Name, m.Revision
		if m.Name != old.Name {
			ev.Details["old_name"] = auditText(old.Name)
		}
		ev.Details["old_sha256"], ev.Details["new_sha256"] = sum(old.Body), sum(m.Body)
		ev.Details["body_bytes"], ev.Details["params"] = len(m.Body), len(m.Params)
		if scope == Personal && m.Shortcut != old.Shortcut {
			ev.Details["shortcut"] = m.Shortcut
		}
		if err := free(ctx, tx, m); err != nil {
			return err
		}
		params, err := encodeParams(m.Params)
		if err != nil {
			return err
		}
		if content && scope == Shared && !corrupt {
			if err := s.keepRevision(ctx, tx, old); err != nil {
				return err
			}
		}
		m.UpdatedBy, m.UpdatedAt = actorID, s.now().UTC()
		if _, err := tx.ExecContext(ctx, `UPDATE macros SET name = ?, body = ?, params = ?, shortcut = NULLIF(?, ''),
			revision = ?, updated_by = ?, updated_at = ? WHERE workspace_id = ? AND id = ? AND owner_id IS ?`,
			m.Name, m.Body, params, m.Shortcut, m.Revision, actorID, m.UpdatedAt.Format(time.RFC3339Nano),
			workspaceID, m.ID, owner(scope, actorID)); err != nil {
			return fmt.Errorf("updating macro: %w", err)
		}
		return nil
	})
	if err != nil {
		return Macro{}, err
	}
	return s.reread(ctx, actorID, workspaceID, scope, m)
}

// Delete deletes a macro of the scope, with its kept revisions.
func (s *Service) Delete(ctx context.Context, actorID, workspaceID string, scope Scope, macroID string) error {
	ev := newEvent(ActionDelete, actorID, workspaceID, scope, "macro:"+auditID(macroID))
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := validScope(scope, actorID); err != nil {
			return err
		}
		m, err := get(ctx, tx, actorID, workspaceID, scope, macroID)
		if errors.Is(err, ErrCorrupt) {
			m, err = rawRow(ctx, tx, actorID, workspaceID, scope, macroID)
		}
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["revision"] = auditText(m.Name), m.Revision
		ev.Details["old_sha256"] = sum(m.Body)
		res, err := tx.ExecContext(ctx, `DELETE FROM macros WHERE workspace_id = ? AND id = ? AND owner_id IS ?`,
			workspaceID, macroID, owner(scope, actorID))
		if err != nil {
			return fmt.Errorf("deleting macro: %w", err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		return nil
	})
}

// rawRow reads the name, body and revision of a row that get found
// corrupt, so it can be replaced or deleted through the audited methods.
// Its name is cut and cleaned before it reaches an event.
func rawRow(ctx context.Context, tx *sql.Tx, userID, workspaceID string, scope Scope, macroID string) (Macro, error) {
	m := Macro{ID: macroID, WorkspaceID: workspaceID}
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(owner_id, ''), name, body, revision FROM macros
		WHERE workspace_id = ? AND id = ? AND owner_id IS ?`,
		workspaceID, macroID, owner(scope, userID)).Scan(&m.OwnerID, &m.Name, &m.Body, &m.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return Macro{}, ErrNotFound
	}
	if err != nil {
		return Macro{}, fmt.Errorf("reading macro: %w", err)
	}
	m.Name = auditText(m.Name)
	return m, nil
}

// auditText is a name as an event may hold it: valid, cut to 64
// characters, without control or format characters.
func auditText(v string) string {
	v = strings.ToValidUTF8(v, "?")
	v = strings.Map(func(r rune) rune {
		if forbidden(r) {
			return '?'
		}
		return r
	}, v)
	if r := []rune(v); len(r) > MaxNameRunes {
		v = string(r[:MaxNameRunes])
	}
	return v
}

// apply checks c and applies it to m.
func apply(m *Macro, c Change) error {
	if c.Name != nil {
		if !ValidName(*c.Name) {
			return invalid("name")
		}
		m.Name = *c.Name
	}
	if c.Body != nil {
		if !ValidBody(*c.Body) {
			return invalid("body")
		}
		m.Body = *c.Body
	}
	if c.Params != nil {
		m.Params = append([]Param(nil), (*c.Params)...)
	}
	if m.Params == nil {
		m.Params = []Param{}
	}
	if err := checkParams(m.Body, m.Params); err != nil {
		return err
	}
	m.Params = orderParams(m.Body, m.Params)
	if c.Shortcut != nil {
		if m.OwnerID == "" && *c.Shortcut != "" {
			// A shared macro's shortcut is each user's own, kept in their
			// preferences (Decision 7).
			return invalid("shortcut")
		}
		if !ValidShortcut(*c.Shortcut) {
			return invalid("shortcut")
		}
		m.Shortcut = *c.Shortcut
	}
	return nil
}

func sameParams(a, b []Param) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].Default != b[i].Default || a[i].Description != b[i].Description ||
			!slices.Equal(a[i].Choices, b[i].Choices) {
			return false
		}
	}
	return true
}

// checkLimit refuses a new macro past the scope's limit.
func (s *Service) checkLimit(ctx context.Context, tx *sql.Tx, userID, workspaceID string, scope Scope) error {
	var n int
	var err error
	limit := MaxShared
	if scope == Personal {
		limit = MaxPersonal
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM macros WHERE workspace_id = ? AND owner_id = ?`,
			workspaceID, userID).Scan(&n)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM macros WHERE workspace_id = ? AND owner_id IS NULL`,
			workspaceID).Scan(&n)
	}
	if err != nil {
		return fmt.Errorf("counting macros: %w", err)
	}
	if n >= limit {
		return ErrTooMany
	}
	return nil
}

// free refuses a name or shortcut that another macro of the same scope
// already has.
func free(ctx context.Context, tx *sql.Tx, m Macro) error {
	var own any
	if m.OwnerID != "" {
		own = m.OwnerID
	}
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM macros WHERE workspace_id = ? AND owner_id IS ?
		AND name = ? COLLATE NOCASE AND id <> ?)`, m.WorkspaceID, own, m.Name, m.ID).Scan(&taken); err != nil {
		return fmt.Errorf("checking macro name: %w", err)
	}
	if taken {
		return ErrNameTaken
	}
	if m.Shortcut == "" {
		return nil
	}
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM macros WHERE workspace_id = ? AND owner_id = ?
		AND shortcut = ? AND id <> ?)`, m.WorkspaceID, m.OwnerID, m.Shortcut, m.ID).Scan(&taken); err != nil {
		return fmt.Errorf("checking macro shortcut: %w", err)
	}
	if taken {
		return ErrShortcutTaken
	}
	return nil
}

// keepRevision stores old as a previous revision of its shared macro and
// drops all but the newest KeepRevisions.
func (s *Service) keepRevision(ctx context.Context, tx *sql.Tx, old Macro) error {
	params, err := encodeParams(old.Params)
	if err != nil {
		return err
	}
	var by any
	if old.UpdatedBy != "" {
		by = old.UpdatedBy
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO macro_revisions (macro_id, workspace_id, revision, name, body, params,
		updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, old.ID, old.WorkspaceID, old.Revision, old.Name, old.Body,
		params, by, old.UpdatedAt.UTC().Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("keeping macro revision: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM macro_revisions WHERE workspace_id = ? AND macro_id = ? AND revision NOT IN
		(SELECT revision FROM macro_revisions WHERE workspace_id = ? AND macro_id = ? ORDER BY revision DESC LIMIT ?)`,
		old.WorkspaceID, old.ID, old.WorkspaceID, old.ID, KeepRevisions); err != nil {
		return fmt.Errorf("dropping old macro revisions: %w", err)
	}
	return nil
}

// reread returns the stored macro with its editor's name; if it cannot be
// read back, the written fields.
func (s *Service) reread(ctx context.Context, actorID, workspaceID string, scope Scope, m Macro) (Macro, error) {
	got, err := get(ctx, s.db, actorID, workspaceID, scope, m.ID)
	if err != nil {
		// The write committed; the caller still gets what was written.
		return m, nil
	}
	return got, nil
}

// write runs fn and appends ev in one transaction. A refused or failed fn
// is audited as a failure with a constant error code.
func (s *Service) write(ctx context.Context, ev *audit.Event, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		// Release the write lock before the failure event takes it.
		_ = tx.Rollback()
		return s.auditFailure(ctx, *ev, err)
	}
	if err := s.audit.AppendTx(ctx, tx, *ev); err != nil {
		if !errors.Is(err, audit.ErrInvalidEvent) {
			return err
		}
		_ = tx.Rollback()
		ev.Details = map[string]any{"scope": ev.Details["scope"]}
		return s.auditFailure(ctx, *ev, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// failureAuditTimeout bounds writing a failure event after the request is
// gone.
const failureAuditTimeout = 5 * time.Second

// auditFailure records a failed change and returns cause, joined with
// ErrNotAudited if the event could not be written. The event is written
// even if the request's context is cancelled.
func (s *Service) auditFailure(ctx context.Context, ev audit.Event, cause error) error {
	ev.Result = "failure"
	ev.Details["error"] = errorCode(cause)
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := s.audit.Append(actx, ev); err != nil {
		return fmt.Errorf("%w (%w: %w)", cause, ErrNotAudited, err)
	}
	return cause
}
