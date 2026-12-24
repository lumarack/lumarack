package org

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// Bounds on the organization tree.
const (
	// MaxDepth is how many levels deep folders may nest; a top-level
	// folder is at depth 1.
	MaxDepth = 32
	// MaxFolders is how many folders one workspace may hold.
	MaxFolders = 10000
	// MaxSortOrder is the largest sort order a folder may have.
	MaxSortOrder = 1_000_000
	// maxNameLen is the longest workspace or folder name, in bytes.
	maxNameLen = 128
)

// Errors returned for refused changes. Each is audited as a failure.
var (
	ErrNotFound         = errors.New("workspace or folder not found")
	ErrInvalidName      = errors.New("name must be 1 to 128 bytes of text without control characters")
	ErrInvalidColor     = errors.New("color is not one of the workspace colors")
	ErrInvalidSortOrder = errors.New("sort order must be between 0 and 1000000")
	ErrNameTaken        = errors.New("name is already in use")
	ErrCycle            = errors.New("a folder cannot move into itself or one of its subfolders")
	ErrTooDeep          = errors.New("folders nest at most 32 levels deep")
	ErrTooMany          = errors.New("the workspace already holds the maximum number of folders")
	ErrNotEmpty         = errors.New("only empty folders and workspaces can be deleted")
	ErrWorkspaceChanged = errors.New("the workspace is not what the admin confirmed")
)

// ErrCorrupt means the stored folder tree has a cycle or is deeper than
// MaxDepth. The service never writes such a tree; it is reported, not
// audited as a refusal.
var ErrCorrupt = errors.New("folder tree is corrupt")

var refusals = []error{ErrNotFound, ErrInvalidName, ErrInvalidColor, ErrInvalidSortOrder,
	ErrNameTaken, ErrCycle, ErrTooDeep, ErrTooMany, ErrNotEmpty, ErrWorkspaceChanged, ErrInvalidSettings, ErrUnknownRef, ErrProfileAssignment,
	ErrFolderPermission, ErrJumpHostPermission}

func refused(err error) bool {
	for _, r := range refusals {
		if errors.Is(err, r) {
			return true
		}
	}
	return false
}

// Colors are the workspace colors, by name; the UI maps each to a design
// token. The empty string means no color.
var Colors = []string{"", "gray", "blue", "green", "amber", "red", "purple"}

func validColor(c string) bool {
	for _, v := range Colors {
		if c == v {
			return true
		}
	}
	return false
}

// CleanName is cleanName for other packages' names, such as host names.
func CleanName(name string) (string, error) { return cleanName(name) }

// cleanName trims name and checks it: 1 to maxNameLen bytes of UTF-8, no
// control characters, no format characters (bidirectional overrides,
// zero-width characters) and no line or paragraph separators, which could
// make a name display as something else or look like another name.
func cleanName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > maxNameLen || !utf8.ValidString(name) {
		return "", ErrInvalidName
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return "", ErrInvalidName
		}
	}
	return name, nil
}

func validSortOrder(n int) bool { return n >= 0 && n <= MaxSortOrder }

// Service manages workspaces and the folder tree. Every write and its audit
// event commit in one transaction; a refused write is audited as a failure.
type Service struct {
	db    *sql.DB
	audit *audit.Log
	authz Authorizer
}

// New returns a service on db that writes its audit events to log and
// checks profile assignment (T45) with authz.
func New(db *sql.DB, log *audit.Log, authz Authorizer) *Service {
	return &Service{db: db, audit: log, authz: authz}
}

// write runs fn in a transaction and appends ev in it. If fn returns a
// refusal, the transaction rolls back and ev is audited as a failure.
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
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// ErrNotAudited is joined to a returned error when its failure event could
// not be written; callers must log it.
var ErrNotAudited = errors.New("failure event not written")

// failureAuditTimeout bounds writing a failure event after the request is
// gone.
const failureAuditTimeout = 5 * time.Second

// auditFailure records a failed change and returns cause, joined with
// ErrNotAudited if the event could not be written. The event is written
// even if the request's context is cancelled, so a client cannot drop it by
// disconnecting. Errors other than refusals are recorded as "internal",
// never with the database error text.
func (s *Service) auditFailure(ctx context.Context, ev audit.Event, cause error) error {
	ev.Result = "failure"
	ev.Details["error"] = "internal"
	if refused(cause) {
		ev.Details["error"] = cause.Error()
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := s.audit.Append(actx, ev); err != nil {
		return fmt.Errorf("%w (%w: %w)", cause, ErrNotAudited, err)
	}
	return cause
}

// newEvent builds a success event; write turns it into a failure if the
// change is refused.
func newEvent(action, actorID, workspaceID, target string) audit.Event {
	return audit.Event{UserID: auditID(actorID), WorkspaceID: auditID(workspaceID), Target: target,
		Action: action, Result: "success", Details: map[string]any{}}
}

// maxAuditID is the longest ID the audit log accepts.
const maxAuditID = 64

// auditID returns v, or "invalid" if the audit log would reject it, so that
// a refused change with bad input is still recorded.
func auditID(v string) string {
	if len(v) > maxAuditID || !utf8.ValidString(v) {
		return "invalid"
	}
	// No control or format characters: a log viewer or export must not
	// render a client-chosen ID as something else.
	for _, r := range v {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return "invalid"
		}
	}
	return v
}

// nullable maps an empty ID to SQL NULL.
func nullable(v string) any {
	if v == "" {
		return nil
	}
	return v
}
