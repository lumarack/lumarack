package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/org"
)

// Bounds on the inventory.
const (
	// MaxHosts is how many hosts one workspace may hold.
	MaxHosts = 20000
	// MaxEndpoints is how many endpoints one host may have.
	MaxEndpoints = 16
	// MaxNotesBytes is the longest host note, in bytes.
	MaxNotesBytes = 4096
)

// Errors returned for refused changes. Each is audited as a failure.
var (
	ErrNotFound         = errors.New("host, endpoint or folder not found")
	ErrInvalidName      = errors.New("name must be 1 to 128 bytes of text without control characters")
	ErrInvalidNotes     = errors.New("notes must be at most 4096 bytes of text")
	ErrNameTaken        = errors.New("a host with this name already exists in the workspace")
	ErrTooManyHosts     = errors.New("the workspace already holds the maximum number of hosts")
	ErrTooManyEndpoints = errors.New("the host already has the maximum number of endpoints")
	ErrInUse            = errors.New("the host is the jump host of folders or hosts")
	ErrInvalidKind      = errors.New("endpoint kind must be ssh, bmc, https, vnc or rdp")
	ErrInvalidAddress   = errors.New("address must be an IP address or DNS name that is not loopback, link-local or multicast")
	ErrInvalidPort      = errors.New("port must be between 1 and 65535")
	ErrInvalidDriver    = errors.New("driver is not valid for this endpoint kind")
)

// ErrNotAudited is joined to a returned error when its failure event could
// not be written; callers must log it.
var ErrNotAudited = errors.New("failure event not written")

// refusals are the errors audited with their text; settings refusals come
// from org.
var refusals = []error{ErrNotFound, ErrInvalidName, ErrInvalidNotes, ErrNameTaken, ErrInvalidIcon, ErrTooManyHosts,
	ErrTooManyEndpoints, ErrInUse, ErrInvalidKind, ErrInvalidAddress, ErrInvalidPort, ErrInvalidDriver,
	ErrInvalidTags, ErrTooManyTags, ErrInvalidFilter, ErrSmartFolderNotFound, ErrSmartFolderNameTaken,
	ErrTooManySmartFolders, ErrInvalidLogin, org.ErrInvalidSettings, org.ErrUnknownRef, org.ErrProfileAssignment,
	org.ErrFolderPermission, org.ErrJumpHostPermission}

func refused(err error) bool {
	for _, r := range refusals {
		if errors.Is(err, r) {
			return true
		}
	}
	_, ok := errors.AsType[*LoginError](err)
	return ok
}

// Service manages hosts and endpoints. Every write and its audit event
// commit in one transaction; a refused write is audited as a failure.
type Service struct {
	db    *sql.DB
	audit *audit.Log
	authz org.Authorizer
	pins  []PinReader
}

// PinReader reads, inside an endpoint update's transaction, the pinned
// and pending fingerprints ("" when none) that another package keeps for
// an endpoint, so that a move's event names the pins its triggers remove
// (T18). sshx and tlslegacy provide one each; inventory never reads their
// tables itself (AGENTS.md rule 1).
type PinReader func(ctx context.Context, tx *sql.Tx, endpointID string) (pinned, pending string, err error)

// Option configures a Service.
type Option func(*Service)

// WithPinReaders adds the readers a moved endpoint's event consults.
func WithPinReaders(readers ...PinReader) Option {
	return func(s *Service) { s.pins = append(s.pins, readers...) }
}

// New returns a service on db that writes its audit events to log and
// checks profile assignment (T45) with authz.
func New(db *sql.DB, log *audit.Log, authz org.Authorizer, opts ...Option) *Service {
	s := &Service{db: db, audit: log, authz: authz}
	for _, o := range opts {
		o(s)
	}
	return s
}

// write runs fn in a transaction and appends ev in it. If fn fails, the
// transaction rolls back and ev is audited as a failure.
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
		// An event the log refuses is recorded as an internal failure
		// without its details, so the attempt is still audited.
		_ = tx.Rollback()
		ev.Details = map[string]any{}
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
// even if the request's context is cancelled. Errors other than refusals
// are recorded as "internal", never with the database error text.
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
