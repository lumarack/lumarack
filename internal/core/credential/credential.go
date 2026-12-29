// Package credential manages credential profiles: a username and a secret
// (a password or an SSH private key) that hosts use through folder settings
// and host overrides. The secret is encrypted by the vault in the same
// transaction as the profile and its audit event, and no method returns it.
package credential

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Bounds on credential profiles.
const (
	// MaxProfiles is how many profiles one workspace may hold.
	MaxProfiles = 1000
	// MaxPasswordBytes is the longest password, in bytes.
	MaxPasswordBytes = 1024
	// MaxPrivateKeyBytes is the longest PEM private key, in bytes.
	MaxPrivateKeyBytes = 16 << 10
	// maxBMCUsernameBytes is the longest BMC username, in bytes.
	maxBMCUsernameBytes = 64
)

// Errors returned for refused changes. Each is audited as a failure with
// its text, which never contains a submitted value.
var (
	ErrNotFound          = errors.New("credential profile not found")
	ErrInvalidName       = errors.New("name must be 1 to 128 bytes of text without control characters")
	ErrNameTaken         = errors.New("a credential profile with this name already exists in the workspace")
	ErrInvalidKind       = errors.New("kind must be ssh or bmc, and BMC profiles hold a password")
	ErrInvalidUsername   = errors.New("username is not valid for this kind of profile")
	ErrInvalidPassword   = errors.New("password must be 1 to 1024 bytes of text without control characters")
	ErrInvalidPrivateKey = errors.New("the private key must be an Ed25519 key or an RSA key of 2048 to 8192 bits, in OpenSSH, PEM or PuTTY format, with its passphrase if it has one")
	ErrTooMany           = errors.New("the workspace already holds the maximum number of credential profiles")
	ErrInUse             = errors.New("the credential profile is used by folders or hosts")
	ErrWrongKind         = errors.New("the credential profile is of another kind")
	ErrUnreadable        = errors.New("the stored secret cannot be read; replace it")
	// ErrChanged refuses a change made for a login that someone changed
	// meanwhile (T158).
	ErrChanged = errors.New("the credential profile changed since it was read")
	// ErrNoPrevious means that nothing can be undone: no earlier login is
	// kept, or its time is over.
	ErrNoPrevious = errors.New("no earlier login is kept for this credential profile")
)

// ErrNotAudited is joined to a returned error when its failure event could
// not be written; callers must log it.
var ErrNotAudited = errors.New("failure event not written")

// refusals are the errors audited with their text. vault.ErrSealed is one:
// a write while sealed is a refusal, not a fault.
var refusals = []error{ErrNotFound, ErrInvalidName, ErrNameTaken, ErrInvalidKind, ErrInvalidUsername,
	ErrInvalidPassword, ErrInvalidPrivateKey, ErrTooMany, ErrInUse, ErrWrongKind, ErrUnreadable, ErrChanged, ErrNoPrevious,
	ErrInvalidGenerate, ErrInvalidComment, ErrNewAddress, ErrKeyLocked, ErrKeyPassphrase, ErrKeyTries, ErrKeyNotLocked, ErrKeyUnproven, ErrPasswordTries, vault.ErrSealed, rbac.ErrForbidden, rbac.ErrNotMember}

func refused(err error) bool {
	for _, r := range refusals {
		if errors.Is(err, r) {
			return true
		}
	}
	return false
}

// Kind is what a profile is for: SSH or a BMC.
type Kind string

// Profile kinds; org checks settings against the same values.
const (
	KindSSH Kind = org.ProfileKindSSH
	KindBMC Kind = org.ProfileKindBMC
	// KindVNC holds a password for VNC targets only (R0.12, T138).
	KindVNC Kind = org.ProfileKindVNC
)

// SecretType is the form of a profile's secret.
type SecretType string

// Secret types. BMC profiles hold passwords only.
const (
	SecretPassword   SecretType = "password"
	SecretPrivateKey SecretType = "private_key"
)

// validKind reports whether kind and secret type go together.
func validKind(k Kind, t SecretType) bool {
	switch k {
	case KindSSH:
		return t == SecretPassword || t == SecretPrivateKey
	case KindBMC, KindVNC:
		return t == SecretPassword
	}
	return false
}

// Vault is what the service needs from the vault: secret writes inside the
// service's own transaction, and reads, each bound to the owning profile
// (see binding).
type Vault interface {
	PutBoundSecretTx(ctx context.Context, tx *sql.Tx, binding, plaintext []byte) (string, error)
	ReplaceBoundSecretTx(ctx context.Context, tx *sql.Tx, secretID string, binding, plaintext []byte) error
	DeleteSecretTx(ctx context.Context, tx *sql.Tx, secretID string) error
	ExpireSecretTx(ctx context.Context, tx *sql.Tx, secretID string) error
	BoundSecret(ctx context.Context, q vault.Querier, secretID string, binding []byte) ([]byte, error)
}

// Authorizer is the rbac.Authorize check.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// Service manages credential profiles. Every write, its secret and its
// audit event commit in one transaction; a refused write is audited as a
// failure.
type Service struct {
	db    *sql.DB
	audit *audit.Log
	vault Vault
	authz Authorizer
	now   func() time.Time
	// anyAddress is for tests of what comes after the check.
	anyAddress bool
	// keys are the opened ones of keys stored locked; seals counts how often
	// the vault was sealed.
	keys  *openKeys
	seals atomic.Int64
}

// New returns a service on db that encrypts secrets with v, checks reveal
// and use with authz, and writes its audit events to log.
func New(db *sql.DB, log *audit.Log, v Vault, authz Authorizer) *Service {
	return &Service{db: db, audit: log, vault: v, authz: authz, now: time.Now, keys: newOpenKeys()}
}

// binding is the associated data that ties a profile's secret to the
// workspace, profile, kind and secret type it was written for, none of
// which change after create. A secret_ref moved to another profile or
// workspace, or a changed kind, then fails to decrypt (T8).
func binding(workspaceID, profileID string, k Kind, t SecretType) []byte {
	return []byte("credential:" + workspaceID + ":" + profileID + ":" + string(k) + ":" + string(t))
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
// are recorded as "internal", never with their text.
func (s *Service) auditFailure(ctx context.Context, ev audit.Event, cause error) error {
	ev.Result = "failure"
	ev.Details["error"] = "internal"
	if refused(cause) {
		ev.Details["error"] = refusalText(cause)
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := s.audit.Append(actx, ev); err != nil {
		return fmt.Errorf("%w (%w: %w)", cause, ErrNotAudited, err)
	}
	return cause
}

// Refusal returns the sentinel that a refused change wraps, or nil for any
// other error. Its text never holds a submitted value.
func Refusal(err error) error {
	for _, r := range refusals {
		if errors.Is(err, r) {
			return r
		}
	}
	return nil
}

// refusalText is the constant text of the refusal err wraps, never a
// wrapping message.
func refusalText(err error) string {
	for _, r := range refusals {
		if errors.Is(err, r) {
			return r.Error()
		}
	}
	return "internal"
}

func newEvent(action, actorID, workspaceID, target string) audit.Event {
	return audit.Event{UserID: auditID(actorID), WorkspaceID: auditID(workspaceID), Target: target,
		Action: action, Result: "success", Details: map[string]any{}}
}

// maxAuditID is the longest ID the audit log accepts.
const maxAuditID = 64

// auditID returns v, or "invalid" if the audit log would reject it or a
// log viewer could render it as something else.
func auditID(v string) string {
	if len(v) > maxAuditID || !utf8.ValidString(v) {
		return "invalid"
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return "invalid"
		}
	}
	return v
}
