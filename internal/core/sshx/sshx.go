package sshx

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx/knownkeys"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Bounds on connections.
const (
	// DialTimeout bounds one TCP dial.
	DialTimeout = 10 * time.Second
	// HandshakeTimeout bounds one SSH handshake, from the version exchange
	// to the end of authentication.
	HandshakeTimeout = 15 * time.Second
	// MaxBannerBytes is the most of a server's pre-auth banner kept.
	MaxBannerBytes = 4 << 10
	// maxResolvedAddrs is how many resolved addresses are checked and tried.
	maxResolvedAddrs = 8
	// maxKeyBytes is the longest host key stored, matching the schema.
	maxKeyBytes = 16 << 10
)

// Errors callers branch on. Each refusal is audited with its text, which
// never contains a key, server output or a submitted value.
var (
	ErrNotFound            = errors.New("host or SSH endpoint not found")
	ErrHostKeyUnconfirmed  = errors.New("the host key is not confirmed; a workspace admin must confirm it")
	ErrHostKeyChanged      = errors.New("the host key changed; a workspace admin must confirm the new key")
	ErrHostKeyType         = errors.New("the host key type is not accepted")
	ErrNoPendingKey        = errors.New("no host key is waiting for confirmation")
	ErrFingerprintMismatch = errors.New("the host key waiting for confirmation has another fingerprint")
	ErrDeniedAddress       = errors.New("the endpoint's address is not allowed")
	ErrUnreachable         = errors.New("the endpoint cannot be reached")
	ErrHandshake           = errors.New("the SSH handshake failed")
	ErrEndpointChanged     = errors.New("the endpoint's address or port changed during the connection")
	ErrChainChanged        = errors.New("the host key was read through other jump hosts than the host now uses")
	// ErrPendingNotStored is joined to a refused key when it could not be
	// stored for an admin to confirm.
	ErrPendingNotStored = errors.New("the host key could not be stored for confirmation")
	// ErrNotAudited is joined to a returned error when its failure event
	// could not be written; callers must log it.
	ErrNotAudited = errors.New("failure event not written")
)

// Why a handshake failed, where that is known. Each is an ErrHandshake.
var (
	ErrAlgorithms = fmt.Errorf("%w: no common encryption", ErrHandshake)
	ErrNoPassword = fmt.Errorf("%w: the server takes no password", ErrHandshake)
	ErrNoKeyLogin = fmt.Errorf("%w: the server takes no key", ErrHandshake)
)

// refusals are the errors audited with their text.
var refusals = []error{ErrNotFound, ErrHostKeyUnconfirmed, ErrHostKeyChanged, ErrHostKeyType, ErrNoPendingKey,
	ErrFingerprintMismatch, ErrDeniedAddress, ErrUnreachable, ErrAlgorithms, ErrNoPassword, ErrNoKeyLogin, ErrHandshake, ErrEndpointChanged,
	ErrChainChanged, ErrSessionRefused, ErrSFTPRefused, ErrAuthFailed, ErrJumpChain, ErrNoCredential, knownkeys.ErrFormat, ErrLoginStored, ErrPasswordNeeded, knownkeys.ErrTooLarge, ErrKeyLocked, credential.ErrNewAddress, ErrUnasked, ErrTestUnclear, vault.ErrSealed,
	ErrKeyProd, ErrKeyLoginChanged, ErrKeyProfile, ErrKeyHome, ErrKeyUnsafe, ErrKeyFileTooLarge, ErrKeyWrite, ErrKeyUnverified, ErrKeyTooSlow,
	rbac.ErrForbidden, rbac.ErrNotMember}

// refusalText is the constant text of the refusal err wraps, or "" if err
// is not a refusal.
func refusalText(err error) string {
	for _, r := range refusals {
		if errors.Is(err, r) {
			return r.Error()
		}
	}
	return ""
}

// Audit actions.
const (
	ActionHostKeyScan    = "ssh.hostkey.scan"
	ActionHostKeyConfirm = "ssh.hostkey.confirm"
	ActionHostKeyReset   = "ssh.hostkey.reset"
)

type auditEvent = audit.Event

// Authorizer is the rbac.Authorize check. Connections and their rechecks
// ask about the host through rbac.CheckHost, which uses AuthorizeHost when
// the Authorizer has it (rbac.HostAuthorizer) and otherwise the workspace,
// which refuses folder-scoped members (T10.1b2).
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// Inventory is what sshx reads from the inventory service. Every method
// checks that the host belongs to the workspace.
type Inventory interface {
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
}

// Credentials is what sshx reads from the credential service.
type Credentials interface {
	Profile(ctx context.Context, workspaceID, profileID string) (credential.Profile, error)
	UseForHost(ctx context.Context, actorID, workspaceID, hostID, profileID string, k credential.Kind, to credential.Address) (credential.Credential, error)
	// KeyOpen reports whether a profile can be used now: its key is not locked,
	// or open for actorID in ctx. OpenKey opens one.
	KeyOpen(ctx context.Context, actorID string, p credential.Profile) bool
	OpenKey(ctx context.Context, actorID, workspaceID, hostID, profileID string, passphrase []byte) error
	// HoldPassword and SecondPassword are for servers that want a password
	// after the key (T226).
	HoldPassword(ctx context.Context, actorID, workspaceID, hostID, profileID string, at credential.PasswordPlace, password []byte) error
	SecondPassword(ctx context.Context, actorID string, p credential.Profile, to credential.PasswordPlace) (password []byte, done func(accepted, refused bool) (kept bool), ok bool)
	MarkUsed(ctx context.Context, workspaceID, profileID string, revision int, at time.Time) error
}

// VaultStatus reports whether the vault is unsealed.
type VaultStatus interface {
	Status(ctx context.Context) (vault.Status, error)
}

// Resolver looks up a name's addresses; *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Dialer opens a TCP connection; *net.Dialer implements it.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Config holds the service's dependencies. Resolver, Dialer and Now
// default to the system's.
type Config struct {
	DB          *sql.DB
	Audit       *audit.Log
	Authz       Authorizer
	Inventory   Inventory
	Credentials Credentials
	Vault       VaultStatus
	Resolver    Resolver
	Dialer      Dialer
	Now         func() time.Time
	// KeepaliveInterval is how often terminals probe their connection;
	// zero means KeepaliveInterval.
	KeepaliveInterval time.Duration
	// StatsInterval is how often host statistics sample (T9.1); zero
	// means every 5 s. Only tests change it.
	StatsInterval time.Duration
}

// Service opens SSH connections to inventory endpoints and keeps their host
// keys. No credential goes to an endpoint whose key does not match the pin
// a workspace admin confirmed (G7, T32, T44).
type Service struct {
	db        *sql.DB
	audit     *audit.Log
	authz     Authorizer
	inv       Inventory
	creds     Credentials
	vault     VaultStatus
	resolver  Resolver
	dialer    Dialer
	now       func() time.Time
	keepalive time.Duration
	// probe bounds the check of a shell that ended without a status.
	probeWait time.Duration
	// listBytes bounds what a listing reads from the device; shorter in
	// tests.
	listBytes int64
	// statsSlots and statsTiming run host statistics (T9.1).
	statsSlots  *statsSlots
	statsTiming statsTiming
}

// New returns a service with the dependencies in c.
func New(c Config) *Service {
	s := &Service{db: c.DB, audit: c.Audit, authz: c.Authz, inv: c.Inventory, creds: c.Credentials,
		vault: c.Vault, resolver: c.Resolver, dialer: c.Dialer, now: c.Now, keepalive: c.KeepaliveInterval, probeWait: probeTimeout,
		listBytes: maxListBytes, statsSlots: &statsSlots{byUser: map[string]int{}}, statsTiming: defaultStatsTiming}
	if s.resolver == nil {
		s.resolver = net.DefaultResolver
	}
	if s.dialer == nil {
		s.dialer = &net.Dialer{Timeout: DialTimeout}
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.keepalive <= 0 {
		s.keepalive = KeepaliveInterval
	}
	if c.StatsInterval > 0 {
		s.statsTiming.every = c.StatsInterval
	}
	return s
}

// authorize wraps errors other than refusals so they are audited as
// internal.
func (s *Service) authorize(ctx context.Context, actorID string, perm rbac.Permission, workspaceID string) error {
	err := s.authz.Authorize(ctx, actorID, perm, workspaceID)
	if err != nil && !errors.Is(err, rbac.ErrForbidden) && !errors.Is(err, rbac.ErrNotMember) {
		return fmt.Errorf("authorizing: %w", err)
	}
	return err
}

// authorizeHost is authorize for one host (T10.1b2): rbac.CheckHost, with
// the same wrapping. A host hidden from a folder-scoped member answers
// rbac.ErrNotVisible, which wraps rbac.ErrForbidden; callers that open
// something map it to ErrNotFound, rechecks end as access revoked.
func (s *Service) authorizeHost(ctx context.Context, actorID string, perm rbac.Permission, workspaceID, hostID string) error {
	err := rbac.CheckHost(ctx, s.authz, actorID, perm, workspaceID, hostID)
	if err != nil && !errors.Is(err, rbac.ErrForbidden) && !errors.Is(err, rbac.ErrNotMember) {
		return fmt.Errorf("authorizing: %w", err)
	}
	return err
}

// authorizeOpen is authorizeHost for opening a connection: a hidden host
// answers ErrNotFound, exactly as a missing one, so the answer is no
// existence oracle (T10.1a review L2).
func (s *Service) authorizeOpen(ctx context.Context, actorID, workspaceID, hostID string) error {
	err := s.authorizeHost(ctx, actorID, rbac.PermConnect, workspaceID, hostID)
	if errors.Is(err, rbac.ErrNotVisible) {
		return ErrNotFound
	}
	return err
}

// unsealed refuses with vault.ErrSealed unless the vault is unsealed (G9).
func (s *Service) unsealed(ctx context.Context) error {
	st, err := s.vault.Status(ctx)
	if err != nil {
		return fmt.Errorf("reading vault status: %w", err)
	}
	if st.State != vault.StateUnsealed {
		return vault.ErrSealed
	}
	return nil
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

// auditFailure records a failure and returns cause, joined with
// ErrNotAudited if the event could not be written. Errors other than
// refusals are recorded as "internal", never with their text.
func (s *Service) auditFailure(ctx context.Context, ev audit.Event, cause error) error {
	ev.Result = "failure"
	ev.Details["error"] = "internal"
	if r := refusalText(cause); r != "" {
		ev.Details["error"] = r
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := s.audit.Append(actx, ev); err != nil {
		return fmt.Errorf("%w (%w: %w)", cause, ErrNotAudited, err)
	}
	return cause
}

func newEvent(action, actorID, workspaceID, endpointID string) audit.Event {
	return audit.Event{UserID: auditID(actorID), WorkspaceID: auditID(workspaceID),
		Target: "endpoint:" + auditID(endpointID), Action: action, Result: "success", Details: map[string]any{}}
}

// auditID returns v, or "invalid" if the audit log would reject it or a log
// viewer could render it as something else.
func auditID(v string) string {
	if len(v) > 64 || !utf8.ValidString(v) {
		return "invalid"
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return "invalid"
		}
	}
	return v
}
