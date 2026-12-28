package telnetx

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Audit actions.
const (
	ActionPolicy       = "telnet.policy"
	ActionTargetCreate = "telnet.target.create"
	ActionTargetUpdate = "telnet.target.update"
	ActionTargetDelete = "telnet.target.delete"
	ActionConnect      = "telnet.connect"
	ActionSession      = "telnet.session"
)

// Bounds.
const (
	// MaxTargets is how many Telnet targets one host may have.
	MaxTargets = 4
	// DefaultPort is a target's port when none is given.
	DefaultPort = 23
	// DialTimeout bounds resolving the name and each direct dial.
	DialTimeout = 5 * time.Second
	// IdleTimeout ends a session without traffic either way, as the BMC
	// relay does.
	IdleTimeout = 15 * time.Minute
	// refusalWindow is how long a refusal for one user, target and reason
	// is audited once.
	refusalWindow = time.Minute
	// maxRefusalKeys bounds the refusal limiter's memory.
	maxRefusalKeys      = 4096
	failureAuditTimeout = 5 * time.Second
)

// Errors callers branch on. Each is audited with its code (Code), never
// with device output or a submitted value.
var (
	ErrDisabled       = errors.New("the Telnet policy is off for this workspace")
	ErrNotFound       = errors.New("host or Telnet target not found")
	ErrTooManyTargets = errors.New("the host already has the maximum number of Telnet targets")
	ErrInvalidAddress = inventory.ErrInvalidAddress
	ErrInvalidPort    = inventory.ErrInvalidPort
	ErrInvalidPolicy  = errors.New("the Telnet policy must be off or on")
	ErrDeniedAddress  = errors.New("the Telnet target's address is not allowed")
	ErrUnreachable    = errors.New("the Telnet target cannot be reached")
	ErrSealed         = vault.ErrSealed
	// ErrNotAudited is joined to a returned error when its failure event
	// could not be written; callers must log it.
	ErrNotAudited = errors.New("failure event not written")
)

// codes are the constant reasons audited and returned to clients.
var codes = []struct {
	err  error
	code string
}{
	{ErrDisabled, "telnet_disabled"},
	{ErrSealed, "sealed"},
	{ErrDeniedAddress, "denied_address"},
	{sshx.ErrDeniedAddress, "denied_address"},
	{ErrNotFound, "not_found"},
	{ErrTooManyTargets, "too_many_targets"},
	{ErrInvalidAddress, "invalid_address"},
	{ErrInvalidPort, "invalid_port"},
	{ErrInvalidPolicy, "invalid_policy"},
	{ErrUnreachable, "unreachable"},
	{sshx.ErrUnreachable, "unreachable"},
	{rbac.ErrForbidden, "forbidden"},
	{rbac.ErrNotMember, "forbidden"},
	{sshx.ErrHostKeyUnconfirmed, "jump_host_key_unconfirmed"},
	{sshx.ErrHostKeyChanged, "jump_host_key_changed"},
	{sshx.ErrHostKeyType, "jump_host_key_type"},
	{sshx.ErrJumpChain, "jump_chain"},
	{sshx.ErrKeyLocked, "jump_key_locked"},
	{sshx.ErrPasswordNeeded, "jump_second_password"},
	{sshx.ErrNoCredential, "jump_no_credential"},
	{credential.ErrNewAddress, "jump_new_address"},
	{sshx.ErrAuthFailed, "jump_auth_failed"},
	{sshx.ErrHandshake, "jump_handshake"},
	{sshx.ErrBadDestination, "invalid_address"},
	{sshx.ErrPinRevoked, "pin_revoked"},
}

// limitedCodes are the refusals taken before any dial, which are audited
// at most once per user, workspace and code a minute (Decision 8); every
// other outcome is always audited.
var limitedCodes = map[string]bool{"telnet_disabled": true, "sealed": true, "forbidden": true,
	"not_found": true, "denied_address": true}

// Code is the constant reason for err, or "internal".
func Code(err error) string {
	for _, c := range codes {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	return "internal"
}

// Authorizer is the rbac.Authorize check. Sessions and their rechecks ask
// about the target's host through rbac.CheckHost, which uses AuthorizeHost
// when the Authorizer has it and otherwise the workspace, which refuses
// folder-scoped members (T10.1b2).
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// Inventory is what telnetx reads from the inventory service. Both methods
// check that the host belongs to the workspace.
type Inventory interface {
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
}

// Tunnel is a TCP connection through a jump host's pinned SSH chain.
// Recheck is the SSH connection's own recheck (connect, seal, every hop's
// pin) and returns sshx.ErrPinRevoked when a pin was reset or changed.
type Tunnel interface {
	net.Conn
	Recheck(ctx context.Context) error
	// ConnectionID is the ID of the ssh.connect event.
	ConnectionID() string
}

// SSH opens the direct-tcpip path through a jump host; SSHDialer adapts
// *sshx.Service to it.
// forHostID is the host the Telnet target belongs to: the user needs
// connect there, not on the jump host (T10.1b2).
type SSH interface {
	DialThrough(ctx context.Context, actorID, workspaceID, forHostID, jumpHostID string, dest sshx.Destination) (Tunnel, error)
}

// SSHDialer adapts *sshx.Service to SSH.
type SSHDialer struct{ S *sshx.Service }

// DialThrough calls sshx.Service.DialThrough.
func (d SSHDialer) DialThrough(ctx context.Context, actorID, workspaceID, forHostID, jumpHostID string, dest sshx.Destination) (Tunnel, error) {
	c, err := d.S.DialThrough(ctx, actorID, workspaceID, forHostID, jumpHostID, dest)
	if err != nil {
		return nil, err
	}
	return throughConn{c}, nil
}

type throughConn struct{ *sshx.ThroughConn }

func (c throughConn) ConnectionID() string { return c.Connection }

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
// default to the system's. Own returns the server's interface addresses;
// it is required, and an error from it refuses the dial.
type Config struct {
	DB        *sql.DB
	Audit     *audit.Log
	Authz     Authorizer
	Inventory Inventory
	SSH       SSH
	Vault     VaultStatus
	Resolver  Resolver
	Dialer    Dialer
	Own       func() ([]netip.Prefix, error)
	// Reserved returns more addresses of Lumarack itself that are not
	// interface addresses: the configured listen and advertised addresses,
	// trusted proxies and, in a container, the default gateway. Every
	// address inside one is refused, directly and after resolution. Nil
	// means none; an error refuses the check.
	Reserved func(ctx context.Context) ([]netip.Prefix, error)
	Now      func() time.Time
	// IdleTimeout overrides IdleTimeout (tests).
	IdleTimeout time.Duration
}

// Service manages Telnet targets and the Telnet policy and opens Telnet
// sessions. It holds no secret and reads none.
type Service struct {
	cfg  Config
	idle time.Duration

	mu       sync.Mutex
	refusals map[refusalKey]time.Time
}

type refusalKey struct{ user, target, reason string }

// New returns a service with the dependencies in c.
func New(c Config) *Service {
	if c.Resolver == nil {
		c.Resolver = net.DefaultResolver
	}
	if c.Dialer == nil {
		c.Dialer = &net.Dialer{Timeout: DialTimeout}
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	idle := c.IdleTimeout
	if idle <= 0 {
		idle = IdleTimeout
	}
	return &Service{cfg: c, idle: idle, refusals: map[refusalKey]time.Time{}}
}

// Mode is a workspace's Telnet policy.
type Mode string

// Policy modes.
const (
	ModeOff Mode = "off"
	ModeOn  Mode = "on"
)

// Valid reports whether m is a mode.
func (m Mode) Valid() bool { return m == ModeOff || m == ModeOn }

// Policy returns the workspace's policy; no row means off.
func (s *Service) Policy(ctx context.Context, workspaceID string) (Mode, error) {
	return policy(ctx, s.cfg.DB, workspaceID)
}

func policy(ctx context.Context, q vault.Querier, workspaceID string) (Mode, error) {
	m := ModeOff
	err := q.QueryRowContext(ctx, `SELECT mode FROM telnet_policies WHERE workspace_id = ?`, workspaceID).Scan(&m)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("reading telnet policy: %w", err)
	}
	if !m.Valid() {
		return ModeOff, nil
	}
	return m, nil
}

// SetPolicy sets the workspace's policy (manage_workspace) and writes
// telnet.policy with the old and the new mode in the same transaction.
// Refusals are audited as failures. Turning it off does not end sessions
// already open; their recheck does (T9.7b).
func (s *Service) SetPolicy(ctx context.Context, actorID, workspaceID string, m Mode) error {
	ev := newEvent(ActionPolicy, actorID, workspaceID, "workspace:"+auditID(workspaceID))
	if err := s.authorize(ctx, actorID, rbac.PermManageWorkspace, workspaceID); err != nil {
		return s.failure(ctx, ev, err)
	}
	if !m.Valid() {
		return s.failure(ctx, ev, ErrInvalidPolicy)
	}
	return s.write(ctx, ev, func(tx *sql.Tx, ev *audit.Event) error {
		old, err := policy(ctx, tx, workspaceID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO telnet_policies (workspace_id, mode, updated_at, updated_by)
			VALUES (?, ?, ?, ?) ON CONFLICT (workspace_id) DO UPDATE SET mode = excluded.mode,
			updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
			workspaceID, string(m), s.now(), actorID); err != nil {
			return fmt.Errorf("writing telnet policy: %w", err)
		}
		ev.Details["mode"], ev.Details["old_mode"] = string(m), string(old)
		return nil
	})
}

func (s *Service) now() string { return s.cfg.Now().UTC().Format(time.RFC3339Nano) }

// authorize wraps errors other than refusals so they are audited as
// internal.
func (s *Service) authorize(ctx context.Context, actorID string, perm rbac.Permission, workspaceID string) error {
	err := s.cfg.Authz.Authorize(ctx, actorID, perm, workspaceID)
	if err != nil && !errors.Is(err, rbac.ErrForbidden) && !errors.Is(err, rbac.ErrNotMember) {
		return fmt.Errorf("authorizing: %w", err)
	}
	return err
}

// authorizeHost is authorize for one host (T10.1b2), through
// rbac.CheckHost. A host hidden from a folder-scoped member answers
// rbac.ErrNotVisible, which wraps rbac.ErrForbidden.
func (s *Service) authorizeHost(ctx context.Context, actorID string, perm rbac.Permission, workspaceID, hostID string) error {
	err := rbac.CheckHost(ctx, s.cfg.Authz, actorID, perm, workspaceID, hostID)
	if err != nil && !errors.Is(err, rbac.ErrForbidden) && !errors.Is(err, rbac.ErrNotMember) {
		return fmt.Errorf("authorizing: %w", err)
	}
	return err
}

// unsealed refuses with vault.ErrSealed unless the vault is unsealed (G9).
func (s *Service) unsealed(ctx context.Context) error {
	st, err := s.cfg.Vault.Status(ctx)
	if err != nil {
		return fmt.Errorf("reading vault status: %w", err)
	}
	if st.State != vault.StateUnsealed {
		return vault.ErrSealed
	}
	return nil
}

// enabled refuses with ErrDisabled unless the workspace's policy is on.
func (s *Service) enabled(ctx context.Context, q vault.Querier, workspaceID string) error {
	m, err := policy(ctx, q, workspaceID)
	if err != nil {
		return err
	}
	if m != ModeOn {
		return ErrDisabled
	}
	return nil
}

// write runs fn in a transaction and appends ev in it. If fn fails, the
// transaction rolls back and ev is audited as a failure.
func (s *Service) write(ctx context.Context, ev audit.Event, fn func(*sql.Tx, *audit.Event) error) error {
	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx, &ev); err != nil {
		_ = tx.Rollback()
		return s.failure(ctx, ev, err)
	}
	if err := s.cfg.Audit.AppendTx(ctx, tx, ev); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// failure writes ev as a failure with cause's code and returns cause,
// joined with ErrNotAudited if the event could not be written. The event
// is written even if the request's context is cancelled.
func (s *Service) failure(ctx context.Context, ev audit.Event, cause error) error {
	ev.Result = "failure"
	ev.Details["error"] = Code(cause)
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := s.cfg.Audit.Append(actx, ev); err != nil {
		return fmt.Errorf("%w (%w: %w)", cause, ErrNotAudited, err)
	}
	return cause
}

// limited reports whether a refusal for user, target and reason was
// already audited within refusalWindow, and otherwise notes it.
func (s *Service) limited(user, target, reason string) bool {
	now := s.cfg.Now()
	k := refusalKey{user, target, reason}
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.refusals[k]; ok && now.Sub(t) < refusalWindow {
		return true
	}
	if len(s.refusals) >= maxRefusalKeys {
		for key, t := range s.refusals {
			if now.Sub(t) >= refusalWindow {
				delete(s.refusals, key)
			}
		}
		if len(s.refusals) >= maxRefusalKeys {
			// Every key is fresh: forget them rather than grow, at the cost
			// of a few repeated events.
			clear(s.refusals)
		}
	}
	s.refusals[k] = now
	return false
}

func newEvent(action, actorID, workspaceID, target string) audit.Event {
	return audit.Event{UserID: auditID(actorID), WorkspaceID: auditID(workspaceID), Target: target,
		Action: action, Result: "success", Details: map[string]any{}}
}

// auditID returns v, or "invalid" if the audit log would reject it or a log
// viewer could render it as something else.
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
