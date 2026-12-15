package tlslegacy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Errors of the pin service. Each refusal is audited with its text, which
// never contains peer data or a submitted value. ErrPinUnconfirmed and
// ErrPinChanged are the handshake's ErrUnpinned and ErrPinMismatch.
var (
	ErrNotFound            = errors.New("host or BMC or HTTPS endpoint not found")
	ErrPinUnconfirmed      = ErrUnpinned
	ErrPinChanged          = ErrPinMismatch
	ErrNoPending           = errors.New("no certificate is waiting for confirmation")
	ErrFingerprintMismatch = errors.New("the certificate waiting for confirmation has another fingerprint")
	ErrDeniedAddress       = errors.New("the endpoint's address is not allowed")
	ErrUnreachable         = errors.New("the endpoint cannot be reached")
	ErrEndpointChanged     = errors.New("the endpoint's address or port changed during the connection")
	// ErrPendingNotStored is joined to a refused certificate when it could
	// not be stored for an admin to confirm.
	ErrPendingNotStored = errors.New("the certificate could not be stored for confirmation")
	// ErrNotAudited is joined to a returned error when its failure event
	// could not be written; callers must log it.
	ErrNotAudited = errors.New("failure event not written")
)

// refusals are the errors audited with their text.
var refusals = []error{ErrNotFound, ErrUnpinned, ErrPinMismatch, ErrNoPending, ErrFingerprintMismatch,
	ErrDeniedAddress, ErrUnreachable, ErrEndpointChanged, ErrPinRevoked, ErrKeyType, ErrCertificate, ErrHandshake, ErrTimeout,
	vault.ErrSealed, rbac.ErrForbidden, rbac.ErrNotMember}

// refusalText is the constant text of the refusal err wraps, or "".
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
	ActionPinScan    = "tls.pin.scan"
	ActionPinConfirm = "tls.pin.confirm"
	ActionPinReset   = "tls.pin.reset"
)

const (
	timeFormat = time.RFC3339Nano
	// maxResolvedAddrs is how many resolved addresses are checked and tried.
	maxResolvedAddrs = 8
	// maxFingerprintBytes bounds a submitted fingerprint, as the schema.
	maxFingerprintBytes = 128
	// failureAuditTimeout bounds writes after the request is gone.
	failureAuditTimeout = 5 * time.Second
)

// Authorizer is the rbac.Authorize check.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// Inventory is what the pin service reads from the inventory service.
// Every method checks that the host belongs to the workspace.
type Inventory interface {
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
}

// Credentials reads a profile's name and username, never its secret.
type Credentials interface {
	Profile(ctx context.Context, workspaceID, profileID string) (credential.Profile, error)
}

// VaultStatus reports whether the vault is unsealed.
type VaultStatus interface {
	Status(ctx context.Context) (vault.Status, error)
}

// Resolver looks up a name's addresses; *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// NetDialer opens a TCP connection; *net.Dialer implements it.
type NetDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// PinConfig holds the pin service's dependencies. Resolver, Dialer and Now
// default to the system's; HandshakeTimeout to HandshakeTimeout.
type PinConfig struct {
	DB               *sql.DB
	Audit            *audit.Log
	Authz            Authorizer
	Inventory        Inventory
	Credentials      Credentials
	Vault            VaultStatus
	Resolver         Resolver
	Dialer           NetDialer
	Now              func() time.Time
	HandshakeTimeout time.Duration
}

// PinService keeps the certificate pins of BMC and HTTPS endpoints and is
// the only constructor of connections to them: no request, and so no
// credential, goes to an endpoint whose key does not match the pin a
// workspace admin confirmed (G7, T29, T31, T44).
type PinService struct {
	db        *sql.DB
	audit     *audit.Log
	authz     Authorizer
	inv       Inventory
	creds     Credentials
	vault     VaultStatus
	resolver  Resolver
	dialer    NetDialer
	now       func() time.Time
	handshake time.Duration

	mu sync.Mutex
	// transports are the shared connection pools, one per endpoint.
	transports map[string]*sharedTransport
}

// NewPinService returns a pin service with the dependencies in c.
func NewPinService(c PinConfig) *PinService {
	s := &PinService{db: c.DB, audit: c.Audit, authz: c.Authz, inv: c.Inventory, creds: c.Credentials,
		vault: c.Vault, resolver: c.Resolver, dialer: c.Dialer, now: c.Now, handshake: c.HandshakeTimeout,
		transports: map[string]*sharedTransport{}}
	if s.resolver == nil {
		s.resolver = net.DefaultResolver
	}
	if s.dialer == nil {
		s.dialer = &net.Dialer{Timeout: DialTimeout}
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

// authorize wraps errors other than refusals so they are audited as
// internal.
func (s *PinService) authorize(ctx context.Context, actorID string, perm rbac.Permission, workspaceID string) error {
	err := s.authz.Authorize(ctx, actorID, perm, workspaceID)
	if err != nil && !errors.Is(err, rbac.ErrForbidden) && !errors.Is(err, rbac.ErrNotMember) {
		return fmt.Errorf("authorizing: %w", err)
	}
	return err
}

// authorizeHost is authorize for one host (T10.1b2b): a folder-scoped
// member's host outside their grants, or a missing one, is ErrNotFound, the
// answer a missing host gets, so the answer reveals nothing about hidden hosts.
func (s *PinService) authorizeHost(ctx context.Context, actorID string, perm rbac.Permission, workspaceID, hostID string) error {
	err := rbac.CheckHost(ctx, s.authz, actorID, perm, workspaceID, hostID)
	switch {
	case errors.Is(err, rbac.ErrNotVisible):
		// Wraps rbac.ErrNotVisible too, so a session ends as access revoked
		// (readyReason), while the answer stays the missing host's.
		return fmt.Errorf("%w: %w", ErrNotFound, rbac.ErrNotVisible)
	case err != nil && !errors.Is(err, rbac.ErrForbidden) && !errors.Is(err, rbac.ErrNotMember):
		return fmt.Errorf("authorizing: %w", err)
	}
	return err
}

// unsealed refuses with vault.ErrSealed unless the vault is unsealed (G9).
func (s *PinService) unsealed(ctx context.Context) error {
	st, err := s.vault.Status(ctx)
	if err != nil {
		return fmt.Errorf("reading vault status: %w", err)
	}
	if st.State != vault.StateUnsealed {
		return vault.ErrSealed
	}
	return nil
}

// target is a BMC or HTTPS endpoint of a host of the workspace.
type target struct {
	host inventory.Host
	ep   inventory.Endpoint
}

// target loads a BMC or HTTPS endpoint of a host of the workspace.
// Another workspace's host, another host's endpoint or an SSH endpoint is
// ErrNotFound (T12).
func (s *PinService) target(ctx context.Context, workspaceID, hostID, endpointID string) (target, error) {
	hv, eps, err := s.inv.Host(ctx, workspaceID, hostID)
	if errors.Is(err, inventory.ErrNotFound) {
		return target{}, ErrNotFound
	}
	if err != nil {
		return target{}, fmt.Errorf("reading host: %w", err)
	}
	for _, e := range eps {
		if e.ID == endpointID && (e.Kind == "bmc" || e.Kind == "https") {
			return target{host: hv.Host, ep: e}, nil
		}
	}
	return target{}, ErrNotFound
}

// certSlot is a stored certificate.
type certSlot struct {
	Fingerprint string
	Profile     Profile
	// TLS is the version and suite, "TLS 1.2 TLS_ECDHE_…".
	TLS string
	At  time.Time
	By  string
	der []byte
}

// pins are an endpoint's pinned and pending certificates; either may be
// nil.
type pins struct{ pinned, pending *certSlot }

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// loadPins reads an endpoint's certificates. The join through hosts keeps
// it to the workspace (T12).
func loadPins(ctx context.Context, q queryRower, workspaceID, endpointID string) (pins, error) {
	var pf, pp, pt, pa, pb, qf, qp, qt, qa, qb sql.NullString
	var pc, qc []byte
	err := q.QueryRowContext(ctx, `SELECT p.pinned_fingerprint, p.pinned_cert, p.pinned_profile, p.pinned_tls,
		p.pinned_at, p.pinned_by, p.pending_fingerprint, p.pending_cert, p.pending_profile, p.pending_tls,
		p.observed_at, p.observed_by
		FROM tls_pins p JOIN endpoints e ON e.id = p.endpoint_id JOIN hosts h ON h.id = e.host_id
		WHERE h.workspace_id = ? AND p.endpoint_id = ?`, workspaceID, endpointID).
		Scan(&pf, &pc, &pp, &pt, &pa, &pb, &qf, &qc, &qp, &qt, &qa, &qb)
	if errors.Is(err, sql.ErrNoRows) {
		return pins{}, nil
	}
	if err != nil {
		return pins{}, fmt.Errorf("reading pins: %w", err)
	}
	var p pins
	if p.pinned, err = slot(pf, pc, pp, pt, pa, pb); err != nil {
		return pins{}, err
	}
	if p.pending, err = slot(qf, qc, qp, qt, qa, qb); err != nil {
		return pins{}, err
	}
	return p, nil
}

func slot(fp sql.NullString, der []byte, profile, tlsName, at, by sql.NullString) (*certSlot, error) {
	if !fp.Valid {
		return nil, nil
	}
	t, err := time.Parse(timeFormat, at.String)
	if err != nil {
		return nil, fmt.Errorf("reading pin time: %w", err)
	}
	return &certSlot{Fingerprint: fp.String, Profile: Profile(profile.String), TLS: tlsName.String, At: t,
		By: by.String, der: der}, nil
}

// tlsName is the stored form of a handshake's version and suite.
func tlsName(st State) string {
	return st.VersionName() + " " + st.SuiteName()
}

// splitTLS splits a stored tlsName into version and suite.
func splitTLS(v string) (version, suite string) {
	i := strings.LastIndexByte(v, ' ')
	if i < 0 {
		return v, ""
	}
	return v[:i], v[i+1:]
}

// write runs fn in a transaction and appends ev in it. If fn fails, the
// transaction rolls back and ev is audited as a failure.
func (s *PinService) write(ctx context.Context, ev *audit.Event, fn func(*sql.Tx) error) error {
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

// auditFailure records a failure and returns cause, joined with
// ErrNotAudited if the event could not be written. Errors other than
// refusals are recorded as "internal", never with their text. The event is
// written with a context that outlives the request.
func (s *PinService) auditFailure(ctx context.Context, ev audit.Event, cause error) error {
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

func newEvent(action, actorID, workspaceID, hostID, endpointID string) audit.Event {
	return audit.Event{UserID: auditID(actorID), WorkspaceID: auditID(workspaceID),
		Target: "endpoint:" + auditID(endpointID), Action: action, Result: "success",
		Details: map[string]any{"host": auditID(hostID)}}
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
