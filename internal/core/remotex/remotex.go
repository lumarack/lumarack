// Package remotex opens the connections behind a host's VNC and RDP
// endpoints (R0.11, T119–T125): rbac and the prod confirmation first, then
// a TCP connection that is direct, through the host's jump host or through
// the host's own SSH connection. It never sends a credential to the target.
package remotex

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/netguard"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/id"
)

// DialTimeout bounds the lookup and each dial of a direct connection.
const DialTimeout = 5 * time.Second

// Paths a connection takes.
const (
	PathDirect = "direct"
	PathJump   = "jump"
	PathSSH    = "ssh"
)

// envProd is the environment that needs a confirmation.
const envProd = "prod"

// Audit actions.
const (
	ActionVNC         = "vnc.session"
	ActionRDPLaunch   = "rdp.launch"
	ActionRDPDownload = "rdp.download"
)

// Errors. Code maps them to the constant words the API answers with.
var (
	ErrNotFound      = errors.New("no such host or endpoint")
	ErrProd          = errors.New("a prod host needs the confirmation")
	ErrSealed        = errors.New("the vault is sealed")
	ErrDeniedAddress = errors.New("the address is not allowed")
	ErrUnreachable   = errors.New("the target cannot be reached")
	ErrNoSSH         = errors.New("the host has no SSH endpoint to tunnel through")
	ErrChanged       = errors.New("the endpoint changed")
)

// Code is the constant word for err, or "internal". An error of the SSH
// leg keeps its own words (the caller maps those).
func Code(err error) string {
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, inventory.ErrNotFound), errors.Is(err, sshx.ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrProd):
		return "prod_unconfirmed"
	case errors.Is(err, ErrSealed), errors.Is(err, sshx.ErrSealed):
		return "sealed"
	case errors.Is(err, ErrDeniedAddress), errors.Is(err, sshx.ErrDeniedAddress):
		return "denied_address"
	case errors.Is(err, ErrUnreachable), errors.Is(err, sshx.ErrUnreachable):
		return "unreachable"
	case errors.Is(err, ErrNoSSH):
		return "no_ssh"
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return "forbidden"
	}
	return "internal"
}

// Inventory is what remotex reads. Both methods check that the host belongs
// to the workspace.
type Inventory interface {
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
}

// Authorizer is the rbac.Authorize check (rbac.CheckHost asks about the
// host where the Authorizer can).
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// VaultStatus reports whether the vault is unsealed.
type VaultStatus interface {
	Status(ctx context.Context) (vault.Status, error)
}

// Tunnel is a TCP connection over a pinned SSH connection, with that
// connection's own recheck.
type Tunnel interface {
	net.Conn
	Recheck(ctx context.Context) error
}

// SSH opens tunnels; SSHDialer adapts *sshx.Service.
type SSH interface {
	DialThrough(ctx context.Context, actorID, workspaceID, forHostID, jumpHostID string, dest sshx.Destination) (Tunnel, error)
	DialFrom(ctx context.Context, actorID, workspaceID, hostID string, dest sshx.Destination) (Tunnel, error)
}

// SSHDialer adapts *sshx.Service to SSH.
type SSHDialer struct{ S *sshx.Service }

// DialThrough calls sshx.Service.DialThrough.
func (d SSHDialer) DialThrough(ctx context.Context, actorID, workspaceID, forHostID, jumpHostID string, dest sshx.Destination) (Tunnel, error) {
	c, err := d.S.DialThrough(ctx, actorID, workspaceID, forHostID, jumpHostID, dest)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// DialFrom calls sshx.Service.DialFrom.
func (d SSHDialer) DialFrom(ctx context.Context, actorID, workspaceID, hostID string, dest sshx.Destination) (Tunnel, error) {
	c, err := d.S.DialFrom(ctx, actorID, workspaceID, hostID, dest)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Auditor appends audit events.
type Auditor interface {
	Append(ctx context.Context, e audit.Event) error
}

// Config holds the service's dependencies.
type Config struct {
	Inventory Inventory
	Authz     Authorizer
	Vault     VaultStatus
	Audit     Auditor
	SSH       SSH
	Guard     netguard.Guard
	Now       func() time.Time
}

// Service opens remote desktop connections.
type Service struct{ cfg Config }

// New builds the service.
func New(cfg Config) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	cfg.Guard.Timeout = DialTimeout
	return &Service{cfg: cfg}
}

// Request names an endpoint and who asks.
type Request struct {
	ActorID, WorkspaceID, HostID, EndpointID string
	// Kind is inventory.KindVNC or KindRDP.
	Kind string
	// ProdConfirmed says that the user confirmed a prod host.
	ProdConfirmed bool
}

// Target is an endpoint the user may connect to now.
type Target struct {
	Request
	HostName string
	Endpoint inventory.Endpoint
	Prod     bool
	// Path is how it is reached, and Via the jump host of PathJump.
	Path, Via string
}

// Target checks that the user has connect on the host, that the vault is
// unsealed, that a prod host was confirmed and that the endpoint is the
// host's, and says how it is reached. It connects to nothing.
func (s *Service) Target(ctx context.Context, req Request) (Target, error) {
	t := Target{Request: req}
	err := rbac.CheckHost(ctx, s.cfg.Authz, req.ActorID, rbac.PermConnect, req.WorkspaceID, req.HostID)
	if errors.Is(err, rbac.ErrNotVisible) {
		return t, ErrNotFound
	}
	if err != nil {
		return t, err
	}
	st, err := s.cfg.Vault.Status(ctx)
	if err != nil {
		return t, fmt.Errorf("reading vault status: %w", err)
	}
	if st.State != vault.StateUnsealed {
		return t, ErrSealed
	}
	hv, eps, err := s.cfg.Inventory.Host(ctx, req.WorkspaceID, req.HostID)
	if errors.Is(err, inventory.ErrNotFound) {
		return t, ErrNotFound
	}
	if err != nil {
		return t, fmt.Errorf("reading host: %w", err)
	}
	found := false
	for _, e := range eps {
		if e.ID == req.EndpointID && e.Kind == req.Kind && inventory.IsRemoteKind(e.Kind) {
			t.Endpoint, found = e, true
		}
	}
	if !found {
		return t, ErrNotFound
	}
	t.HostName = hv.Name
	t.Prod = hv.Environment.Value != nil && *hv.Environment.Value == envProd
	if t.Prod && !req.ProdConfirmed {
		return t, ErrProd
	}
	t.Path = PathDirect
	if t.Endpoint.Via == inventory.ViaSSH {
		t.Path = PathSSH
		for _, e := range eps {
			if e.Kind == "ssh" {
				return t, nil
			}
		}
		return t, ErrNoSSH
	}
	_, r, err := s.cfg.Inventory.HostSettings(ctx, req.WorkspaceID, req.HostID)
	if err != nil {
		return t, fmt.Errorf("resolving settings: %w", err)
	}
	if jump := r.JumpHost.Value; jump != nil && *jump != "" {
		t.Path, t.Via = PathJump, *jump
	}
	return t, nil
}

// Dial opens one TCP connection to t along its path. The returned tunnel is
// nil for a direct connection.
func (s *Service) Dial(ctx context.Context, t Target) (net.Conn, Tunnel, error) {
	dest := sshx.Destination{Host: t.Endpoint.Address, Port: t.Endpoint.Port}
	switch t.Path {
	case PathSSH:
		c, err := s.cfg.SSH.DialFrom(ctx, t.ActorID, t.WorkspaceID, t.HostID, dest)
		if err != nil {
			return nil, nil, err
		}
		return c, c, nil
	case PathJump:
		c, err := s.cfg.SSH.DialThrough(ctx, t.ActorID, t.WorkspaceID, t.HostID, t.Via, dest)
		if err != nil {
			return nil, nil, err
		}
		return c, c, nil
	}
	c, _, err := s.cfg.Guard.Dial(ctx, t.Endpoint.Address, t.Endpoint.Port)
	switch {
	case errors.Is(err, netguard.ErrDenied):
		return nil, nil, ErrDeniedAddress
	case errors.Is(err, netguard.ErrUnreachable):
		return nil, nil, ErrUnreachable
	case err != nil:
		return nil, nil, err
	}
	return c, nil, nil
}

// Recheck reports whether a connection to t may go on: the same checks as
// Target, the endpoint and the path unchanged, and the SSH leg's own.
func (s *Service) Recheck(ctx context.Context, t Target, tunnel Tunnel) error {
	now, err := s.Target(ctx, t.Request)
	if err != nil {
		return err
	}
	if now.Path != t.Path || now.Via != t.Via || now.Endpoint.Address != t.Endpoint.Address ||
		now.Endpoint.Port != t.Endpoint.Port {
		return ErrChanged
	}
	if tunnel != nil {
		return tunnel.Recheck(ctx)
	}
	return nil
}

// Event is the audit event of action for t, or for a request that was
// refused (t then holds only what was asked).
func Event(action string, t Target) audit.Event {
	ev := audit.Event{UserID: auditID(t.ActorID), WorkspaceID: auditID(t.WorkspaceID),
		Target: "endpoint:" + auditID(t.EndpointID), Action: action, Result: "success",
		Details: map[string]any{"host": auditID(t.HostID)}}
	if t.Endpoint.ID != "" {
		ev.Details["address"], ev.Details["port"] = t.Endpoint.Address, t.Endpoint.Port
		if t.Path != "" {
			ev.Details["path"] = t.Path
		}
		if t.Via != "" {
			ev.Details["via"] = auditID(t.Via)
		}
		if action == ActionRDPLaunch || action == ActionRDPDownload {
			sh := t.Endpoint.Share
			ev.Details["share_drives"], ev.Details["share_printers"], ev.Details["share_clipboard"] =
				sh.Drives, sh.Printers, sh.Clipboard
		}
	}
	return ev
}

// Record appends ev, whatever becomes of ctx.
func (s *Service) Record(ctx context.Context, ev audit.Event) error {
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.cfg.Audit.Append(actx, ev); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	return nil
}

// Refuse records that a request of action was refused with reason.
func (s *Service) Refuse(ctx context.Context, action string, t Target, reason string) {
	ev := Event(action, t)
	ev.Result = "failure"
	ev.Details["error"] = reason
	_ = s.Record(ctx, ev)
}

// Session is one VNC relay's connection and its record.
type Session struct {
	ID     string
	Target Target
	Conn   net.Conn

	s       *Service
	tunnel  Tunnel
	started time.Time
	once    sync.Once
}

// Open connects to a VNC endpoint and audits the start. The caller checks
// that the other side speaks RFB before it relays anything (T119).
func (s *Service) Open(ctx context.Context, req Request) (*Session, error) {
	t, err := s.Target(ctx, req)
	if err == nil {
		x := &Session{ID: id.New(), Target: t, s: s, started: s.cfg.Now()}
		if x.Conn, x.tunnel, err = s.Dial(ctx, t); err == nil {
			ev := x.event("start")
			if err := s.Record(ctx, ev); err != nil {
				_ = x.Conn.Close()
				return nil, err
			}
			return x, nil
		}
	}
	s.Refuse(ctx, ActionVNC, t, Code(err))
	return nil, err
}

// Recheck is Service.Recheck for x.
func (x *Session) Recheck(ctx context.Context) error { return x.s.Recheck(ctx, x.Target, x.tunnel) }

// Encrypted says whether the leg from Lumarack to the target's host or jump
// host is inside SSH.
func (x *Session) Encrypted() bool { return x.tunnel != nil }

// Close ends the connection and audits it.
func (x *Session) Close(reason string, fromTarget, toTarget int64) error {
	var err error
	x.once.Do(func() {
		_ = x.Conn.Close()
		ev := x.event("end")
		ev.Details["reason"] = reason
		ev.Details["bytes_in"], ev.Details["bytes_out"] = fromTarget, toTarget
		ev.Details["duration_ms"] = x.s.cfg.Now().Sub(x.started).Milliseconds()
		err = x.s.Record(context.Background(), ev)
	})
	return err
}

func (x *Session) event(phase string) audit.Event {
	ev := Event(ActionVNC, x.Target)
	ev.Details["phase"], ev.Details["session"] = phase, x.ID
	return ev
}

// String names the session without its target.
func (x *Session) String() string {
	return "remotex.Session{ID:" + x.ID + " Port:" + strconv.Itoa(x.Target.Endpoint.Port) + "}"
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
