package tlslegacy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// resolve returns the addresses to dial for an endpoint address. A name is
// resolved here, and every address it resolves to must pass
// inventory.DeniedAddr, so that it cannot aim at the server itself or a
// metadata service (T26). The checked addresses are dialed, never the
// name again.
func (s *PinService) resolve(ctx context.Context, address string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(address); err == nil {
		if ip.Zone() != "" || inventory.DeniedAddr(ip) {
			return nil, ErrDeniedAddress
		}
		return []netip.Addr{ip.Unmap()}, nil
	}
	rctx, cancel := context.WithTimeout(ctx, DialTimeout)
	defer cancel()
	addrs, err := s.resolver.LookupNetIP(rctx, "ip", address)
	if err != nil || len(addrs) == 0 {
		return nil, ErrUnreachable
	}
	out := make([]netip.Addr, 0, min(len(addrs), maxResolvedAddrs))
	for _, a := range addrs {
		if a.Zone() != "" || inventory.DeniedAddr(a) {
			return nil, ErrDeniedAddress
		}
		if len(out) < maxResolvedAddrs {
			out = append(out, a.Unmap())
		}
	}
	return out, nil
}

// dialTCP connects to the first of addrs that answers, each dial bounded by
// DialTimeout. It returns the connection and the address dialed.
func (s *PinService) dialTCP(ctx context.Context, addrs []netip.Addr, port int) (net.Conn, string, error) {
	for _, a := range addrs {
		addr := netip.AddrPortFrom(a, uint16(port)).String() //nolint:gosec // port is 1 to 65535 (schema CHECK)
		dctx, cancel := context.WithTimeout(ctx, DialTimeout)
		c, err := s.dialer.DialContext(dctx, "tcp", addr)
		cancel()
		if err == nil {
			return c, addr, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, "", ErrUnreachable
}

// attempt is how far a connection got.
type attempt struct {
	t      target
	pinned *certSlot
	dialed string
	st     State
	// fellBack is true if the modern handshake failed and legacy was tried.
	fellBack bool
}

// details records a in ev.
func (a *attempt) details(ev *audit.Event) {
	if a.dialed != "" {
		ev.Details["dialed"] = a.dialed
	}
	if a.st.Profile != "" {
		ev.Details["profile"] = string(a.st.Profile)
	}
	if a.fellBack {
		ev.Details["fallback"] = true
	}
	if v := a.st.VersionName(); v != "" {
		ev.Details["version"], ev.Details["suite"] = v, a.st.SuiteName()
	}
	// A certificate the peer did not prove it holds the key of may be
	// another device's, replayed; it is not reported as this endpoint's.
	if a.st.Cert != nil && a.st.Proven {
		ev.Details["fingerprint"] = Fingerprint(a.st.Cert)
	}
	if a.pinned != nil {
		ev.Details["pinned_fingerprint"] = a.pinned.Fingerprint
	}
}

// connect does the checks of a scan or a dial and the handshake: connect
// permission, the vault, the endpoint and its pin, read with the
// workspace's ID, and the resolved addresses. With a pin, the handshake
// uses the pinned profile only, so a modern pin is never downgraded (T29).
// Without one, a modern handshake that fails before a certificate is
// retried once with legacy on a new connection. If want is set, the
// endpoint must still have that address and port.
// pool skips the permission check, for SessionClient's dials only.
func (s *PinService) connect(ctx context.Context, actorID string, pool bool, workspaceID, hostID, endpointID string, want *inventory.Endpoint, ev *audit.Event) (*Conn, *attempt, error) {
	a := &attempt{}
	if !pool {
		if err := s.authorizeHost(ctx, actorID, rbac.PermConnect, workspaceID, hostID); err != nil {
			return nil, a, err
		}
	}
	if err := s.unsealed(ctx); err != nil {
		return nil, a, err
	}
	t, err := s.target(ctx, workspaceID, hostID, endpointID)
	if err != nil {
		return nil, a, err
	}
	a.t = t
	ev.Details["address"], ev.Details["port"] = t.ep.Address, t.ep.Port
	if want != nil && (want.Address != t.ep.Address || want.Port != t.ep.Port) {
		return nil, a, ErrEndpointChanged
	}
	addrs, err := s.resolve(ctx, t.ep.Address)
	if err != nil {
		return nil, a, err
	}
	// The pin is read right before the handshake, so a pin an admin reset
	// in the meantime is not used.
	p, err := loadPins(ctx, s.db, workspaceID, endpointID)
	if err != nil {
		return nil, a, err
	}
	a.pinned = p.pinned
	params := Params{Profile: Modern, ServerName: t.ep.Address, Timeout: s.handshake}
	if p.pinned != nil {
		params.Profile, params.Pin = p.pinned.Profile, p.pinned.Fingerprint
	}
	c, err := s.handshakeTo(ctx, addrs, t.ep.Port, params, a)
	if p.pinned == nil && CanFallBack(a.st, err) {
		a.fellBack = true
		params.Profile = Legacy
		c, err = s.handshakeTo(ctx, addrs, t.ep.Port, params, a)
	}
	return c, a, err
}

// handshakeTo dials addrs and runs one pinned handshake.
func (s *PinService) handshakeTo(ctx context.Context, addrs []netip.Addr, port int, p Params, a *attempt) (*Conn, error) {
	a.st = State{Profile: p.Profile}
	raw, dialed, err := s.dialTCP(ctx, addrs, port)
	if err != nil {
		return nil, err
	}
	a.dialed = dialed
	c, st, err := Handshake(ctx, raw, p)
	a.st = st
	return c, err
}

// refused reports whether err is a pin refusal whose certificate is to be
// stored for an admin: one the peer proved it holds the key of.
func refused(a *attempt, err error) bool {
	return a.st.Cert != nil && a.st.Proven && (errors.Is(err, ErrUnpinned) || errors.Is(err, ErrPinMismatch))
}

// ScanResult is the certificate an endpoint presented.
type ScanResult struct {
	Fingerprint string
	Profile     Profile
	Version     string
	Suite       string
	// Pinned is true if the key matches the confirmed pin.
	Pinned bool
}

// ScanCertificate connects to a BMC or HTTPS endpoint, reads its
// certificate and closes the connection before any request (connect). A
// key that matches the pin returns nil. Otherwise a certificate whose key
// the peer proved is stored as pending for an admin to confirm, and the
// scan returns ErrPinUnconfirmed or ErrPinChanged; the pin is never
// replaced here. Every outcome writes tls.pin.scan. Nothing dials while
// the vault is sealed (G9).
func (s *PinService) ScanCertificate(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (ScanResult, error) {
	ev := newEvent(ActionPinScan, actorID, workspaceID, hostID, endpointID)
	c, a, err := s.connect(ctx, actorID, false, workspaceID, hostID, endpointID, nil, &ev)
	_ = c.Close()
	a.details(&ev)
	var res ScanResult
	if a.st.Cert != nil && a.st.Proven {
		res = ScanResult{Fingerprint: Fingerprint(a.st.Cert), Profile: a.st.Profile, Version: a.st.VersionName(),
			Suite: a.st.SuiteName()}
	}
	if err != nil {
		if refused(a, err) {
			return res, s.refuse(ctx, ev, err, actorID, a)
		}
		return res, s.auditFailure(ctx, ev, err)
	}
	res.Pinned = true
	// The handshake may have used up the request's deadline; the event
	// must still be written.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := s.audit.Append(wctx, ev); err != nil {
		return res, fmt.Errorf("writing audit event: %w", err)
	}
	return res, nil
}

// Dialer returns the dialer for NewClient for one endpoint (connect). It is
// the only constructor of a connection to a BMC or HTTPS endpoint. Every
// dial checks the actor's permission, the vault, the endpoint and its pin
// again, read with the workspace's ID, resolves and checks the address,
// and handshakes with the pinned profile only. Without a pin, or with a
// different key, it refuses (ErrPinUnconfirmed, ErrPinChanged), stores a
// proven certificate as pending and writes tls.pin.scan. Successful dials
// are not audited here.
func (s *PinService) Dialer(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (DialFunc, error) {
	if err := s.authorizeHost(ctx, actorID, rbac.PermConnect, workspaceID, hostID); err != nil {
		return nil, err
	}
	if _, err := s.target(ctx, workspaceID, hostID, endpointID); err != nil {
		return nil, err
	}
	return func(ctx context.Context) (*Conn, error) {
		return s.dial(ctx, actorID, false, workspaceID, hostID, endpointID, nil)
	}, nil
}

// dial is one Dialer connection. want is as for connect.
// pool is as for connect; a refused pool dial records nothing.
func (s *PinService) dial(ctx context.Context, actorID string, pool bool, workspaceID, hostID, endpointID string, want *inventory.Endpoint) (*Conn, error) {
	ev := newEvent(ActionPinScan, actorID, workspaceID, hostID, endpointID)
	ev.Details["dial"] = true
	c, a, err := s.connect(ctx, actorID, pool, workspaceID, hostID, endpointID, want, &ev)
	if err == nil {
		return c, nil
	}
	if refused(a, err) && !pool {
		a.details(&ev)
		return nil, s.refuse(ctx, ev, err, actorID, a)
	}
	return nil, err
}

// refuse stores the refused certificate as pending and writes the refusal
// event in one transaction. If the endpoint's address or port changed
// since it was dialed, the certificate belongs to the old device and is
// not stored (ErrEndpointChanged). If the write fails, the refusal is
// still audited. Writes outlive the request.
func (s *PinService) refuse(ctx context.Context, ev audit.Event, cause error, actorID string, a *attempt) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	ev.Result = "failure"
	ev.Details["error"] = refusalText(cause)
	if errors.Is(cause, ErrUnpinned) {
		delete(ev.Details, "pinned_fingerprint")
	}
	t := a.t
	err := func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		var addr string
		var port int
		// The transaction holds the write lock once it writes; the address
		// is read again just before.
		err = tx.QueryRowContext(ctx, `SELECT e.address, e.port FROM endpoints e JOIN hosts h ON h.id = e.host_id
			WHERE h.workspace_id = ? AND e.host_id = ? AND e.id = ?`, t.host.WorkspaceID, t.host.ID, t.ep.ID).
			Scan(&addr, &port)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (addr != t.ep.Address || port != t.ep.Port) {
			return ErrEndpointChanged
		}
		if err != nil {
			return err
		}
		if err := s.recordPending(ctx, tx, t.host.WorkspaceID, t.ep.ID, actorID, a.st); err != nil {
			return err
		}
		if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
			return err
		}
		return tx.Commit()
	}()
	if errors.Is(err, ErrEndpointChanged) {
		return s.auditFailure(ctx, ev, ErrEndpointChanged)
	}
	if err != nil {
		ev.Details["pending_stored"] = false
		return fmt.Errorf("%w (%w)", s.auditFailure(ctx, ev, cause), ErrPendingNotStored)
	}
	return cause
}

// recordPending stores st's certificate as the endpoint's pending one,
// unless it is the pinned key by now.
func (s *PinService) recordPending(ctx context.Context, tx *sql.Tx, workspaceID, endpointID, actorID string, st State) error {
	p, err := loadPins(ctx, tx, workspaceID, endpointID)
	if err != nil {
		return err
	}
	fp := Fingerprint(st.Cert)
	if p.pinned != nil && samePin(p.pinned.Fingerprint, fp) {
		return nil
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO tls_pins
		(endpoint_id, pending_fingerprint, pending_cert, pending_profile, pending_tls, observed_at, observed_by)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (endpoint_id) DO UPDATE SET pending_fingerprint = excluded.pending_fingerprint,
			pending_cert = excluded.pending_cert, pending_profile = excluded.pending_profile,
			pending_tls = excluded.pending_tls, observed_at = excluded.observed_at, observed_by = excluded.observed_by`,
		endpointID, fp, st.Cert.Raw, string(st.Profile), tlsName(st), s.now().UTC().Format(timeFormat), actorID)
	if err != nil {
		return fmt.Errorf("storing pending certificate: %w", err)
	}
	return nil
}
