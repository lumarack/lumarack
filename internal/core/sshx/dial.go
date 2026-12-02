package sshx

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// clientVersion is sent to servers; it names no version, so it tells a
// scanner nothing about which release is running.
const clientVersion = "SSH-2.0-Lumarack"

func keysEqual(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// resolve returns the addresses to dial for an endpoint address. A name is
// resolved here, and every address it resolves to must pass
// inventory.DeniedAddr, so that it cannot aim at the server itself or a
// metadata service (T26). The checked addresses are dialed, never the
// name again.
func (s *Service) resolve(ctx context.Context, address string) ([]netip.Addr, error) {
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
func (s *Service) dialTCP(ctx context.Context, addrs []netip.Addr, port int) (net.Conn, string, error) {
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

// keyCheck is the host key callback for one handshake. It runs before any
// authentication method, so a credential is never offered to a server whose
// key does not match the pin (G7, T32).
type keyCheck struct {
	pinned *keySlot
	// onMatch is returned when the key matches the pin; a scan uses it to
	// stop before authentication.
	onMatch error
	seen    ssh.PublicKey
	result  error
}

func (kc *keyCheck) callback(_ string, _ net.Addr, k ssh.PublicKey) error {
	kc.seen = k
	switch {
	case checkKey(k) != nil:
		kc.result = ErrHostKeyType
	case kc.pinned == nil:
		kc.result = ErrHostKeyUnconfirmed
	case !keysEqual(k.Marshal(), kc.pinned.key):
		kc.result = ErrHostKeyChanged
	default:
		kc.result = nil
		return kc.onMatch
	}
	return kc.result
}

// banner keeps a bounded, printable copy of a server's pre-auth banner.
type banner struct{ text string }

func (b *banner) callback(msg string) error {
	if b.text == "" {
		b.text = cleanBanner(msg)
	}
	return nil
}

// cleanBanner keeps at most MaxBannerBytes of msg as valid UTF-8 without
// control or format characters other than newline and tab.
func cleanBanner(msg string) string {
	if len(msg) > MaxBannerBytes {
		msg = msg[:MaxBannerBytes]
	}
	msg = strings.ToValidUTF8(msg, "")
	msg = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, msg)
	return msg
}

// handshake runs the SSH handshake on conn, bounded by HandshakeTimeout or
// ctx's deadline, whichever is first; cancelling ctx stops it too. It
// stops a handshake by closing conn, which works on a channel through a
// jump host as well, where deadlines are not supported. Nothing bounds the
// connection once the handshake is done. On timeout or cancellation, also
// closes each of also, such as the connection a channel runs over.
func handshake(ctx context.Context, conn net.Conn, addr string, cfg *ssh.ClientConfig, also ...io.Closer) (*ssh.Client, error) {
	hctx, cancel := context.WithTimeout(ctx, HandshakeTimeout)
	defer cancel()
	stop := context.AfterFunc(hctx, func() {
		// The underlying connection goes first: closing a channel sends a
		// message, which blocks if that connection is stuck.
		for _, c := range also {
			_ = c.Close()
		}
		_ = conn.Close()
	})
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if !stop() || err != nil {
		if c != nil {
			_ = c.Close()
		}
		if err == nil {
			err = ErrHandshake
		}
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

// errScanDone stops a scan's handshake after the key matched, before any
// authentication.
var errScanDone = errors.New("host key scan done")

// ScanResult is the key an endpoint presented.
type ScanResult struct {
	Fingerprint, KeyType string
	// Pinned is true if the key matches the confirmed pin.
	Pinned bool
}

// ScanHostKey connects to an endpoint, reads its host key and disconnects
// before authenticating (connect). A key that matches the pin returns nil.
// Otherwise the key is stored as pending for an admin to confirm, and the
// scan returns ErrHostKeyUnconfirmed or ErrHostKeyChanged; the pin is never
// replaced here. Every outcome writes ssh.hostkey.scan. Nothing dials while
// the vault is sealed (G9).
func (s *Service) ScanHostKey(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (ScanResult, error) {
	ev := newEvent(ActionHostKeyScan, actorID, workspaceID, endpointID)
	ev.Details["host"] = auditID(hostID)
	var res ScanResult
	t, kc, err := s.scan(ctx, actorID, workspaceID, hostID, endpointID, &ev)
	if kc != nil && kc.seen != nil {
		res = ScanResult{Fingerprint: ssh.FingerprintSHA256(kc.seen), KeyType: kc.seen.Type()}
		ev.Details["fingerprint"], ev.Details["key_type"] = res.Fingerprint, res.KeyType
	}
	// The handshake may have used up the request's deadline; the writes
	// below must still happen.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err != nil {
		if kc != nil && kc.pinned != nil {
			ev.Details["pinned_fingerprint"] = kc.pinned.Fingerprint
		}
		if errors.Is(err, ErrHostKeyUnconfirmed) || errors.Is(err, ErrHostKeyChanged) {
			return res, s.refuseKey(wctx, ev, err, actorID, t, kc.seen)
		}
		return res, s.auditFailure(ctx, ev, err)
	}
	res.Pinned = true
	if err := s.audit.Append(wctx, ev); err != nil {
		return res, fmt.Errorf("writing audit event: %w", err)
	}
	return res, nil
}

// scan does ScanHostKey's checks and handshake. The returned keyCheck holds
// the key seen and the pin, when the handshake got that far.
func (s *Service) scan(ctx context.Context, actorID, workspaceID, hostID, endpointID string, ev *auditEvent) (target, *keyCheck, error) {
	if err := s.authorize(ctx, actorID, rbac.PermConnect, workspaceID); err != nil {
		return target{}, nil, err
	}
	if err := s.unsealed(ctx); err != nil {
		return target{}, nil, err
	}
	t, err := s.target(ctx, workspaceID, hostID, endpointID)
	if err != nil {
		return target{}, nil, err
	}
	ev.Details["address"], ev.Details["port"] = t.ep.Address, t.ep.Port
	p, err := loadPins(ctx, s.db, workspaceID, endpointID)
	if err != nil {
		return t, nil, err
	}
	addrs, err := s.resolve(ctx, t.ep.Address)
	if err != nil {
		return t, nil, err
	}
	// The pinned type is offered first; a server without a key of that
	// type presents another, which is a changed key (hostKeyAlgorithms).
	kc, err := s.probe(ctx, t, addrs, p.pinned, hostKeyAlgorithms(p.pinned), ev)
	switch {
	case err != nil:
		return t, nil, err
	case kc.seen == nil:
		return t, kc, ErrHandshake
	case kc.result != nil:
		return t, kc, kc.result
	}
	return t, kc, nil
}

// probe dials t and runs a handshake that stops in the host key callback,
// offering algos for the host key.
func (s *Service) probe(ctx context.Context, t target, addrs []netip.Addr, pinned *keySlot, algos []string, ev *auditEvent) (*keyCheck, error) {
	conn, dialed, err := s.dialTCP(ctx, addrs, t.ep.Port)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	ev.Details["dialed"] = dialed
	kc := &keyCheck{pinned: pinned, onMatch: errScanDone}
	var b banner
	cfg := &ssh.ClientConfig{User: "lumarack", HostKeyCallback: kc.callback,
		HostKeyAlgorithms: algos, BannerCallback: b.callback, ClientVersion: clientVersion}
	// The handshake's own error is not returned: it may hold server text.
	c, _ := handshake(ctx, conn, net.JoinHostPort(t.ep.Address, strconv.Itoa(t.ep.Port)), cfg)
	if c != nil {
		// The callback stops every handshake; this is unreachable.
		_ = c.Close()
	}
	return kc, nil
}

// refuseKey stores the key seen as pending and writes the refusal event in
// one transaction. If the endpoint's address or port changed since it was
// dialed, the key belongs to the old device and is not stored
// (ErrEndpointChanged). If the write fails, the refusal is still audited.
func (s *Service) refuseKey(ctx context.Context, ev auditEvent, cause error, actorID string, t target, k ssh.PublicKey) error {
	ev.Result = "failure"
	ev.Details["error"] = refusalText(cause)
	err := func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		var addr string
		var port int
		// The transaction holds the write lock, so the endpoint cannot
		// change between this read and the insert.
		err = tx.QueryRowContext(ctx, `SELECT e.address, e.port FROM endpoints e JOIN hosts h ON h.id = e.host_id
			WHERE h.workspace_id = ? AND e.host_id = ? AND e.id = ?`, t.host.WorkspaceID, t.host.ID, t.ep.ID).
			Scan(&addr, &port)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (addr != t.ep.Address || port != t.ep.Port) {
			return ErrEndpointChanged
		}
		if err != nil {
			return err
		}
		if err := s.recordPending(ctx, tx, t.host.WorkspaceID, t.ep.ID, actorID, k); err != nil {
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
		return s.auditFailure(ctx, ev, cause)
	}
	return cause
}
