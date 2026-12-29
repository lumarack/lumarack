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
	// ended is why a probe's handshake ended.
	ended error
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
	// HostID is the host whose key Fingerprint is: the target, or the jump
	// host whose key refused the scan.
	HostID               string
	Fingerprint, KeyType string
	// Pinned is true if the target's key matches the confirmed pin.
	Pinned bool
	// AtJumpHost is true if a jump host, not the target, refused the scan.
	AtJumpHost bool
}

// ScanHostKey connects to an endpoint, reads its host key and disconnects
// before authenticating to it (connect). An endpoint behind jump hosts is
// reached through them as Connect does: each jump host's key must match
// its pin and it authenticates with its own profile; an unconfirmed or
// changed jump host key is stored as that host's pending key and stops the
// scan. A target key that matches the pin returns nil. Otherwise the key
// is stored as pending for an admin to confirm, and the scan returns
// ErrHostKeyUnconfirmed or ErrHostKeyChanged; the pin is never replaced
// here. Every outcome writes ssh.hostkey.scan. Nothing dials while the
// vault is sealed (G9).
func (s *Service) ScanHostKey(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (ScanResult, error) {
	ev := newEvent(ActionHostKeyScan, actorID, workspaceID, endpointID)
	ev.Details["host"] = auditID(hostID)
	var res ScanResult
	o, err := s.scan(ctx, actorID, workspaceID, hostID, endpointID, &ev)
	if o.kc != nil && o.kc.seen != nil {
		res = ScanResult{HostID: o.t.host.ID, Fingerprint: ssh.FingerprintSHA256(o.kc.seen), KeyType: o.kc.seen.Type()}
		if o.failed < 0 {
			// A jump host's key is recorded in its entry of hops.
			ev.Details["fingerprint"], ev.Details["key_type"] = res.Fingerprint, res.KeyType
		}
	}
	res.AtJumpHost = o.failed >= 0
	// The handshake may have used up the request's deadline; the writes
	// below must still happen.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err != nil {
		// Jump hosts that authenticated used their profiles, whatever the
		// target answered.
		_ = s.markUsed(wctx, workspaceID, o.jumps)
		if o.failed >= 0 {
			ev.Details["failed_hop"] = o.failed
		} else if o.kc != nil && o.kc.pinned != nil {
			ev.Details["pinned_fingerprint"] = o.kc.pinned.Fingerprint
		}
		if o.kc != nil && o.kc.seen != nil && (errors.Is(err, ErrHostKeyUnconfirmed) || errors.Is(err, ErrHostKeyChanged)) {
			return res, s.refuseKey(wctx, ev, err, actorID, o.via(), o.t, o.kc.seen)
		}
		return res, s.auditFailure(ctx, ev, err)
	}
	res.Pinned = true
	if err := s.markUsed(wctx, workspaceID, o.jumps); err != nil {
		return res, s.auditFailure(ctx, ev, err)
	}
	if err := s.audit.Append(wctx, ev); err != nil {
		return res, fmt.Errorf("writing audit event: %w", err)
	}
	return res, nil
}

// markUsed sets last used on the profiles of the hops that offered their
// credential.
func (s *Service) markUsed(ctx context.Context, workspaceID string, hops []hop) error {
	for _, h := range hops {
		if !h.used || h.typed != nil {
			continue // a typed login is in no profile
		}
		if err := s.creds.MarkUsed(ctx, workspaceID, h.profile.ID, h.profile.Revision, s.now()); err != nil {
			return fmt.Errorf("marking profile used: %w", err)
		}
	}
	return nil
}

// via is the jump chain the key kc saw was read through.
func (o scanOutcome) via() string {
	if o.failed >= 0 {
		return hopVia(o.jumps, o.failed)
	}
	return hopVia(o.jumps, len(o.jumps))
}

// scanOutcome is how far a scan got.
type scanOutcome struct {
	// t is the host whose key kc checked: the target, or the jump host
	// that refused the scan.
	t  target
	kc *keyCheck
	// failed is the index in the jump chain (farthest first) of the jump
	// host that refused the scan, or -1.
	failed int
	// jumps are the jump hosts connected through, farthest first.
	jumps []hop
}

// scan does ScanHostKey's checks and handshakes. The returned keyCheck
// holds the key seen and the pin, when the handshake got that far.
func (s *Service) scan(ctx context.Context, actorID, workspaceID, hostID, endpointID string, ev *auditEvent) (scanOutcome, error) {
	o := scanOutcome{failed: -1}
	hops, err := s.plan(ctx, actorID, workspaceID, hostID, hostID, endpointID, ev, true)
	if err != nil {
		return o, err
	}
	tgt := hops[len(hops)-1]
	o.t, o.jumps = tgt.target, hops[:len(hops)-1]
	var conn net.Conn
	addr := net.JoinHostPort(tgt.ep.Address, strconv.Itoa(tgt.ep.Port))
	var also []io.Closer
	if len(o.jumps) == 0 {
		delete(ev.Details, "hops")
		var dialed string
		if conn, dialed, err = s.dialTCP(ctx, tgt.addrs, tgt.ep.Port); err != nil {
			return o, err
		}
		ev.Details["dialed"] = dialed
	} else {
		jc, failed, kc, err := s.dialChain(ctx, actorID, workspaceID, hostID, o.jumps, ev)
		// dialChain records the last jump host's key as the connection's.
		delete(ev.Details, "fingerprint")
		if err != nil {
			o.t, o.kc, o.failed = o.jumps[failed].target, kc, failed
			return o, err
		}
		defer func() { _ = jc.Close() }()
		details, _ := ev.Details["hops"].([]map[string]any)
		dctx, cancel := context.WithTimeout(ctx, DialTimeout)
		conn, err = jc.client.DialContext(dctx, "tcp", addr)
		cancel()
		if err != nil {
			// The jump host's refusal text is not passed on.
			return o, ErrUnreachable
		}
		details[len(hops)-1]["dialed"] = addr
		// Closing a channel does not stop a read the jump host never
		// answers; on timeout the first hop's connection is closed too.
		also = append(also, jc.first())
	}
	// The pin is read right before the handshake. The pinned type is
	// offered first; a server without a key of that type presents another,
	// which is a changed key (hostKeyAlgorithms).
	p, err := loadPins(ctx, s.db, workspaceID, endpointID)
	if err != nil {
		_ = conn.Close()
		return o, err
	}
	o.kc = s.probe(ctx, conn, addr, p.pinned, also...)
	switch {
	case o.kc.seen == nil:
		return o, early(o.kc.ended)
	case o.kc.result != nil:
		return o, o.kc.result
	}
	if details, ok := ev.Details["hops"].([]map[string]any); ok {
		details[len(hops)-1]["fingerprint"] = ssh.FingerprintSHA256(o.kc.seen)
	}
	return o, nil
}

// probe runs a handshake on conn that stops in the host key callback, and
// closes conn. also are closed on timeout, as in handshake.
func (s *Service) probe(ctx context.Context, conn net.Conn, addr string, pinned *keySlot, also ...io.Closer) *keyCheck {
	defer func() { _ = conn.Close() }()
	kc := &keyCheck{pinned: pinned, onMatch: errScanDone}
	var b banner
	cfg := &ssh.ClientConfig{User: "lumarack", HostKeyCallback: kc.callback,
		HostKeyAlgorithms: hostKeyAlgorithms(pinned), BannerCallback: b.callback, ClientVersion: clientVersion}
	// The handshake's own error is not returned: it may hold server text.
	var c *ssh.Client
	c, kc.ended = handshake(ctx, conn, addr, cfg, also...)
	if c != nil {
		// The callback stops every handshake; this is unreachable.
		_ = c.Close()
	}
	return kc
}

// refuseKey stores the key seen as pending and writes the refusal event in
// one transaction. If the endpoint's address or port changed since it was
// dialed, the key belongs to the old device and is not stored
// (ErrEndpointChanged). If the write fails, the refusal is still audited.
func (s *Service) refuseKey(ctx context.Context, ev auditEvent, cause error, actorID, via string, t target, k ssh.PublicKey) error {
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
		if err := s.recordPending(ctx, tx, t.host.WorkspaceID, t.ep.ID, actorID, via, k); err != nil {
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
