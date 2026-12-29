package remotex

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/remotex/internal/rdpgate"
)

// Remote Desktop inside Lumarack (R0.20A, T227-T230). The viewer in the page
// speaks RDP and logs in; this side dials, makes the TLS connection and lets
// the viewer go on only when the server shows the certificate that a
// workspace admin confirmed. With NLA the login is encrypted for the server
// alone; without it, it passes through this process inside the viewer's bytes,
// which are never looked at (T228).

// Audit actions of an RDP target opened inside Lumarack.
const (
	ActionRDP            = "rdp.session"
	ActionRDPCertRead    = "rdp.cert.read"
	ActionRDPCertConfirm = "rdp.cert.confirm"
	ActionRDPCertForget  = "rdp.cert.forget"
)

// Errors of an RDP target opened inside Lumarack.
var (
	ErrCertUnconfirmed = errors.New("the server's certificate is not confirmed")
	ErrCertChanged     = errors.New("the server shows another certificate than the confirmed one")
	ErrCertStale       = errors.New("another certificate waits for confirmation than the one shown")
	ErrCertKey         = errors.New("the certificate's key is of no accepted kind")
	ErrPlainLogin      = errors.New("the server takes the login without NLA, and the user was not told")
	ErrTLS             = errors.New("the TLS handshake failed")
)

const (
	// maxCert bounds a stored certificate, as the table does.
	maxCert = 16 << 10
	// minRSABits and minCurveBits bound a certificate's key, as for a BMC.
	minRSABits   = 2048
	minCurveBits = 256
	timeFormat   = time.RFC3339Nano
)

// Cert is a server's certificate as people compare it. Its names are the
// server's own words.
type Cert struct {
	// Fingerprint is the SHA-256 of the certificate, in upper-case hex.
	Fingerprint string
	Name        string
	NotAfter    time.Time
	// At is when it was confirmed, for a confirmed one.
	At time.Time
}

// CertCheck is what a server shows now, beside what was confirmed.
type CertCheck struct {
	Path string
	Seen Cert
	// Confirmed is nil before the first confirmation.
	Confirmed *Cert
	// NLA says that the server asks for the login before its screen, so that
	// only the server can read it.
	NLA bool
}

// Matches says that the server shows the confirmed certificate.
func (c CertCheck) Matches() bool {
	return c.Confirmed != nil && sameText(c.Confirmed.Fingerprint, c.Seen.Fingerprint)
}

// name puts the fingerprints into the details of an audit event.
func (c CertCheck) name(details map[string]any) {
	if c.Seen.Fingerprint == "" {
		return
	}
	details["fingerprint"] = c.Seen.Fingerprint
	if c.Confirmed != nil && !c.Matches() {
		details["confirmed_fingerprint"] = c.Confirmed.Fingerprint
	}
}

func sameText(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// certOf reads a certificate. With ErrCertKey it is filled in too.
func certOf(der []byte) (Cert, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return Cert{}, fmt.Errorf("reading the certificate: %w", err)
	}
	out := Cert{Fingerprint: fingerprint(der), Name: certName(c.Subject.CommonName), NotAfter: c.NotAfter.UTC()}
	if !strongKey(c) {
		return out, ErrCertKey
	}
	return out, nil
}

// strongKey reports whether c's key is one that its confirmation can rest on.
func strongKey(c *x509.Certificate) bool {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen() >= minRSABits
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize >= minCurveBits
	case ed25519.PublicKey:
		return true
	}
	return false
}

// certName is a name out of a certificate, fit to be shown: bounded, and
// without a character that could hide or turn round what stands beside it.
func certName(s string) string {
	n := 0
	return strings.Map(func(r rune) rune {
		if n++; n > 128 || r == unicode.ReplacementChar || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, s)
}

// secure greets the RDP server at the other end of raw and makes the TLS
// connection. It sends the server nothing but Lumarack's own greeting and
// handshake. Whether the certificate is the right one is the caller's to
// decide, before anything else is sent.
func (s *Service) secure(ctx context.Context, raw net.Conn, want rdpgate.Protocols, timeout time.Duration) (net.Conn, []byte, []byte, error) {
	// An SSH channel takes no deadline: closing is what ends a stall.
	stop := time.AfterFunc(timeout, func() { _ = raw.Close() })
	defer stop.Stop()
	greeting, err := rdpgate.Greet(raw, want)
	if err != nil {
		return nil, nil, nil, err
	}
	// RDP servers sign their own certificates, so there is no authority to
	// ask: the whole certificate is compared with the confirmed one (T227).
	c, der, err := s.cfg.TLS(ctx, raw)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %w", ErrTLS, err)
	}
	if len(der) > maxCert {
		return nil, nil, nil, ErrTLS
	}
	return c, greeting, der, nil
}

// CheckRDP connects to an RDP endpoint, reads its certificate and
// disconnects: no login, and nothing on its screen. Another certificate than
// the confirmed one is kept for an admin to confirm.
func (s *Service) CheckRDP(ctx context.Context, req Request, timeout time.Duration) (CertCheck, error) {
	req.Kind = inventory.KindRDP
	t, err := s.Target(ctx, req)
	var out CertCheck
	if err == nil {
		out, err = s.readCert(ctx, t, timeout)
	}
	if err != nil {
		ev := Event(ActionRDPCertRead, t)
		ev.Result, ev.Details["error"] = "failure", Code(err)
		out.name(ev.Details)
		_ = s.Record(ctx, ev)
		return CertCheck{}, err
	}
	return out, nil
}

func (s *Service) readCert(ctx context.Context, t Target, timeout time.Duration) (CertCheck, error) {
	raw, _, err := s.Dial(ctx, t)
	if err != nil {
		return CertCheck{}, err
	}
	defer func() { _ = raw.Close() }()
	_, greeting, der, err := s.secure(ctx, raw, rdpgate.All, timeout)
	if err != nil {
		return CertCheck{}, err
	}
	out, err := s.compare(ctx, t, der)
	if err != nil {
		return out, err
	}
	out.NLA = rdpgate.NLA(greeting)
	ev := Event(ActionRDPCertRead, t)
	ev.Details["fingerprint"], ev.Details["confirmed"] = out.Seen.Fingerprint, out.Matches()
	return out, s.Record(ctx, ev)
}

// compare sets the certificate that t's server showed beside the confirmed
// one, and keeps another one for an admin.
func (s *Service) compare(ctx context.Context, t Target, der []byte) (CertCheck, error) {
	out := CertCheck{Path: t.Path}
	seen, refused := certOf(der)
	out.Seen = seen
	if refused != nil && !errors.Is(refused, ErrCertKey) {
		return out, refused
	}
	var err error
	if out.Confirmed, err = s.confirmed(ctx, t); err != nil {
		return out, err
	}
	// A weak key is refused, but the record names it beside the confirmed one.
	if refused != nil || out.Matches() {
		return out, refused
	}
	// Only while the endpoint is still the one that was dialled.
	res, err := s.cfg.DB.ExecContext(ctx, `INSERT INTO rdp_certs (endpoint_id, workspace_id, pending_fingerprint,
			pending_cert, observed_at, observed_by)
		SELECT id, workspace_id, ?, ?, ?, ? FROM remote_endpoints
		WHERE id = ? AND workspace_id = ? AND host_id = ? AND kind = 'rdp' AND address = ? AND port = ? AND via = ?
		ON CONFLICT (endpoint_id) DO UPDATE SET pending_fingerprint = excluded.pending_fingerprint,
			pending_cert = excluded.pending_cert, observed_at = excluded.observed_at, observed_by = excluded.observed_by`,
		out.Seen.Fingerprint, der, s.cfg.Now().UTC().Format(timeFormat), t.ActorID,
		t.EndpointID, t.WorkspaceID, t.HostID, t.Endpoint.Address, t.Endpoint.Port, t.Endpoint.Via)
	if err != nil {
		return out, fmt.Errorf("keeping the certificate: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return out, errors.Join(ErrChanged, err)
	}
	return out, nil
}

// confirmed is the certificate confirmed for t's endpoint as it was read, or
// nil.
func (s *Service) confirmed(ctx context.Context, t Target) (*Cert, error) {
	var der []byte
	var at string
	err := s.cfg.DB.QueryRowContext(ctx, `SELECT c.pinned_cert, c.pinned_at FROM rdp_certs c
		JOIN remote_endpoints e ON e.id = c.endpoint_id AND e.workspace_id = c.workspace_id
		WHERE c.endpoint_id = ? AND c.workspace_id = ? AND e.host_id = ? AND e.address = ? AND e.port = ? AND e.via = ?
			AND c.pinned_cert IS NOT NULL`,
		t.EndpointID, t.WorkspaceID, t.HostID, t.Endpoint.Address, t.Endpoint.Port, t.Endpoint.Via).Scan(&der, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the confirmed certificate: %w", err)
	}
	c, err := certOf(der)
	if err != nil {
		return nil, err
	}
	if c.At, err = time.Parse(timeFormat, at); err != nil {
		return nil, fmt.Errorf("reading the confirmed certificate: %w", err)
	}
	return &c, nil
}

// Secure makes x's connection to an RDP server ready for the viewer whose
// first message is request, and returns the message that answers it. Unless
// the server shows the confirmed certificate, nothing of the viewer ever
// reaches it. timeout bounds the whole of it.
func (x *Session) Secure(ctx context.Context, request []byte, timeout time.Duration) (answer []byte, err error) {
	// However it fails, the session ends as a failure.
	defer func() { x.failed = x.failed || err != nil }()
	want, err := rdpgate.ParseRequest(request)
	if err != nil {
		return nil, err
	}
	c, greeting, der, err := x.s.secure(ctx, x.raw, want, timeout)
	if err != nil {
		return nil, err
	}
	check, err := x.s.compare(ctx, x.Target, der)
	x.check = check
	switch {
	case err != nil:
		return nil, err
	case check.Confirmed == nil:
		return nil, ErrCertUnconfirmed
	case !check.Matches():
		return nil, ErrCertChanged
	case !rdpgate.NLA(greeting) && !x.Target.PlainLogin:
		return nil, ErrPlainLogin
	}
	if answer, err = rdpgate.Answer(greeting, der); err != nil {
		return nil, err
	}
	x.Conn, x.cert = c, check.Seen.Fingerprint
	// Only now is somebody on the server's side of it: a refused one is a
	// failure in the record, never a connection.
	return answer, x.begun(ctx)
}

// recheckCert reports whether the certificate x was opened with is still the
// confirmed one.
func (x *Session) recheckCert(ctx context.Context) error {
	if x.cert == "" {
		return nil
	}
	c, err := x.s.confirmed(ctx, x.Target)
	if err != nil {
		return err
	}
	if c == nil || !sameText(c.Fingerprint, x.cert) {
		return ErrCertChanged
	}
	return nil
}

// EndpointPinsTx returns the endpoint's confirmed and waiting certificate
// fingerprints ("" when none), read in tx. It is an inventory.PinReader: a
// moved endpoint's event names what the rdp_certs trigger then removes (T18).
func EndpointPinsTx(ctx context.Context, tx *sql.Tx, endpointID string) (pinned, pending string, err error) {
	var p, q sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT pinned_fingerprint, pending_fingerprint FROM rdp_certs WHERE endpoint_id = ?`,
		endpointID).Scan(&p, &q)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", "", fmt.Errorf("reading RDP certificates: %w", err)
	}
	return p.String, q.String, nil
}

// ConfirmRDPCert makes the certificate that waits for the endpoint the
// confirmed one (trust_host_keys). fingerprint is what the admin was shown;
// another one waiting by now is refused (ErrCertStale).
func (s *Service) ConfirmRDPCert(ctx context.Context, actorID, workspaceID, hostID, endpointID, fingerprint string) error {
	return s.changeCert(ctx, ActionRDPCertConfirm, actorID, workspaceID, hostID, endpointID,
		func(tx *sql.Tx, ev *audit.Event) error {
			var pending, before sql.NullString
			err := tx.QueryRowContext(ctx, `SELECT pending_fingerprint, pinned_fingerprint FROM rdp_certs
				WHERE endpoint_id = ? AND workspace_id = ?`, endpointID, workspaceID).Scan(&pending, &before)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("reading the certificate: %w", err)
			}
			if !pending.Valid || !sameText(pending.String, fingerprint) {
				return ErrCertStale
			}
			ev.Details["fingerprint"], ev.Details["previous_fingerprint"] = pending.String, nil
			if before.Valid {
				ev.Details["previous_fingerprint"] = before.String
			}
			_, err = tx.ExecContext(ctx, `UPDATE rdp_certs SET pinned_fingerprint = pending_fingerprint,
				pinned_cert = pending_cert, pinned_at = ?, pinned_by = ?, pending_fingerprint = NULL, pending_cert = NULL,
				observed_at = NULL, observed_by = NULL WHERE endpoint_id = ? AND workspace_id = ?`,
				s.cfg.Now().UTC().Format(timeFormat), actorID, endpointID, workspaceID)
			return err
		})
}

// ForgetRDPCert removes the endpoint's certificates (trust_host_keys): its
// open sessions end at their next check, and the next one needs a
// confirmation.
func (s *Service) ForgetRDPCert(ctx context.Context, actorID, workspaceID, hostID, endpointID string) error {
	return s.changeCert(ctx, ActionRDPCertForget, actorID, workspaceID, hostID, endpointID,
		func(tx *sql.Tx, _ *audit.Event) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM rdp_certs WHERE endpoint_id = ? AND workspace_id = ?`, endpointID, workspaceID)
			return err
		})
}

// changeCert runs fn with its audit event in one transaction, for an actor
// who may trust host keys and an RDP endpoint of the host.
func (s *Service) changeCert(ctx context.Context, action, actorID, workspaceID, hostID, endpointID string,
	fn func(*sql.Tx, *audit.Event) error) error {
	t := Target{Request: Request{ActorID: actorID, WorkspaceID: workspaceID, HostID: hostID, EndpointID: endpointID,
		Kind: inventory.KindRDP}}
	err := func() error {
		if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermTrustHostKeys, workspaceID); err != nil {
			return err
		}
		tx, err := s.cfg.DB.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("starting transaction: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		e := &t.Endpoint
		err = tx.QueryRowContext(ctx, `SELECT id, address, port FROM remote_endpoints
			WHERE id = ? AND workspace_id = ? AND host_id = ? AND kind = 'rdp'`, endpointID, workspaceID, hostID).
			Scan(&e.ID, &e.Address, &e.Port)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("reading endpoint: %w", err)
		}
		ev := Event(action, t)
		if err := fn(tx, &ev); err != nil {
			return err
		}
		if err := s.cfg.Audit.AppendTx(ctx, tx, ev); err != nil {
			return fmt.Errorf("writing audit event: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("committing: %w", err)
		}
		return nil
	}()
	if err != nil {
		s.Refuse(ctx, action, t, Code(err))
	}
	return err
}
