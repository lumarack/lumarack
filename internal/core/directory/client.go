package directory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/lumarack/lumarack/internal/core/inventory"
)

// Bounds on one connection to a directory server (T167).
const (
	maxPacketBytes = 8 << 20
	maxPacketDepth = 50
	maxConnBytes   = 64 << 20
	dialTimeout    = 5 * time.Second
	requestTimeout = 10 * time.Second
	connLife       = 30 * time.Second
	maxAddrs       = 4
)

// Problem is why a directory server could not be used, in a constant code.
// It never holds the server's own text.
type Problem struct{ Code string }

func (p *Problem) Error() string { return "directory: " + p.Code }

// Problem codes.
const (
	CodeDenied     = "address_denied"
	CodeResolve    = "name_not_found"
	CodeConnect    = "no_connection"
	CodeUntrusted  = "certificate_untrusted"
	CodeWrongName  = "certificate_name"
	CodeExpired    = "certificate_expired"
	CodeTLS        = "tls_failed"
	CodeBind       = "account_refused"
	CodeNoBase     = "base_not_found"
	CodeRefused    = "search_refused"
	CodeTooMuch    = "too_much"
	CodeSlow       = "too_slow"
	CodeIncomplete = "incomplete"
	CodeAnswer     = "bad_answer"
)

func problem(code string) error { return &Problem{Code: code} }

// limitBER sets the library's process-wide decoder limits, once.
var limitBER = sync.OnceFunc(func() {
	ber.MaxPacketLengthBytes = maxPacketBytes
	ber.MaxNestingDepth = maxPacketDepth
})

// Resolver looks up a name's addresses; *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Dialer opens a TCP connection; *net.Dialer implements it.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// cappedConn ends a connection after a number of bytes and keeps the
// deadline it was given: the library's own are ignored.
type cappedConn struct {
	net.Conn
	left atomic.Int64
}

func (c *cappedConn) Read(p []byte) (int, error) {
	if c.left.Load() <= 0 {
		return 0, io.ErrUnexpectedEOF
	}
	n, err := c.Conn.Read(p)
	c.left.Add(-int64(n))
	return n, err
}

func (*cappedConn) SetDeadline(time.Time) error      { return nil }
func (*cappedConn) SetReadDeadline(time.Time) error  { return nil }
func (*cappedConn) SetWriteDeadline(time.Time) error { return nil }

// client opens connections for one configuration.
type client struct {
	cfg      Config
	secret   []byte
	resolver Resolver
	dialer   Dialer
	// saved: secret is the one of the saved configuration.
	saved bool
}

// conn is one connection, open for connLife at most.
type conn struct {
	l      *ldap.Conn
	cfg    Config
	server string
	stop   func() bool
}

func (c *conn) close() {
	c.stop()
	_ = c.l.Close()
}

// tcp connects to host. An administrator names the directory, which may be
// on this computer; other addresses no host may have are refused, metadata
// services among them. The checked address is the one that is dialled.
func (c *client) tcp(ctx context.Context, host string, port uint16) (net.Conn, error) {
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		rctx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		if addrs, err = c.resolver.LookupNetIP(rctx, "ip", host); err != nil || len(addrs) == 0 {
			return nil, problem(CodeResolve)
		}
	}
	addrs = addrs[:min(len(addrs), maxAddrs)]
	for _, a := range addrs {
		if a.Zone() != "" || !a.Unmap().IsLoopback() && inventory.DeniedAddr(a) {
			return nil, problem(CodeDenied)
		}
	}
	for _, a := range addrs {
		dctx, cancel := context.WithTimeout(ctx, dialTimeout)
		raw, err := c.dialer.DialContext(dctx, "tcp", netip.AddrPortFrom(a.Unmap(), port).String())
		cancel()
		if err == nil {
			return raw, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, problem(CodeConnect)
}

// tlsConfig verifies the certificate and the name; nothing turns that off
// (T163).
func (c *client) tlsConfig(host string) (*tls.Config, error) {
	t := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if c.cfg.CA != "" {
		t.RootCAs = x509.NewCertPool()
		if !t.RootCAs.AppendCertsFromPEM([]byte(c.cfg.CA)) {
			return nil, invalid("the CA certificate")
		}
	}
	return t, nil
}

func tlsProblem(err error) error {
	if e, ok := errors.AsType[x509.CertificateInvalidError](err); ok && e.Reason == x509.Expired {
		return problem(CodeExpired)
	}
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return problem(CodeWrongName)
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return problem(CodeUntrusted)
	}
	// With StartTLS the library passes the text only. It decides nothing but
	// the message.
	for part, code := range map[string]string{"x509: certificate has expired": CodeExpired, "x509: certificate is valid for": CodeWrongName,
		"x509: cannot validate certificate for": CodeWrongName, "x509: certificate is not valid for any names": CodeWrongName,
		"x509: certificate signed by unknown authority": CodeUntrusted} {
		if strings.Contains(err.Error(), part) {
			return problem(code)
		}
	}
	return problem(CodeTLS)
}

// open connects to one server and secures the connection. Nothing secret
// has been sent when it returns.
func (c *client) open(ctx context.Context, server string) (*conn, error) {
	limitBER()
	host, port, err := splitServer(server)
	if err != nil {
		return nil, err
	}
	tc, err := c.tlsConfig(host)
	if err != nil {
		return nil, err
	}
	raw, err := c.tcp(ctx, host, port)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(connLife))
	capped := &cappedConn{Conn: raw}
	capped.left.Store(maxConnBytes)
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	var l *ldap.Conn
	if c.cfg.TLS == TLSStart {
		l = ldap.NewConn(capped, false)
		l.SetTimeout(requestTimeout)
		l.Start()
		err = l.StartTLS(tc)
		if err == nil {
			// The library reports a failed handshake; this makes sure.
			if st, ok := l.TLSConnectionState(); !ok || !st.HandshakeComplete {
				err = errors.New("no TLS")
			}
		}
	} else {
		t := tls.Client(capped, tc)
		if err = t.HandshakeContext(ctx); err == nil {
			l = ldap.NewConn(t, true)
			l.SetTimeout(requestTimeout)
			l.Start()
		}
	}
	if err != nil {
		stop()
		if l != nil {
			_ = l.Close()
		}
		_ = raw.Close()
		return nil, tlsProblem(err)
	}
	return &conn{l: l, cfg: c.cfg, server: server, stop: stop}, nil
}

// bind signs in as name, once. ok is false when the server refuses the name
// or the password. An empty password would be an unauthenticated bind, which
// succeeds for anyone (T165).
func (c *conn) bind(name string, password []byte) (ok bool, err error) {
	if name == "" || len(password) == 0 {
		return false, nil
	}
	err = c.l.Bind(name, string(password))
	switch {
	case err == nil:
		return true, nil
	case ldap.IsErrorAnyOf(err, ldap.LDAPResultInvalidCredentials, ldap.LDAPResultInvalidDNSyntax, ldap.LDAPResultNoSuchObject,
		ldap.LDAPResultInappropriateAuthentication, ldap.LDAPResultUnwillingToPerform, ldap.LDAPResultConstraintViolation,
		ldap.LDAPResultInsufficientAccessRights):
		return false, nil
	}
	return false, problem(CodeConnect)
}

// service connects to the first server that answers and signs in with the
// service account. A refusal ends it: the next server would count the same
// wrong secret again.
func (c *client) service(ctx context.Context) (*conn, error) {
	var last error
	for _, server := range c.cfg.Servers {
		cn, err := c.open(ctx, server)
		if err != nil {
			if last = err; ctx.Err() != nil {
				break
			}
			continue
		}
		ok, err := cn.bind(c.cfg.BindDN, c.secret)
		if err == nil && ok {
			return cn, nil
		}
		cn.close()
		if err == nil {
			return nil, problem(CodeBind)
		}
		last = err
	}
	return nil, last
}

// search returns at most limit entries; more are an error, never a part.
// Referrals are not followed (T167).
func (c *conn) search(base string, scope int, filter string, limit int, attrs ...string) ([]*ldap.Entry, error) {
	req := ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, limit+1, int(requestTimeout/time.Second), false, filter, attrs, nil)
	req.EnforceSizeLimit = true
	res, err := c.l.Search(req)
	switch {
	case err == nil:
	case errors.Is(err, ldap.ErrSizeLimitExceeded),
		ldap.IsErrorAnyOf(err, ldap.LDAPResultSizeLimitExceeded):
		return nil, problem(CodeTooMuch)
	case ldap.IsErrorAnyOf(err, ldap.LDAPResultTimeLimitExceeded, ldap.LDAPResultAdminLimitExceeded,
		ldap.LDAPResultBusy, ldap.LDAPResultUnavailable):
		// The server gave up, which says nothing about what is there.
		return nil, problem(CodeSlow)
	case ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
		return nil, problem(CodeNoBase)
	case ldap.IsErrorWithCode(err, ldap.LDAPResultReferral):
		return nil, problem(CodeNoBase)
	case ldap.IsErrorAnyOf(err, ldap.LDAPResultInsufficientAccessRights, ldap.LDAPResultOperationsError,
		ldap.LDAPResultStrongAuthRequired, ldap.LDAPResultConfidentialityRequired):
		// Active Directory answers "operations error" to a search before a
		// bind.
		return nil, problem(CodeRefused)
	case ldap.IsErrorAnyOf(err, ldap.ErrorNetwork), c.l.IsClosing():
		return nil, problem(CodeConnect)
	default:
		return nil, problem(CodeAnswer)
	}
	if len(res.Entries) > limit {
		return nil, problem(CodeTooMuch)
	}
	return res.Entries, nil
}

// splitServer reads "host:port".
func splitServer(s string) (string, uint16, error) {
	host, p, err := net.SplitHostPort(s)
	port, perr := strconv.ParseUint(p, 10, 16)
	if err != nil || perr != nil || port == 0 || !validHost(host) {
		return "", 0, invalid("the server address")
	}
	return host, uint16(port), nil
}
