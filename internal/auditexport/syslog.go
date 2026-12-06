package auditexport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// Syslog transports.
const (
	TransportTLS = "tls"
	TransportUDP = "udp"
)

// Syslog timeouts.
const (
	dialTimeout  = 10 * time.Second
	writeTimeout = 30 * time.Second
)

// facilityAuthpriv is the RFC 5424 facility of every message.
const facilityAuthpriv = 10

// SyslogConfig configures a SyslogSink.
type SyslogConfig struct {
	// Address is the receiver's host:port.
	Address string
	// Transport is TransportTLS (RFC 5425 framing) or TransportUDP
	// (RFC 5426, one datagram per event).
	Transport string
	// RootCAs verify the receiver over TLS; nil uses the system roots.
	RootCAs *x509.CertPool
	// ServerName is the name the receiver's certificate must hold; empty
	// means the address's host.
	ServerName string
	// Hostname is the HOSTNAME field; empty uses the machine's name.
	Hostname string
}

// SyslogSink sends RFC 5424 messages to one receiver. The TLS connection
// is kept open and dialled again after any error.
type SyslogSink struct {
	cfg      SyslogConfig
	tls      *tls.Config
	hostname string

	mu   sync.Mutex
	conn net.Conn
}

// NewSyslogSink validates cfg and returns the sink. It does not dial.
func NewSyslogSink(cfg SyslogConfig) (*SyslogSink, error) {
	host, _, err := net.SplitHostPort(cfg.Address)
	if err != nil || host == "" {
		return nil, fmt.Errorf("invalid syslog address %q: want host:port", cfg.Address)
	}
	s := &SyslogSink{cfg: cfg, hostname: syslogHostname(cfg.Hostname)}
	switch cfg.Transport {
	case TransportTLS:
		name := cfg.ServerName
		if name == "" {
			name = host
		}
		// The app's own TLS conventions: TLS 1.2 or later, Go's default
		// suites, verified chain and name, never legacy (rule 5).
		s.tls = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs, ServerName: name}
	case TransportUDP:
		if cfg.RootCAs != nil || cfg.ServerName != "" {
			return nil, errors.New("syslog CA file and server name need the tls transport")
		}
	default:
		return nil, fmt.Errorf("invalid syslog transport %q: want tls or udp", cfg.Transport)
	}
	return s, nil
}

// syslogHostname returns name, or the machine's name, as an RFC 5424
// HOSTNAME: 1 to 255 printable US-ASCII characters, else "-".
func syslogHostname(name string) string {
	if name == "" {
		name, _ = os.Hostname()
	}
	if name == "" || len(name) > 255 {
		return "-"
	}
	for i := range len(name) {
		if name[i] < 33 || name[i] > 126 {
			return "-"
		}
	}
	return name
}

// Kind implements Sink.
func (*SyslogSink) Kind() string { return "syslog" }

// Destination implements Sink.
func (s *SyslogSink) Destination() string { return s.cfg.Transport + "://" + s.cfg.Address }

// Close implements Sink.
func (s *SyslogSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.drop()
}

func (s *SyslogSink) drop() error {
	if s.conn == nil {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	return err
}

// Write implements Sink.
func (s *SyslogSink) Write(ctx context.Context, recs []audit.Record) error {
	msgs := make([][]byte, 0, len(recs))
	for _, r := range recs {
		m, err := s.message(r)
		if err != nil {
			return err
		}
		msgs = append(msgs, m)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil && s.cfg.Transport == TransportTLS && peerClosed(s.conn) {
		_ = s.drop()
	}
	if s.conn == nil {
		if err := s.dial(ctx); err != nil {
			return err
		}
	}
	deadline := time.Now().Add(writeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := s.conn.SetWriteDeadline(deadline); err != nil {
		_ = s.drop()
		return fmt.Errorf("syslog: %w", err)
	}
	if s.cfg.Transport == TransportUDP {
		for _, m := range msgs {
			if _, err := s.conn.Write(m); err != nil {
				_ = s.drop()
				return fmt.Errorf("syslog: sending: %w", err)
			}
		}
		return nil
	}
	// RFC 5425 octet counting: "MSG-LEN SP SYSLOG-MSG".
	var b bytes.Buffer
	for _, m := range msgs {
		b.WriteString(strconv.Itoa(len(m)))
		b.WriteByte(' ')
		b.Write(m)
	}
	if _, err := s.conn.Write(b.Bytes()); err != nil {
		_ = s.drop()
		return fmt.Errorf("syslog: sending: %w", err)
	}
	return nil
}

func (s *SyslogSink) dial(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	nd := &net.Dialer{}
	if s.cfg.Transport == TransportUDP {
		c, err := nd.DialContext(ctx, "udp", s.cfg.Address)
		if err != nil {
			return fmt.Errorf("syslog: dialling %s: %w", s.cfg.Address, err)
		}
		s.conn = c
		return nil
	}
	d := &tls.Dialer{NetDialer: nd, Config: s.tls}
	c, err := d.DialContext(ctx, "tcp", s.cfg.Address)
	if err != nil {
		return fmt.Errorf("syslog: connecting to %s: %w", s.cfg.Address, err)
	}
	s.conn = c
	return nil
}

// peerClosed reports whether the receiver closed or broke the connection.
// Receivers send nothing, so any read result other than a timeout means
// the connection is gone; checking before a batch narrows the window in
// which a batch is written into a dead connection.
func peerClosed(c net.Conn) bool {
	if err := c.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
		return true
	}
	var one [1]byte
	_, err := c.Read(one[:])
	_ = c.SetReadDeadline(time.Time{})
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return false
	}
	return true
}

// message formats r as RFC 5424: <PRI>1 TIMESTAMP HOSTNAME APP-NAME
// PROCID MSGID STRUCTURED-DATA MSG, with the exported JSON line as MSG.
func (s *SyslogSink) message(r audit.Record) ([]byte, error) {
	line, err := r.JSONLine()
	if err != nil {
		return nil, err
	}
	line = bytes.TrimSuffix(line, []byte("\n"))
	severity := 5 // notice
	if r.Result == "success" {
		severity = 6 // informational
	}
	ts := "-"
	if t, err := time.Parse(time.RFC3339Nano, r.TS); err == nil {
		// RFC 5424 allows at most six fractional digits.
		ts = t.UTC().Format("2006-01-02T15:04:05.000000Z")
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "<%d>1 %s %s lumarack - audit - ", facilityAuthpriv*8+severity, ts, s.hostname)
	b.Write(line)
	return b.Bytes(), nil
}
