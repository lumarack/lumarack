package tlslegacy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/lumarack/lumarack/internal/core/inventory"
)

// Bounds on a discovery probe (T5.3 Decision 3).
const (
	// MaxProbeRead bounds what ProbeTLS reads after its request.
	MaxProbeRead = 96 << 10
	// MaxProbeRequest bounds the request ProbeTLS writes.
	MaxProbeRequest = 1 << 10
)

// ErrProbeRequest refuses a missing or oversized probe request.
var ErrProbeRequest = errors.New("the probe request is missing or too large")

// ProbeConfig configures one ProbeTLS call. Zero timeouts take the
// defaults given.
type ProbeConfig struct {
	// Dialer opens the TCP connections; it is the caller's, so the
	// caller can rate-limit dials.
	Dialer NetDialer
	// Addr is the device: an address literal, never a name.
	Addr netip.AddrPort
	// Request is written once, as it is, after the handshake. It is
	// the caller's fixed probe (T31): ProbeTLS adds nothing to it.
	Request []byte
	// Profile, if set, is tried alone, with no fallback: the profile
	// an earlier probe of the same device needed.
	Profile Profile
	// DialTimeout bounds each dial (default 1.5 s), HandshakeTimeout
	// each handshake (4 s) and ReadTimeout the write and read after it
	// (6 s).
	DialTimeout, HandshakeTimeout, ReadTimeout time.Duration
	// MaxRead bounds the bytes read (default and ceiling MaxProbeRead).
	MaxRead int
}

// ProbeResult is what one probe saw. Response holds at most MaxRead raw
// bytes of the device's answer, hostile input to be parsed with bounds.
// The certificate fields are for display only: they are never a pin.
type ProbeResult struct {
	Response    []byte
	Fingerprint string
	KeyType     string
	Version     string
	Profile     Profile
}

// ProbeTLS is discovery's unpinned look at a device (T5.3 Decision 2):
// it dials Addr, handshakes Modern first and Legacy only when Modern
// failed before a certificate, accepts any certificate, writes Request
// once and reads the answer. It knows no workspace, host or endpoint,
// touches no pin, writes no audit event and has no header or cookie
// API, so nothing but the caller's fixed bytes reaches the device and no
// probe can ever make a device trusted (T31, T44). Only
// internal/bmc/discovery may call it (TestUnattendedCallers).
//
// ErrDeniedAddress refuses an address inventory.DeniedAddr refuses;
// ErrUnreachable means the dial failed (the port is closed or silent);
// ErrHandshake or ErrTimeout mean the port answered but not with TLS.
// A failed read after the handshake returns what was read, if anything.
func ProbeTLS(ctx context.Context, cfg ProbeConfig) (ProbeResult, error) {
	ip := cfg.Addr.Addr()
	if !cfg.Addr.IsValid() || ip.Zone() != "" || inventory.DeniedAddr(ip) {
		return ProbeResult{}, ErrDeniedAddress
	}
	if len(cfg.Request) == 0 || len(cfg.Request) > MaxProbeRequest {
		return ProbeResult{}, ErrProbeRequest
	}
	if cfg.Profile != "" && !cfg.Profile.Valid() {
		return ProbeResult{}, ErrProfile
	}
	profiles := []Profile{Modern, Legacy}
	if cfg.Profile != "" {
		profiles = []Profile{cfg.Profile}
	}
	var err error
	for _, p := range profiles {
		var res ProbeResult
		var fallBack bool
		res, fallBack, err = probeOnce(ctx, cfg, p)
		if err == nil || !fallBack {
			return res, err
		}
	}
	return ProbeResult{}, err
}

// probeOnce runs one dial and handshake with p. fallBack reports a Modern
// handshake that failed before any certificate arrived.
func probeOnce(ctx context.Context, cfg ProbeConfig, p Profile) (res ProbeResult, fallBack bool, err error) {
	dctx, cancel := context.WithTimeout(ctx, orDefault(cfg.DialTimeout, 1500*time.Millisecond))
	nc, err := cfg.Dialer.DialContext(dctx, "tcp", cfg.Addr.String())
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return res, false, ctx.Err()
		}
		return res, false, ErrUnreachable
	}
	// Closing on cancellation ends any blocked handshake or read at once.
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() })
	defer stop()
	defer func() { _ = nc.Close() }()

	var leaf *tlsCertInfo
	verify := func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 || len(cs.PeerCertificates[0].Raw) > MaxCertBytes {
			return ErrCertificate
		}
		c := cs.PeerCertificates[0]
		leaf = &tlsCertInfo{fingerprint: Fingerprint(c), keyType: keyType(c)}
		return nil
	}
	tc := tls.Client(nc, clientConfig(p, "", verify))
	err = nc.SetDeadline(time.Now().Add(orDefault(cfg.HandshakeTimeout, 4*time.Second)))
	if err == nil {
		err = tc.HandshakeContext(ctx)
	}
	if err != nil || leaf == nil {
		var ne net.Error
		switch {
		case ctx.Err() != nil:
			return res, false, ctx.Err()
		case errors.As(err, &ne) && ne.Timeout():
			return res, false, ErrTimeout
		}
		return res, p == Modern && leaf == nil, ErrHandshake
	}
	cs := tc.ConnectionState()
	res = ProbeResult{Fingerprint: leaf.fingerprint, KeyType: leaf.keyType,
		Version: State{Version: cs.Version}.VersionName(), Profile: p}
	if err := nc.SetDeadline(time.Now().Add(orDefault(cfg.ReadTimeout, 6*time.Second))); err != nil {
		return res, false, ErrUnreachable
	}
	if _, err := tc.Write(cfg.Request); err != nil {
		return res, false, ErrUnreachable
	}
	limit := cfg.MaxRead
	if limit <= 0 || limit > MaxProbeRead {
		limit = MaxProbeRead
	}
	// A timeout or reset keeps what arrived before it.
	res.Response, _ = io.ReadAll(io.LimitReader(tc, int64(limit)))
	return res, false, nil
}

type tlsCertInfo struct{ fingerprint, keyType string }

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}
