package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/auditexport"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/metrics"
	"github.com/lumarack/lumarack/internal/vmedia"
)

// minMetricsToken is the shortest bearer token metrics.token_file may
// hold.
const minMetricsToken = 32

// checkOps validates the metrics and audit export settings (T7.1). Files
// are read later, in loadOps.
func (c *config) checkOps() error {
	if c.metricsListen == "" {
		if c.metricsTokenFile != "" {
			return errors.New("metrics.token_file needs metrics.listen")
		}
	} else {
		host, port, err := net.SplitHostPort(c.metricsListen)
		if err != nil {
			return fmt.Errorf("invalid metrics.listen %q: %w", c.metricsListen, err)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid metrics.listen %q: want a port from 1 to 65535", c.metricsListen)
		}
		if c.metricsListen == c.listen {
			return errors.New("metrics.listen must differ from listen: metrics have their own listener")
		}
		if c.metricsTokenFile == "" && !loopbackLiteral(host) {
			return fmt.Errorf("metrics.listen %q is not a loopback address: set metrics.token_file, "+
				"or listen on 127.0.0.1", c.metricsListen)
		}
	}
	switch c.syslogTransport {
	case auditexport.TransportTLS, auditexport.TransportUDP:
	default:
		return fmt.Errorf("invalid audit_export.syslog.transport %q: want tls or udp", c.syslogTransport)
	}
	if c.syslogAddress == "" {
		if c.syslogCAFile != "" || c.syslogServerName != "" || c.syslogTransport != auditexport.TransportTLS {
			return errors.New("audit_export.syslog settings need audit_export.syslog.address")
		}
		c.syslogTransport = "" // syslog is off
		return nil
	}
	host, port, err := net.SplitHostPort(c.syslogAddress)
	if n, perr := strconv.Atoi(port); err != nil || host == "" || perr != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid audit_export.syslog.address %q: want host:port", c.syslogAddress)
	}
	if c.syslogTransport == auditexport.TransportUDP && (c.syslogCAFile != "" || c.syslogServerName != "") {
		return errors.New("audit_export.syslog.ca_file and server_name need the tls transport")
	}
	return nil
}

// loopbackLiteral reports whether host is a loopback IP literal or
// "localhost". An empty host listens on every interface.
func loopbackLiteral(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// opsDetails is the operations settings as recorded in the
// server.ops_config event: paths and addresses, never the token
// (T7.1 Decision 10).
func (c config) opsDetails() map[string]any {
	return map[string]any{
		"metrics":             c.metricsListen != "",
		"metrics_listen":      c.metricsListen,
		"metrics_token":       c.metricsTokenFile != "",
		"audit_export_file":   c.auditFile,
		"audit_export_syslog": c.syslogAddress,
		"syslog_transport":    c.syslogTransport,
		"syslog_ca_file":      c.syslogCAFile,
		"syslog_server_name":  c.syslogServerName,
	}
}

// loadMetricsToken reads the bearer token: a private file (T9) holding
// at least minMetricsToken printable characters.
func loadMetricsToken(path string) ([]byte, error) {
	data, err := readFile(path, maxKeyFileBytes, true)
	if err != nil {
		return nil, fmt.Errorf("metrics.token_file: %w", err)
	}
	tok := []byte(strings.TrimSpace(string(data)))
	clear(data)
	if len(tok) < minMetricsToken {
		return nil, fmt.Errorf("metrics.token_file must hold at least %d characters, such as the output of: "+
			"openssl rand -hex 32", minMetricsToken)
	}
	for _, ch := range tok {
		if ch < 33 || ch > 126 {
			return nil, errors.New("metrics.token_file must hold printable ASCII characters only")
		}
	}
	return tok, nil
}

// exportSinks builds the configured audit export sinks.
func exportSinks(cfg config, stdout io.Writer) ([]auditexport.Sink, error) {
	var sinks []auditexport.Sink
	switch cfg.auditFile {
	case "":
	case "-":
		sinks = append(sinks, auditexport.NewStreamSink(stdout))
	default:
		sinks = append(sinks, auditexport.NewFileSink(cfg.auditFile))
	}
	if cfg.syslogAddress != "" {
		var roots *x509.CertPool
		if cfg.syslogCAFile != "" {
			pem, err := readFile(cfg.syslogCAFile, maxPEMBytes, false)
			if err != nil {
				return nil, fmt.Errorf("audit_export.syslog.ca_file: %w", err)
			}
			roots = x509.NewCertPool()
			if !roots.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("audit_export.syslog.ca_file %s holds no PEM certificate", cfg.syslogCAFile)
			}
		}
		s, err := auditexport.NewSyslogSink(auditexport.SyslogConfig{Address: cfg.syslogAddress,
			Transport: cfg.syslogTransport, RootCAs: roots, ServerName: cfg.syslogServerName})
		if err != nil {
			return nil, err
		}
		sinks = append(sinks, s)
	}
	return sinks, nil
}

// startExport starts the audit exporter and returns it with the function
// that stops it after its final pass; a nil exporter when none is
// configured.
func startExport(ctx context.Context, cfg config, log *audit.Log, logger *slog.Logger, stdout io.Writer,
) (*auditexport.Exporter, func(), error) {
	sinks, err := exportSinks(cfg, stdout)
	if err != nil || len(sinks) == 0 {
		return nil, func() {}, err
	}
	if cfg.syslogTransport == auditexport.TransportUDP && cfg.syslogAddress != "" {
		logger.Warn("audit export over UDP syslog is plaintext and can lose events; prefer tls or the file sink")
	}
	e := auditexport.New(log, logger, sinks...)
	ectx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.Run(ectx)
	}()
	return e, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(auditexport.FinalPassTimeout + 5*time.Second):
			logger.Error("audit export did not stop in time")
		}
	}, nil
}

// opsMetrics is what the metrics families read.
type opsMetrics struct {
	vault    api.Vault
	log      *audit.Log
	export   *auditexport.Exporter
	requests *api.RequestCounts
	started  time.Time
	// vmedia is the virtual media service; nil when it is off.
	vmedia *vmedia.Service
}

func gauge(v float64) []metrics.Sample { return []metrics.Sample{{Value: v}} }

// families are the exposed metrics (T7.1 Decision 6). Labels take only
// the fixed values "file", "stdout", "syslog", "app" and "bmc", and the
// fixed virtual media refusal reasons (T9.9a).
func (m opsMetrics) families() []metrics.Family {
	perSink := func(f func(s auditexport.Stats, head int64) (float64, bool)) func(context.Context) []metrics.Sample {
		return func(ctx context.Context) []metrics.Sample {
			if m.export == nil || m.log == nil {
				return nil
			}
			var head int64
			if h, err := m.log.Head(ctx); err == nil {
				head = h.Seq
			}
			var out []metrics.Sample
			for _, s := range m.export.Stats() {
				if v, ok := f(s, head); ok {
					out = append(out, metrics.Sample{Labels: []metrics.Label{{Name: "sink", Value: s.Kind}}, Value: v})
				}
			}
			return out
		}
	}
	fams := []metrics.Family{
		{Name: "lumarack_up", Help: "1 while the server runs.", Type: metrics.Gauge,
			Samples: func(context.Context) []metrics.Sample { return gauge(1) }},
		{Name: "lumarack_vault_sealed", Help: "1 while the vault is sealed or uninitialized, 0 while unsealed.",
			Type: metrics.Gauge, Samples: func(ctx context.Context) []metrics.Sample {
				st, err := m.vault.Status(ctx)
				if err != nil {
					return nil
				}
				if st.State == vault.StateUnsealed {
					return gauge(0)
				}
				return gauge(1)
			}},
		{Name: "lumarack_audit_head_seq", Help: "Sequence number of the newest audit event.", Type: metrics.Gauge,
			Samples: func(ctx context.Context) []metrics.Sample {
				if m.log == nil {
					return nil
				}
				h, err := m.log.Head(ctx)
				if err != nil {
					return nil
				}
				return gauge(float64(h.Seq))
			}},
		{Name: "lumarack_audit_export_seq", Help: "Sequence number of the newest audit event exported, by sink.",
			Type: metrics.Gauge, Samples: perSink(func(s auditexport.Stats, _ int64) (float64, bool) {
				return float64(s.Seq), true
			})},
		{Name: "lumarack_audit_export_lag_events", Help: "Audit events not yet exported, by sink.",
			Type: metrics.Gauge, Samples: perSink(func(s auditexport.Stats, head int64) (float64, bool) {
				return float64(max(head-s.Seq, 0)), true
			})},
		{Name: "lumarack_audit_export_errors_total", Help: "Failed audit export attempts, by sink.",
			Type: metrics.Counter, Samples: perSink(func(s auditexport.Stats, _ int64) (float64, bool) {
				return float64(s.Errors), true
			})},
		{Name: "lumarack_audit_export_last_success_timestamp_seconds",
			Help: "Unix time of the last successful audit export, by sink.",
			Type: metrics.Gauge, Samples: perSink(func(s auditexport.Stats, _ int64) (float64, bool) {
				return float64(s.LastSuccess.Unix()), !s.LastSuccess.IsZero()
			})},
		{Name: "lumarack_http_requests_total", Help: "HTTP requests answered, by side: app or bmc (proxy).",
			Type: metrics.Counter, Samples: func(context.Context) []metrics.Sample {
				return []metrics.Sample{
					{Labels: []metrics.Label{{Name: "side", Value: "app"}}, Value: float64(m.requests.App())},
					{Labels: []metrics.Label{{Name: "side", Value: "bmc"}}, Value: float64(m.requests.BMC())},
				}
			}},
		{Name: "lumarack_process_start_time_seconds", Help: "Unix time the server started.", Type: metrics.Gauge,
			Samples: func(context.Context) []metrics.Sample { return gauge(float64(m.started.Unix())) }},
		{Name: "go_goroutines", Help: "Number of goroutines.", Type: metrics.Gauge,
			Samples: func(context.Context) []metrics.Sample { return gauge(float64(runtime.NumGoroutine())) }},
		{Name: "go_memstats_heap_alloc_bytes", Help: "Bytes of allocated heap objects.", Type: metrics.Gauge,
			Samples: func(context.Context) []metrics.Sample {
				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				return gauge(float64(ms.HeapAlloc))
			}},
	}
	if m.vmedia != nil {
		fams = append(fams, metrics.Family{Name: "lumarack_vmedia_refused_total",
			Help: "Virtual media requests refused, by reason.", Type: metrics.Counter,
			Samples: func(context.Context) []metrics.Sample {
				counts := m.vmedia.Refused()
				out := make([]metrics.Sample, 0, len(vmedia.Reasons))
				for _, r := range vmedia.Reasons {
					out = append(out, metrics.Sample{Labels: []metrics.Label{{Name: "reason", Value: r}},
						Value: float64(counts[r])})
				}
				return out
			}})
	}
	return fams
}

// startMetrics starts the metrics listener and returns the function that
// stops it; a no-op when metrics are off.
func startMetrics(ctx context.Context, cfg config, m opsMetrics, logger *slog.Logger) (func(), error) {
	if cfg.metricsListen == "" {
		return func() {}, nil
	}
	var token []byte
	if cfg.metricsTokenFile != "" {
		var err error
		if token, err = loadMetricsToken(cfg.metricsTokenFile); err != nil {
			return nil, err
		}
	}
	srv := metrics.NewServer(cfg.metricsListen, metrics.Handler(metrics.HandlerConfig{Families: m.families(), Token: token}))
	srv.ErrorLog = slog.NewLogLogger(logger.Handler(), slog.LevelWarn)
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", cfg.metricsListen)
	if err != nil {
		return nil, fmt.Errorf("metrics: listening on %s: %w", cfg.metricsListen, err)
	}
	// Without a token, the address actually bound must be loopback: a name
	// such as "localhost" could resolve to a network address.
	if tcp, ok := ln.Addr().(*net.TCPAddr); len(token) == 0 && (!ok || !tcp.IP.IsLoopback()) {
		_ = ln.Close()
		return nil, fmt.Errorf("metrics.listen %q bound %s, which is not loopback: set metrics.token_file",
			cfg.metricsListen, ln.Addr())
	}
	logger.Info("metrics on", "listen", ln.Addr().String(), "token", len(token) > 0)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("metrics listener failed", "err", err)
		}
	}()
	return func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}, nil
}

// recordOpsConfig writes a server.ops_config event when the operations
// settings differ from the last recorded ones.
func recordOpsConfig(ctx context.Context, cfg config, log *audit.Log, logger *slog.Logger) error {
	details := cfg.opsDetails()
	if cfg.syslogCAFile != "" {
		// The CA decides which receiver is trusted; replacing the file in
		// place must show up as a change too. Certificates are public.
		pem, err := readFile(cfg.syslogCAFile, maxPEMBytes, false)
		if err != nil {
			return fmt.Errorf("audit_export.syslog.ca_file: %w", err)
		}
		sum := sha256.Sum256(pem)
		details["syslog_ca_sha256"] = hex.EncodeToString(sum[:])
	}
	if err := cfg.vmDetails(details); err != nil {
		return err
	}
	cfg.oidcDetails(details)
	changed, err := log.RecordSettings(ctx, "ops_config", "server.ops_config", details)
	if err != nil {
		return fmt.Errorf("recording operations settings: %w", err)
	}
	if changed {
		logger.Info("operations settings changed; audited as server.ops_config")
	}
	return nil
}
