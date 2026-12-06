// Command lumarack runs the Lumarack web server.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/lumarack/lumarack/internal/api"
	bmcdiscovery "github.com/lumarack/lumarack/internal/bmc/discovery"
	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/proxy"
	bmcredfish "github.com/lumarack/lumarack/internal/bmc/redfish"
	bmcsession "github.com/lumarack/lumarack/internal/bmc/session"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/discovery"
	"github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/web"
)

func newLogger(format string, w io.Writer) *slog.Logger {
	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, nil))
	}
	return slog.New(slog.NewTextHandler(w, nil))
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(appVersion())
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		code := healthcheckCommand(ctx, os.Args[2:], os.LookupEnv, os.Stderr)
		stop()
		os.Exit(code)
	}
	if len(os.Args) > 1 && os.Args[1] == "audit" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		code := auditCommand(ctx, os.Args[2:], os.Stdout, os.Stderr)
		stop()
		os.Exit(code)
	}
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		// Secrets pass through memory; keep them out of core dumps.
		if err := disableCoreDumps(); err != nil {
			fmt.Fprintln(os.Stderr, "warning: could not disable core dumps:", err)
		}
		// Ctrl+C at a prompt ends the command at once, restoring the
		// terminal first (ttyConsole.ReadSecret).
		os.Exit(adminCommand(context.Background(), os.Args[2:],
			adminIO{console: ttyConsole{in: os.Stdin, prompt: os.Stderr}, stdout: os.Stdout, stderr: os.Stderr,
				stdoutTTY: term.IsTerminal(int(os.Stdout.Fd())), getenv: os.LookupEnv})) // #nosec G115 -- a file descriptor fits in int
	}
	cfg, err := parseConfig(os.Args[1:], os.LookupEnv, os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	logger := newLogger(cfg.logFormat, os.Stderr)
	if err := disableCoreDumps(); err != nil {
		logger.Warn("could not disable core dumps; a crash may write secrets to disk", "err", err)
	}
	if runtime.GOOS == "windows" {
		logger.Warn("Windows Error Reporting may write full crash dumps, which can hold the vault key; " +
			"do not configure LocalDumps for it (see docs/CONFIGURATION.md)")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg, logger, os.Stderr); err != nil {
		logger.Error("server failed", "err", err)
		stop()
		os.Exit(1)
	}
}

// dbFileName is the database file inside --data-dir.
const dbFileName = "lumarack.db"

// run starts the server. console is the raw stderr, where the setup token
// is printed outside the structured log.
func run(ctx context.Context, cfg config, logger *slog.Logger, console io.Writer) error {
	logger.Info("starting lumarack", "listen", cfg.listen, "data_dir", cfg.dataDir, "tls", cfg.tlsEnabled(),
		"trusted_proxies", len(cfg.trustedProxies))
	for _, src := range cfg.sources {
		logger.Info("setting", "key", src.key, "source", src.source, "value", src.value)
	}
	if !cfg.exposable() && !loopbackListen(ctx, cfg.listen) {
		return errNeedsTLS
	}
	if wide := wideProxies(cfg.trustedProxies); len(wide) > 0 {
		logger.Warn("trusted_proxies covers a very large address range; clients in it can set their own address and scheme",
			"entries", strings.Join(wide, ","))
	}
	var cert, bmcCert *tls.Certificate
	if cfg.tlsEnabled() {
		var err error
		if cert, err = loadCertificate(cfg.tlsCertFile, cfg.tlsKeyFile); err != nil {
			return err
		}
		if cfg.bmcCertFile != "" {
			if bmcCert, err = loadNamedCertificate("bmc.tls", cfg.bmcCertFile, cfg.bmcKeyFile); err != nil {
				return err
			}
		}
		if err := checkBMCCertificate(cfg, cert, bmcCert); err != nil {
			return err
		}
	}

	db, pm, err := openStoreReport(ctx, cfg.dataDir, "startup")
	if err != nil {
		return err
	}
	logPreMigration(pm, logger)
	defer func() {
		if err := db.Close(); err != nil {
			logger.Error("closing database", "err", err)
		}
	}()

	warnWidePermissions(cfg.dataDir, logger)

	auditLog := audit.New(db.DB)
	if err := recordOpsConfig(ctx, cfg, auditLog, logger); err != nil {
		return err
	}
	// Deferred right after the database, so it runs last before the
	// database closes: the final head and every service's last events
	// are written first, then exported in the final pass (T7.1c).
	exporter, stopExport, err := startExport(ctx, cfg, auditLog, logger, os.Stdout)
	if err != nil {
		return err
	}
	defer stopExport()
	userKey, err := auditLog.UsernameKey(ctx)
	if err != nil {
		return err
	}
	vlt := vault.New(db.DB)
	users := auth.New(db.DB, vlt.SetupWithPassphrase, auditLog)
	if err := prepareSetup(ctx, users, cfg, logger, console); err != nil {
		return err
	}
	if cfg.vaultKeyFile != "" {
		if err := unsealWithKeyFile(ctx, vlt, auditLog, cfg.vaultKeyFile, logger); err != nil {
			return err
		}
	}
	go purgeSessions(ctx, users, logger)
	heads := &headPublisher{log: auditLog, logger: logger}
	headCtx, stopHeads := context.WithCancel(ctx)
	headsDone := make(chan struct{})
	go func() {
		defer close(headsDone)
		publishAuditHead(headCtx, heads, auditHeadInterval)
	}()
	// Publish the final head on shutdown, before the database closes, so
	// the newest events are covered by an anchor too (T17).
	defer func() {
		stopHeads()
		<-headsDone
		final, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		heads.publish(final)
	}()

	authz := rbac.New(db.DB, auditLog)
	// A moved endpoint's event names the SSH and TLS pins it loses (T18).
	inv := inventory.New(db.DB, auditLog, authz, inventory.WithPinReaders(sshx.EndpointPinsTx, tlslegacy.EndpointPinsTx))
	creds := credential.New(db.DB, auditLog, vlt, authz)
	ssh := sshx.New(sshx.Config{DB: db.DB, Audit: auditLog, Authz: authz, Inventory: inv, Credentials: creds,
		Vault: vlt})
	pins := tlslegacy.NewPinService(tlslegacy.PinConfig{DB: db.DB, Audit: auditLog, Authz: authz, Inventory: inv,
		Credentials: creds, Vault: vlt})
	collector, stopCollector, err := startCollector(ctx, cfg.redfishInterval, pins, inv, creds, vlt, auditLog, logger)
	if err != nil {
		return err
	}
	// Deferred after the audit head, so it runs first: the collector's
	// last events are written, and its polls have ended, before the final
	// head and before the database closes.
	defer stopCollector()
	// Deferred after the collector, so it runs first: power actions in
	// flight finish and are audited before the collector stops and the
	// database closes (T18).
	redfish := rf.NewService(collector, authz)
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rf.CloseTimeout)
		defer cancel()
		if err := redfish.Close(cctx); err != nil {
			logger.Error("stopping Redfish power actions", "err", err)
		}
	}()
	disc, err := startDiscovery(ctx, db.DB, auditLog, authz, inv, logger)
	if err != nil {
		return err
	}
	// Deferred after the audit head, so it runs first: scans in flight are
	// cancelled and their final rows and events written before the
	// database closes (T18).
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discovery.CloseTimeout)
		defer cancel()
		if err := disc.Close(cctx); err != nil {
			logger.Error("stopping discovery scans", "err", err)
		}
	}()
	logger.Info("answering for hosts", "allowed_hosts", strings.Join(cfg.allowedHosts, ","))
	var bmc api.BMCProxy // nil interface: the proxy is off
	if cfg.bmcDomain != "" {
		scheme := "https"
		if !cfg.exposable() {
			scheme = "http" // a .localhost domain on a loopback listener
		}
		bmc = proxy.New(proxy.Config{Domain: cfg.bmcDomain, Port: cfg.bmcPort, Scheme: scheme, Pins: pins,
			// The session pool shares driver logins (T4.3); no driver is
			// registered before T4.4, so every endpoint is served directly.
			Upstreams: bmcsession.New(bmcsession.Config{Pins: pins, Settings: inv, Credentials: creds,
				Audit: auditLog, Drivers: drivers.Registry{}, Direct: proxy.Direct(pins), Logger: logger}),
			Audit: auditLog, Logger: logger, ClientIP: api.ClientAddr})
		logger.Info("BMC proxy on", "hosts", "<endpoint-id>."+cfg.bmcDomain, "port", cfg.bmcPort)
	}
	orgs := org.New(db.DB, auditLog, authz)
	requests := &api.RequestCounts{}
	stopMetrics, err := startMetrics(ctx, cfg, opsMetrics{vault: api.VaultService(vlt), log: auditLog, export: exporter,
		requests: requests, started: time.Now()}, logger)
	if err != nil {
		return err
	}
	defer stopMetrics()
	return api.NewServer(api.Config{
		Addr:           cfg.listen,
		TLSCertificate: cert,
		TrustedProxies: cfg.trustedProxies,
		AllowedHosts:   cfg.allowedHosts,
		Logger:         logger,
		UI:             web.UI(),
		Auth:           users,
		Vault:          api.VaultService(vlt),
		RBAC:           authz,
		Org:            orgs,
		Inventory:      inv,
		Credentials:    creds,
		HostKeys:       ssh,
		TLSPins:        pins,
		Redfish:        redfish,
		Discovery:      disc,
		ImportExport:   importexport.New(importexport.Config{Org: orgs, Inventory: inv, Audit: auditLog, Authz: authz}),
		Backups: importexport.NewBackups(importexport.BackupConfig{Store: storeSnapshots{db}, Audit: auditLog, Authz: authz,
			Vault: vlt, AppVersion: appVersion()}),
		Terminals:      ssh,
		Files:          ssh,
		BMC:            bmc,
		BMCCertificate: bmcCert,
		Users:          users,
		Members:        authz,
		Audit:          auditLog,
		UsernameKey:    userKey,
		Requests:       requests,
	}).Run(ctx)
}

// startDiscovery builds the discovery service (T5.3b) over the real
// prober, and marks runs a previous process left running as interrupted.
func startDiscovery(ctx context.Context, db *sql.DB, log *audit.Log, authz *rbac.Service, inv *inventory.Service,
	logger *slog.Logger) (*discovery.Service, error) {
	d := discovery.New(discovery.Config{DB: db, Audit: log, Authz: authz, Inventory: inv,
		Prober: bmcdiscovery.New(bmcdiscovery.Config{Dialer: &net.Dialer{}}), Own: ownPrefixes, Logger: logger})
	n, err := d.MarkInterrupted(ctx)
	if err != nil {
		_ = d.Close(ctx)
		return nil, err
	}
	if n > 0 {
		logger.Info("discovery runs interrupted by the last shutdown", "runs", n)
	}
	return d, nil
}

// ownPrefixes returns the server's interface addresses with their prefix
// lengths, so a scan skips them and the broadcast addresses of their
// subnets (T5.3 Decision 3).
func ownPrefixes() ([]netip.Prefix, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("listing interface addresses: %w", err)
	}
	var out []netip.Prefix
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		ones, _ := n.Mask.Size()
		if ok {
			ip = ip.Unmap()
			if ip.Is4() && ones > 32 {
				ones -= 96
			}
			out = append(out, netip.PrefixFrom(ip, ones))
		}
	}
	return out, nil
}

// startCollector starts the Redfish collector (T5.1) and returns it, for
// the API to read its cache, with the function that stops it and waits for
// its polls. It polls only while the vault is unsealed, so a later unseal
// needs no wiring here. With an interval of 0 it is returned unstarted, its
// cache empty.
func startCollector(ctx context.Context, interval time.Duration, pins *tlslegacy.PinService, inv *inventory.Service,
	creds *credential.Service, vlt *vault.Service, auditLog *audit.Log, logger *slog.Logger,
) (*rf.Collector, func(), error) {
	reader := bmcredfish.New(pins, inv, creds)
	c, err := rf.New(rf.Config{Interval: interval, Reader: reader, Pins: reader, Endpoints: inv, Profiles: creds,
		Vault: vlt, Audit: auditLog, Logger: logger})
	if err != nil {
		return nil, nil, err
	}
	if interval == 0 {
		logger.Info("Redfish collector off", "redfish_interval", "0")
		return c, func() {}, nil
	}
	logger.Info("Redfish collector on", "redfish_interval", interval.String())
	cctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(cctx)
	}()
	return c, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(collectorStopTimeout):
			// Polls end within 45 s and audit writes within 5 s; past
			// that, shutdown goes on rather than hang.
			logger.Error("Redfish collector did not stop in time", "timeout", collectorStopTimeout.String())
		}
	}, nil
}

// collectorStopTimeout bounds the wait for the collector at shutdown.
const collectorStopTimeout = time.Minute

// sessionPurgeInterval is how often expired sessions are deleted.
const sessionPurgeInterval = 15 * time.Minute

// purgeSessions deletes expired sessions until ctx is cancelled.
func purgeSessions(ctx context.Context, users *auth.Service, logger *slog.Logger) {
	ticker := time.NewTicker(sessionPurgeInterval)
	defer ticker.Stop()
	for {
		if err := users.PurgeExpired(ctx); err != nil && ctx.Err() == nil {
			logger.Warn("purging expired sessions", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// warnWidePermissions warns when the data directory or the database can be
// read by other local users. They hold the wrapped vault key and password
// hashes. On Windows the directory's ACL applies
// instead and must be restricted by the operator.
func warnWidePermissions(dataDir string, logger *slog.Logger) {
	for _, w := range widePermissions(dataDir) {
		logger.Warn("data is accessible to other users; restrict it to the server's user (chmod go-rwx)",
			"path", w.path, "mode", fmt.Sprintf("%04o", w.perm))
	}
}

// widePath is a data path that other local users can access.
type widePath struct {
	path string
	perm os.FileMode
}

// widePermissions returns the data directory, the database, the backup
// directory or a file in it if group or others have any access to them.
// Missing paths are skipped. Always empty on Windows, where the ACL
// applies.
func widePermissions(dataDir string) []widePath {
	if runtime.GOOS == "windows" {
		return nil
	}
	var wide []widePath
	for _, path := range dataPaths(dataDir) {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			wide = append(wide, widePath{path: path, perm: perm})
		}
	}
	return wide
}

// legacySetupTokenFile is where T1.2a wrote the setup token. The token is
// no longer written to disk; a leftover file is deleted at start.
const legacySetupTokenFile = "setup-token"

// errNeedsTLS is returned when the server would serve plain HTTP on a
// non-loopback address (T39, G8).
var errNeedsTLS = errors.New("refusing to serve plain HTTP on a non-loopback address: " +
	"set tls.cert_file and tls.key_file (--tls-cert-file, --tls-key-file), " +
	"or trusted_proxies (--trusted-proxies) when a reverse proxy terminates TLS, or listen on 127.0.0.1")

// errSetupNeedsLoopback is returned when setup is incomplete and the server
// would listen on a non-loopback address without TLS or a trusted proxy
// (G8, T39). run refuses that combination first; this guards prepareSetup
// on its own.
var errSetupNeedsLoopback = errors.New("first-run setup is not complete, and the server would serve it over plain HTTP: " +
	"configure TLS or trusted_proxies, run once with --listen 127.0.0.1:<port>, or use `lumarack admin setup`")

// prepareSetup removes a leftover token file and, while setup is incomplete,
// refuses a non-loopback listen address without TLS or a trusted proxy and
// prints a fresh setup token to console; web setup always needs the token
// (T5). The token never goes to the structured log.
func prepareSetup(ctx context.Context, users *auth.Service, cfg config, logger *slog.Logger, console io.Writer) error {
	path := filepath.Join(cfg.dataDir, legacySetupTokenFile)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing leftover setup token file: %w", err)
	}
	done, err := users.SetupComplete(ctx)
	if err != nil {
		return err
	}
	if done {
		return nil
	}
	if !cfg.exposable() && !loopbackListen(ctx, cfg.listen) {
		return errSetupNeedsLoopback
	}
	token, expires, err := users.IssueSetupToken(ctx)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(console, setupBanner, expires.Format(time.RFC3339), token); err != nil {
		return fmt.Errorf("printing setup token: %w", err)
	}
	logger.Info("setup token issued", "expires_at", expires.Format(time.RFC3339))
	return nil
}

// setupBanner is the marked block that carries the setup token on stderr.
const setupBanner = `
==================== LUMARACK FIRST-RUN SETUP ====================
Open the web UI and enter this setup token. It works once and
expires at %s. Restart the server for a new one.

    %s
==================================================================

`

// loopbackListen reports whether listen is a loopback address. A host name
// counts only if every address it resolves to is loopback, so a tampered
// hosts file cannot turn "localhost" into a network address.
func loopbackListen(ctx context.Context, listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil || host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	if host != "localhost" {
		return false
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		if !a.IP.IsLoopback() {
			return false
		}
	}
	return true
}

// openStore creates the data directory if needed, opens the database and
// migrates it to the current schema, as openStoreReport does.
func openStore(ctx context.Context, dataDir string) (*store.DB, error) {
	db, _, err := openStoreReport(ctx, dataDir, "startup")
	return db, err
}

// openStoreReport is openStore that also says whether a backup was taken:
// a pending migration on an existing database is preceded by a backup
// (store.MigrateReport), and refused if that backup fails.
func openStoreReport(ctx context.Context, dataDir, actor string) (*store.DB, store.PreMigration, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, store.PreMigration{}, fmt.Errorf("creating data directory: %w", err)
	}
	db, err := store.Open(ctx, filepath.Join(dataDir, dbFileName))
	if err != nil {
		return nil, store.PreMigration{}, err
	}
	pm, err := migrateStore(ctx, db, actor)
	if err != nil {
		_ = db.Close()
		return nil, pm, err
	}
	return db, pm, nil
}

// sampleEndpointID stands for any endpoint in the BMC certificate check.
const sampleEndpointID = "01900000-0000-7000-8000-000000000000"

// checkBMCCertificate refuses to start when the certificate served for
// BMC proxy hosts does not cover <endpoint-id>.<bmc.domain> (T4.2): the
// bmc.tls certificate when set, else the main one.
func checkBMCCertificate(cfg config, cert, bmcCert *tls.Certificate) error {
	if cfg.bmcDomain == "" {
		return nil
	}
	c, setting := cert, "tls.cert_file"
	if bmcCert != nil {
		c, setting = bmcCert, "bmc.tls.cert_file"
	}
	leaf := c.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return fmt.Errorf("%s: parsing certificate: %w", setting, err)
		}
	}
	if err := leaf.VerifyHostname(sampleEndpointID + "." + cfg.bmcDomain); err != nil {
		return fmt.Errorf("%s does not cover the BMC proxy hosts *.%s: use a wildcard certificate for them, "+
			"in tls.cert_file or in bmc.tls.cert_file and bmc.tls.key_file", setting, cfg.bmcDomain)
	}
	return nil
}
