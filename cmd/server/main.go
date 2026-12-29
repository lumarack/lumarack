// Command lumarack runs the Lumarack web server.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/compose"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/directory"
	"github.com/lumarack/lumarack/internal/core/discovery"
	"github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/macro"
	"github.com/lumarack/lumarack/internal/core/oidc"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/prefs"
	"github.com/lumarack/lumarack/internal/core/rbac"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/remotex"
	"github.com/lumarack/lumarack/internal/core/runbook"
	"github.com/lumarack/lumarack/internal/core/servertools"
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
	if len(os.Args) > 1 && os.Args[1] == "capture" {
		os.Exit(captureCommand(os.Args[2:], os.Stdout, os.Stderr))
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
	users := auth.New(db.DB, vlt.SetupWithPassphrase, auditLog, auth.WithVault(vlt))
	if err := prepareSetup(ctx, users, cfg, logger, console); err != nil {
		return err
	}
	if cfg.vaultKeyFile != "" {
		if err := unsealWithKeyFile(ctx, vlt, auditLog, cfg.vaultKeyFile, logger); err != nil {
			return err
		}
	}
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
	go compose.PurgeSessions(ctx, users, authz, logger)
	// A moved endpoint's event names the SSH and TLS pins it loses (T18).
	inv := inventory.New(db.DB, auditLog, authz, inventory.WithPinReaders(sshx.EndpointPinsTx, tlslegacy.EndpointPinsTx, remotex.EndpointPinsTx))
	creds := credential.New(db.DB, auditLog, vlt, authz)
	vlt.OnSeal(creds.DropOpenKeys)
	addresses, err := compose.LoginAddresses(ctx, db.DB, auditLog, authz, inv, creds)
	if err != nil {
		return err
	}
	go creds.RunKeySweep(ctx)
	go creds.RunExpiry(ctx, func(err error) { logger.Warn("deleting earlier logins", "err", err) })
	ssh := sshx.New(sshx.Config{DB: db.DB, Audit: auditLog, Authz: authz, Inventory: inv, Credentials: creds,
		Vault: vlt})
	pins := tlslegacy.NewPinService(tlslegacy.PinConfig{DB: db.DB, Audit: auditLog, Authz: authz, Inventory: inv,
		Credentials: creds, Vault: vlt})
	collector, stopCollector, err := compose.StartCollector(ctx, cfg.redfishInterval, pins, inv, creds, vlt, auditLog, logger)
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
	redfish.UseSettings(inv)
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rf.CloseTimeout)
		defer cancel()
		if err := redfish.Close(cctx); err != nil {
			logger.Error("stopping Redfish power actions", "err", err)
		}
	}()
	disc, err := compose.StartDiscovery(ctx, db.DB, auditLog, authz, inv, nil, logger)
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
	// Deferred after the audit head and before the server runs, so it runs
	// after the server has ended every terminal and its recording, and
	// before the final head and the database close.
	recordings, stopRecordings, err := compose.StartRecordings(ctx, cfg.dataDir, db.DB, auditLog, authz, inv, vlt, logger)
	if err != nil {
		return err
	}
	defer stopRecordings()
	// Deferred after the recordings, so it runs first: running command
	// runs end as interrupted, with their events, before the database
	// closes (T9.3b).
	orgs := org.New(db.DB, auditLog, authz)
	runbooks := runbook.New(db.DB, auditLog)
	runs, stopRuns, err := compose.StartRuns(ctx, cfg.dataDir, db.DB, auditLog, authz, inv, vlt, ssh, runbooks, orgs, logger)
	if err != nil {
		return err
	}
	defer stopRuns()
	logger.Info("answering for hosts", "allowed_hosts", strings.Join(cfg.allowedHosts, ","))
	var bmc api.BMCProxy // nil interface: the proxy is off
	if cfg.bmcDomain != "" {
		scheme := "https"
		if !cfg.exposable() {
			scheme = "http" // a .localhost domain on a loopback listener
		}
		bmc = compose.BMCProxy(compose.BMCProxyConfig{Domain: cfg.bmcDomain, Port: cfg.bmcPort, Scheme: scheme,
			Pins: pins, Inventory: inv, Credentials: creds, Audit: auditLog, Logger: logger, ClientIP: api.ClientAddr})
		logger.Info("BMC proxy on", "hosts", "<endpoint-id>."+cfg.bmcDomain, "port", cfg.bmcPort)
	}
	// Deferred after the database and the audit head, so it runs first:
	// reads in flight end and their events are written before the final
	// head and the database close (T9.9a).
	vm, stopVMedia, err := startVMedia(ctx, cfg, db.DB, auditLog, inv, logger)
	if err != nil {
		return err
	}
	defer stopVMedia()
	// Virtual media actions issue and revoke the service's tokens; desktop
	// has no built-in serving, so a nil store mounts operator URLs only.
	var mediaTokens rf.MediaTokens
	if vm != nil {
		mediaTokens = vm.RedfishTokens()
	}
	redfish.EnableMedia(mediaTokens, inv)
	// Deferred after the virtual media service, so it runs first: media
	// actions in flight finish, with their token revocations and events,
	// before the token store stops (T9.9b).
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rf.CloseTimeout)
		defer cancel()
		if err := redfish.Close(cctx); err != nil {
			logger.Error("stopping Redfish virtual media actions", "err", err)
		}
	}()
	// Deferred after the audit head, so it runs first: the connections of the
	// server tools end with their events before the database closes.
	tools := servertools.New(servertools.Config{DB: db.DB, Audit: auditLog, Authz: authz, SSH: ssh, Inventory: inv,
		Logger: logger})
	defer tools.Close()
	requests := &api.RequestCounts{}
	stopMetrics, err := startMetrics(ctx, cfg, opsMetrics{vault: api.VaultService(vlt), log: auditLog, export: exporter,
		requests: requests, started: time.Now(), vmedia: vm}, logger)
	if err != nil {
		return err
	}
	defer stopMetrics()
	userPrefs := prefs.New(db.DB)
	// Lumarack's own configured addresses are refused as Telnet targets,
	// besides its interface addresses (T9.7 deferred L4).
	self := &compose.SelfAddrs{Listen: []string{cfg.listen}, Proxies: cfg.trustedProxies,
		Gateway: compose.InContainer(), Logger: logger}
	if cfg.metricsListen != "" {
		self.Listen = append(self.Listen, cfg.metricsListen)
	}
	if cfg.vmListen != "" {
		self.Listen = append(self.Listen, cfg.vmListen)
		self.Hosts = append(self.Hosts, cfg.vmPublicHost)
	}
	if cfg.bmcDomain != "" {
		// Panel hosts are <endpoint-id>.<domain>, usually a wildcard
		// record: any label under it resolves to Lumarack.
		self.Hosts = append(self.Hosts, cfg.bmcDomain, "telnet-check."+cfg.bmcDomain)
	}
	self.Hosts = append(self.Hosts, cfg.allowedHosts...)
	telnetCfg := compose.TelnetConfig{DB: db.DB, Audit: auditLog, Authz: authz, Inv: inv, SSH: ssh, Creds: creds,
		Vault: vlt, Self: self}
	telnet := compose.Telnet(telnetCfg)
	// Deferred after the run engine, so it stops first: nothing new begins
	// while the runs and the database close.
	unattended, stopUnattended, err := compose.StartUnattended(ctx, compose.UnattendedConfig{DB: db.DB, Audit: auditLog, Authz: authz, Users: users,
		Inventory: inv, SSH: ssh, Redfish: redfish, Runs: runs, Vault: vlt, Self: self, Logger: logger})
	if err != nil {
		return err
	}
	defer stopUnattended()
	remote := compose.Remote(db.DB, telnetCfg, auditLog)
	var sso api.OIDC // nil interface: OIDC is off
	dir := directory.New(directory.Deps{DB: db.DB, Accounts: users, Groups: authz, Vault: vlt, Audit: auditLog, Log: logger})
	users.SetDirectoryVerifier(dir.Verify)
	issuers := signInIssuers{directory: dir}
	checkCtx, stopChecks := context.WithCancel(ctx)
	checked := make(chan struct{})
	go func() {
		defer close(checked)
		dir.Run(checkCtx)
	}()
	defer func() { // before the database closes
		stopChecks()
		<-checked
	}()
	groupIssuers := map[string]string{}
	if cfg.oidc.enabled() {
		oc, err := cfg.oidc.build()
		if err != nil {
			return err
		}
		svc, err := oidc.New(oc, users, auditLog, logger, oidc.WithGroups(authz))
		if err != nil {
			return err
		}
		sso, issuers.oidc = svc, svc
		for _, p := range svc.Providers() {
			if p.Groups {
				groupIssuers[p.ID] = p.Issuer
			}
		}
		logger.Info("OIDC sign-in on", "providers", len(oc.Providers))
	}
	if err := authz.DropOldIssuers(ctx, groupIssuers); err != nil {
		return err
	}
	backups := importexport.NewBackups(importexport.BackupConfig{Store: compose.Snapshots{DB: db}, Audit: auditLog, Authz: authz,
		Vault: vlt, AppVersion: appVersion()})
	var vaultKey func(context.Context) ([]byte, error) // nil: no key file is configured
	if cfg.vaultKeyFile != "" {
		vaultKey = func(context.Context) ([]byte, error) { return readKeyFile(cfg.vaultKeyFile) }
	}
	vaultKeys, stopCompacting := compose.VaultKeys(vlt, auditLog, db, backups, vaultKey, logger)
	defer stopCompacting()
	return api.NewServer(api.Config{
		OIDC:           sso,
		SSOProviders:   issuers,
		Directory:      dir,
		GroupMappings:  authz,
		Addr:           cfg.listen,
		TLSCertificate: cert,
		TrustedProxies: cfg.trustedProxies,
		AllowedHosts:   cfg.allowedHosts,
		Logger:         logger,
		UI:             web.UI(),
		Auth:           users,
		Vault:          api.VaultService(vlt),
		VaultKeys:      vaultKeys,
		RBAC:           authz,
		Org:            orgs,
		Inventory:      inv,
		Credentials:    creds,
		HostKeys:       ssh,
		SSHAsks:        ssh,
		Version:        appVersion(),
		Logins:         compose.Logins(creds, inv, authz, ssh, redfish, remote, addresses),
		LoginAddresses: addresses,
		TLSPins:        pins,
		Redfish:        redfish,
		Discovery:      disc,
		ImportExport:   importexport.New(importexport.Config{Org: orgs, Inventory: inv, Audit: auditLog, Authz: authz}),
		Backups:        backups,
		Terminals:      ssh,
		Telnet:         telnet,
		Remote:         remote,
		Assistant:      compose.Assistant(telnetCfg),
		Recordings:     recordings,
		RecordingsDir:  compose.RecordingsDir(cfg.dataDir),
		Runs:           runs,
		Layouts:        userPrefs,
		Macros:         macro.New(db.DB, auditLog),
		Runbooks:       runbooks,
		RunbookRuns:    runs,
		MacroPrefs:     userPrefs,
		HighlightRules: userPrefs,
		UserPrefs:      userPrefs,
		Files:          ssh,
		ServerTools:    tools,
		Alerts:         unattended.Alerts,
		Channels:       unattended.Channels,
		Schedules:      unattended.Schedules,
		BMC:            bmc,
		BMCCertificate: bmcCert,
		Users:          users,
		Members:        authz,
		TwoFactor:      users,
		TOTPPolicy:     authz,
		// The web UI completes a two-factor login (T1.8b). Not a setting.
		TOTPEnrolment: true,
		Audit:         auditLog,
		UsernameKey:   userKey,
		Requests:      requests,
	}).Run(ctx)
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
