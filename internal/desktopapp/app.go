// Package desktopapp assembles the desktop app (T8.D1, T8.D2): it opens
// the local database in the private data directory, builds the same core
// services as the server, unlocks the vault from the OS keychain, and
// returns the API's handler in desktop mode for the Wails shell
// (cmd/desktop) to serve in process. On the loopback listener the shell
// gives it, it serves ticketed WebSocket upgrades and the BMC proxy.
//
// The services are built with internal/compose, which cmd/server shares;
// the desktop has no metrics, audit export or TLS.
package desktopapp

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/compose"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/discovery"
	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/macro"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/prefs"
	"github.com/lumarack/lumarack/internal/core/rbac"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/remotex"
	"github.com/lumarack/lumarack/internal/core/runbook"
	"github.com/lumarack/lumarack/internal/core/serialx"
	"github.com/lumarack/lumarack/internal/core/servertools"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/desktop"
	"github.com/lumarack/lumarack/internal/rdpclient"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/teamclient"
	"github.com/lumarack/lumarack/internal/update"
)

const (
	// LogFileName is the desktop's log in the data directory.
	LogFileName = "desktop.log"
	// maxLogBytes is the size past which the log is moved to .1 at launch.
	maxLogBytes = 5 << 20
	// WebViewDirName holds the WebView2 user data folder.
	WebViewDirName = "webview"
	// BMCDomain is the parent of the desktop's BMC proxy hosts,
	// <endpoint-id>.lumarack.localhost:<port> (T8.D2 Decision 3).
	BMCDomain = "lumarack.localhost"

	redfishInterval = 5 * time.Minute
)

// Options configures Open.
type Options struct {
	// DataDir is the data directory, already prepared by
	// desktop.PrepareDataDir.
	DataDir string
	// UI is the frontend build.
	UI fs.FS
	// Keychain is the OS keychain (desktop.SystemKeychain).
	Keychain desktop.Keychain
	Logger   *slog.Logger
	// Version is the app version, recorded in encrypted backups.
	Version string
	// RedfishInterval overrides the collector's interval; zero means 5
	// minutes, a negative value turns the collector off (tests).
	RedfishInterval time.Duration
	// Listener is the loopback listener (desktop.ListenLoopback), which
	// the app serves until Close; nil serves nothing and turns the BMC
	// proxy off (tests).
	Listener net.Listener
	// OpenURL opens a BMC panel's URL in the default browser
	// (desktop.OpenBrowser).
	OpenURL func(string) error
	// OpenBMC opens a management card's own address (desktop.OpenBMC); nil
	// leaves Open directly out.
	OpenBMC func(string) error
	// OpenLink opens a link from a terminal (desktop.OpenLink); nil leaves
	// the route out.
	OpenLink func(string) error
	// OpenFolder shows a folder in the file manager (desktop.OpenFolder);
	// nil leaves the button out.
	OpenFolder func(string) error
	// Clipboard reads the clipboard's text for a paste with the right mouse
	// button (api.Config DesktopClipboard); nil leaves the route out.
	Clipboard func(ctx context.Context) (string, error)
	// OpenRelease opens a release page in the default browser for the
	// update notice (desktop.OpenReleasePage, T8.D6); nil leaves the
	// notice without its button.
	OpenRelease func(string) error
	// Windows opens the secondary windows (desktop.Windows, T9.2c); nil
	// answers 503 on the window route (tests).
	Windows api.DesktopWindows
	// Origin is the origin the WebView loads the app from (api.Config
	// DesktopOrigin); empty is Windows' http://wails.localhost.
	Origin string
	// DirectSockets is set on macOS and Linux: terminal sockets open on
	// ws://127.0.0.1:<port> with a bound socket ticket.
	DirectSockets bool
	// SaveDialog opens the native Save panel for downloads where the
	// WebView has no showSaveFilePicker; nil leaves the route at 503.
	SaveDialog api.SaveDialog
	// ConfirmLocalTerminal asks the user, in a dialog of the operating
	// system, whether to turn local terminals on; nil refuses.
	ConfirmLocalTerminal func(ctx context.Context) (bool, error)
	// ChooseFolder asks the user for a folder of this computer in the
	// operating system's dialog, for the file view; "" means none. Without
	// it, the app shows no local files.
	ChooseFolder func(ctx context.Context) (string, error)
	// LaunchEnv is the environment the app was started with, before it set
	// anything of its own: a local shell on Linux gets it.
	LaunchEnv []string
}

// App is the assembled desktop app.
type App struct {
	handler http.Handler
	// cfg is what the API was built with, for the test that compares it
	// with the server's.
	cfg      api.Config
	desktop  *desktop.Service
	logger   *slog.Logger
	closers  []func()
	closeOne sync.Once
}

// Handler is the API's handler in desktop mode, for Wails' asset server.
func (a *App) Handler() http.Handler { return a.handler }

// Desktop is the desktop service.
func (a *App) Desktop() *desktop.Service { return a.desktop }

// Close stops the background work, publishes the final audit head and
// closes the database, in the server's order. It is safe to call twice.
func (a *App) Close() {
	a.closeOne.Do(func() {
		for i := len(a.closers) - 1; i >= 0; i-- {
			a.closers[i]()
		}
	})
}

// Open assembles the app. ctx bounds the background work; Close stops it.
func Open(ctx context.Context, opts Options) (app *App, err error) {
	logger := opts.Logger
	a := &App{logger: logger}
	defer func() {
		if err != nil {
			a.Close()
		}
	}()
	db, err := store.Open(ctx, filepath.Join(opts.DataDir, desktop.DBFileName))
	if err != nil {
		return nil, err
	}
	a.closers = append(a.closers, func() {
		if err := db.Close(); err != nil {
			logger.Error("closing database", "err", err)
		}
	})
	if err := migrate(ctx, db, logger); err != nil {
		return nil, err
	}

	auditLog := audit.New(db.DB)
	bg, stopBG := context.WithCancel(ctx)
	a.closers = append(a.closers, func() {
		// The final head is logged before the database closes (T17).
		final, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		logHead(final, auditLog, logger)
	})
	logHead(ctx, auditLog, logger)
	userKey, err := auditLog.UsernameKey(ctx)
	if err != nil {
		stopBG()
		return nil, err
	}

	vlt := vault.New(db.DB)
	users := auth.New(db.DB, vlt.SetupWithPassphrase, auditLog)
	authz := rbac.New(db.DB, auditLog)
	orgs := org.New(db.DB, auditLog, authz)
	a.desktop = desktop.New(desktop.Config{Vault: desktop.VaultService(vlt), Auth: users, Audit: auditLog,
		Keychain: opts.Keychain, Workspaces: orgs, Members: authz, DataDir: opts.DataDir, Logger: logger})
	if err := a.desktop.Unlock(ctx); err != nil {
		// The passphrase still unseals; the UI shows the unseal screen.
		logger.Warn("unlocking from the keychain", "err", err)
	}
	// The local user's workspace (T8.D4 Decision 1); an install set up
	// before T8.D4 gets it here.
	if err := a.desktop.EnsureWorkspaces(ctx); err != nil {
		logger.Warn("giving the local user a workspace", "err", err)
	}
	purged := make(chan struct{})
	go func() {
		defer close(purged)
		compose.PurgeSessions(bg, users, authz, logger)
	}()

	inv := inventory.New(db.DB, auditLog, authz, inventory.WithPinReaders(sshx.EndpointPinsTx, tlslegacy.EndpointPinsTx, remotex.EndpointPinsTx))
	creds := credential.New(db.DB, auditLog, vlt, authz)
	vlt.OnSeal(creds.DropOpenKeys)
	addresses, err := compose.LoginAddresses(ctx, db.DB, auditLog, authz, inv, creds)
	if err != nil {
		stopBG()
		return nil, err
	}
	expired := make(chan struct{})
	go func() {
		defer close(expired)
		go creds.RunKeySweep(bg)
		creds.RunExpiry(bg, func(err error) { logger.Warn("deleting earlier logins", "err", err) })
	}()
	ssh := sshx.New(sshx.Config{DB: db.DB, Audit: auditLog, Authz: authz, Inventory: inv, Credentials: creds, Vault: vlt})
	pins := tlslegacy.NewPinService(tlslegacy.PinConfig{DB: db.DB, Audit: auditLog, Authz: authz, Inventory: inv,
		Credentials: creds, Vault: vlt})

	interval := opts.RedfishInterval
	if interval == 0 {
		interval = redfishInterval
	}
	collector, stopCollector, err := compose.StartCollector(bg, max(interval, 0), pins, inv, creds, vlt, auditLog, logger)
	if err != nil {
		stopBG()
		return nil, err
	}
	redfish := rf.NewService(collector, authz)
	redfish.UseSettings(inv)
	// No built-in image serving on desktop (G10): operator URLs only.
	redfish.EnableMedia(nil, inv)
	// Schedules run only while the app is open and unlocked; a time missed
	// while locked is skipped, never caught up (T9.8 Decision 7).
	unlocked := func(ctx context.Context) bool {
		st, err := vlt.Status(ctx)
		return err == nil && st.State == vault.StateUnsealed
	}
	disc, err := compose.StartDiscovery(ctx, db.DB, auditLog, authz, inv, unlocked, logger)
	if err != nil {
		stopCollector()
		stopBG()
		return nil, err
	}
	// Run in reverse: discovery and power actions finish and are audited,
	// then the collector stops, then the session purge, before the final
	// head and the database close (as in cmd/server).
	a.closers = append(a.closers, func() {
		stopCollector()
		stopBG()
		<-purged
		<-expired
	}, func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rf.CloseTimeout)
		defer cancel()
		if err := redfish.Close(cctx); err != nil {
			logger.Error("stopping Redfish power actions", "err", err)
		}
	}, func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discovery.CloseTimeout)
		defer cancel()
		if err := disc.Close(cctx); err != nil {
			logger.Error("stopping discovery scans", "err", err)
		}
	})

	// Appended before the listener's closer, so it runs after it: the
	// terminals and their recordings have ended before the purge stops.
	recordings, stopRecordings, err := compose.StartRecordings(ctx, opts.DataDir, db.DB, auditLog, authz, inv, vlt, logger)
	if err != nil {
		return nil, err // Open's deferred Close stops what started
	}
	a.closers = append(a.closers, stopRecordings)
	// Appended after the recordings, so it runs before them: running
	// command runs end as interrupted before the database closes (T9.3b).
	runbooks := runbook.New(db.DB, auditLog)
	runs, stopRuns, err := compose.StartRuns(ctx, opts.DataDir, db.DB, auditLog, authz, inv, vlt, ssh, runbooks, orgs, logger)
	if err != nil {
		return nil, err
	}
	a.closers = append(a.closers, stopRuns)

	tools := servertools.New(servertools.Config{DB: db.DB, Audit: auditLog, Authz: authz, SSH: ssh, Inventory: inv,
		Logger: logger})
	a.closers = append(a.closers, tools.Close)

	// The update notice (T8.D6): nothing is checked until the user said
	// yes, and never in a build without a release version. It stops
	// before the database closes.
	updates := update.New(update.Config{DB: db.DB, Audit: auditLog, Current: opts.Version, Open: opts.OpenRelease,
		Logger: logger})
	uctx, stopUpdates := context.WithCancel(ctx)
	checked := make(chan struct{})
	go func() {
		defer close(checked)
		updates.Run(uctx)
	}()
	a.closers = append(a.closers, func() {
		stopUpdates()
		<-checked
	})

	var bmc api.BMCProxy // nil interface: off without a listener
	if opts.Listener != nil {
		port := strconv.Itoa(opts.Listener.Addr().(*net.TCPAddr).Port)
		bmc = compose.BMCProxy(compose.BMCProxyConfig{Domain: BMCDomain, Port: port, Scheme: "http", Pins: pins,
			Inventory: inv, Credentials: creds, Audit: auditLog, Logger: logger})
	}
	userPrefs := prefs.New(db.DB)
	// The desktop listens on loopback only, which Telnet refuses anyway;
	// its interface addresses are refused as the server's are.
	telnetCfg := compose.TelnetConfig{DB: db.DB, Audit: auditLog, Authz: authz, Inv: inv, SSH: ssh, Creds: creds,
		Vault: vlt}
	telnet := compose.Telnet(telnetCfg)
	// Only while the app is open and unlocked, as the scheduled scans.
	unattended, stopUnattended, err := compose.StartUnattended(ctx, compose.UnattendedConfig{DB: db.DB, Audit: auditLog, Authz: authz, Users: users,
		Inventory: inv, SSH: ssh, Redfish: redfish, Runs: runs, Vault: vlt, Ready: unlocked, Logger: logger, OpenKeys: true})
	if err != nil {
		return nil, err
	}
	a.closers = append(a.closers, stopUnattended)
	remote := compose.Remote(db.DB, telnetCfg, auditLog)
	rdp := rdpclient.New(rdpclient.Config{Dir: opts.DataDir, Remote: remote, Logger: logger, Env: opts.LaunchEnv,
		Listen: func(ctx context.Context) (net.Listener, error) { return desktop.ListenTunnel(ctx, logger) }})
	a.closers = append(a.closers, rdp.CloseAll)
	serial, err := compose.Serial(compose.SerialConfig{Audit: auditLog, Authz: authz, Backend: desktop.NewSerialBackend()})
	if err != nil {
		return nil, fmt.Errorf("building serial service: %w", err)
	}
	// Quit releases every port after the server ended its terminals; the
	// closers run in reverse, before the audit log closes.
	a.closers = append(a.closers, func() {
		if err := serial.CloseAll(serialx.EndQuit); err != nil {
			logger.Error("closing serial ports", "err", err)
		}
	})
	backups := ie.NewBackups(ie.BackupConfig{Store: compose.Snapshots{DB: db}, Audit: auditLog, Authz: authz,
		Vault: vlt, AppVersion: opts.Version})
	vaultKeys, stopCompacting := compose.VaultKeys(vlt, auditLog, db, backups, a.desktop.UnsealKey, logger)
	a.closers = append(a.closers, stopCompacting)
	cfg := api.Config{
		Logger:         logger,
		UI:             opts.UI,
		Auth:           users,
		Vault:          api.VaultService(vlt),
		VaultKeys:      vaultKeys,
		RBAC:           authz,
		Org:            orgs,
		Inventory:      inv,
		Credentials:    creds,
		HostKeys:       ssh,
		SSHAsks:        ssh,
		Logins:         compose.Logins(creds, inv, authz, ssh, redfish, remote, addresses),
		LoginAddresses: addresses,
		TLSPins:        pins,
		Redfish:        redfish,
		Discovery:      disc,
		ImportExport:   ie.New(ie.Config{Org: orgs, Inventory: inv, Audit: auditLog, Authz: authz}),
		Backups:        backups,
		Terminals:      ssh,
		Telnet:         telnet,
		Remote:         remote,
		Assistant:      compose.Assistant(telnetCfg, listenerPorts(opts.Listener)...),
		RDPClient:      rdp,
		Recordings:     recordings,
		RecordingsDir:  compose.RecordingsDir(opts.DataDir), DesktopOpenFolder: opts.OpenFolder,
		Runs:            runs,
		Runbooks:        runbooks,
		RunbookRuns:     runs,
		Layouts:         userPrefs,
		Macros:          macro.New(db.DB, auditLog),
		MacroPrefs:      userPrefs,
		HighlightRules:  userPrefs,
		UserPrefs:       userPrefs,
		Files:           ssh,
		ServerTools:     tools,
		Alerts:          unattended.Alerts,
		Channels:        unattended.Channels,
		Schedules:       unattended.Schedules,
		Users:           users,
		Members:         authz,
		Audit:           auditLog,
		UsernameKey:     userKey,
		Desktop:         a.desktop,
		DesktopOpen:     opts.OpenURL,
		DesktopOpenBMC:  opts.OpenBMC,
		DesktopOpenLink: opts.OpenLink, DesktopClipboard: opts.Clipboard, Version: opts.Version,
		DesktopWindows: opts.Windows,
		DesktopOrigin:  opts.Origin, DesktopDirectSockets: opts.DirectSockets, DesktopSaveDialog: opts.SaveDialog,
		BMC:         bmc,
		Forwards:    ssh,
		Serial:      serial,
		SerialPrefs: userPrefs,
		Updates:     updates,
		DesktopListen: func(ctx context.Context, port int) (net.Listener, error) {
			return desktop.ListenLoopback(ctx, port, logger)
		},
	}
	team, err := teamclient.New(teamclient.Config{Dir: opts.DataDir, Audit: auditLog, OpenURL: opts.OpenLink,
		Listen: func(ctx context.Context) (net.Listener, error) { return desktop.ListenLoopback(ctx, 0, logger) }})
	if err != nil {
		// A list that cannot be read does not keep the app from opening.
		logger.Warn("loading the team servers", "err", err)
	} else {
		cfg.Team = team
		a.closers = append(a.closers, team.CloseAll)
	}
	closeLocal, err := addLocalTerminal(&cfg, opts, auditLog)
	if err != nil {
		return nil, err
	}
	a.closers = append(a.closers, closeLocal)
	a.closers = append(a.closers, addLocalFiles(&cfg, opts, auditLog))
	a.cfg = cfg
	srv := api.NewServer(cfg)
	a.handler = srv.Handler()
	if opts.Listener != nil {
		// Serve's shutdown ends the terminals, SFTP connections, BMC
		// sessions and relays and waits for their events; it runs first on
		// Close, before the collector stops and the database closes.
		sctx, stop := context.WithCancel(context.WithoutCancel(ctx))
		served := make(chan struct{})
		go func() {
			defer close(served)
			if err := srv.Serve(sctx, opts.Listener); err != nil {
				logger.Error("loopback listener", "err", err)
			}
		}()
		a.closers = append(a.closers, func() {
			stop()
			<-served
		})
	}
	return a, nil
}

// migrate brings the database to the current schema; a migration of an
// existing database is preceded by a backup (store.MigrateReport), which
// is audited once the audit table exists.
func migrate(ctx context.Context, db *store.DB, logger *slog.Logger) error {
	pm, err := db.MigrateReport(ctx)
	if err != nil {
		return fmt.Errorf("migrating database: %w", err)
	}
	if pm.PruneErr != nil {
		logger.Warn("deleting old pre-migration backups", "err", pm.PruneErr)
	}
	if pm.Backup == nil {
		return nil
	}
	logger.Info("backed up the database before migrating", "backup", pm.Backup.Name, "from", pm.From, "to", pm.To)
	f := ie.BackupFile{Name: pm.Backup.Name, Size: pm.Backup.Size, SHA256: pm.Backup.SHA256}
	ev := ie.BackupEvent("", ie.BackupKindDB, ie.BackupReasonPreMigration, f,
		map[string]any{"from_version": pm.From, "to_version": pm.To, "actor": "desktop"})
	if err := audit.New(db.DB).Append(ctx, ev); err != nil {
		// The migration is done; a missing event is reported, not undone.
		logger.Error("recording the pre-migration backup", "err", err)
	}
	return nil
}

func logHead(ctx context.Context, log *audit.Log, logger *slog.Logger) {
	h, err := log.Head(ctx)
	if err != nil {
		logger.Warn("reading audit chain head", "err", err)
		return
	}
	logger.Info("audit chain head", "seq", h.Seq, "hash", h.Hash, "anchor", h.String())
}

// OpenLog opens the desktop log in dataDir for appending, after moving a
// log past 5 MiB to LogFileName.1 (one copy kept). The log never holds a
// secret (AGENTS.md).
func OpenLog(dataDir string) (*os.File, error) {
	path := filepath.Join(dataDir, LogFileName)
	if fi, err := os.Lstat(path); err == nil && fi.Size() > maxLogBytes {
		_ = os.Remove(path + ".1")
		if err := os.Rename(path, path+".1"); err != nil {
			return nil, fmt.Errorf("rotating the log: %w", err)
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- inside the private data directory
	if err != nil {
		return nil, fmt.Errorf("opening the log: %w", err)
	}
	return f, nil
}

// BrowserArgs are the WebView2 switches the shell passes through Wails'
// AdditionalBrowserArgs (T8.D1 Decision 8, T59; T8.D2 Decision 1). Every
// network request goes to a proxy whose name never resolves: the host
// resolver answers "not found" for every name, so nothing is looked up in
// DNS, and no local user can stand in for the proxy by listening on a
// loopback port. <-loopback> removes Chromium's implicit proxy bypass for
// localhost. So no remote or local content loads, and neither a navigation
// nor a popup can leave the app. The app's own http://wails.localhost/
// requests are answered in process before the network and never reach the
// resolver or the proxy.
//
// With a loopback port, wails.localhost alone is mapped to
// 127.0.0.1:<port> and bypasses the dead proxy: only what Wails does not
// answer in process goes there, which is the terminal's WebSocket upgrade,
// with its Host and Origin unchanged. IP literals and every other name stay
// blocked. Wails also turns SmartScreen off, which would send every URL to
// Microsoft. Wails joins the switches with spaces, hence the quotes.
func BrowserArgs(port int) []string {
	if port <= 0 || port > 65535 {
		return []string{
			"--proxy-server=http://proxy.invalid:9",
			"--proxy-bypass-list=<-loopback>",
			`--host-resolver-rules="MAP * ~NOTFOUND"`,
		}
	}
	return []string{
		"--proxy-server=http://proxy.invalid:9",
		"--proxy-bypass-list=<-loopback>;" + api.DesktopHost,
		`--host-resolver-rules="MAP ` + api.DesktopHost + " 127.0.0.1:" + strconv.Itoa(port) + `, MAP * ~NOTFOUND"`,
	}
}

// listenerPorts is the port of the loopback listener, which a local model may
// not be given.
func listenerPorts(l net.Listener) []int {
	if l == nil {
		return nil
	}
	if a, ok := l.Addr().(*net.TCPAddr); ok {
		return []int{a.Port}
	}
	return nil
}
