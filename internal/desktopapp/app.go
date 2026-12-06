// Package desktopapp assembles the desktop app (T8.D1): it opens the local
// database in the private data directory, builds the same core services as
// the server, unlocks the vault from the OS keychain, and returns the API's
// handler in desktop mode for the Wails shell (cmd/desktop) to serve in
// process. It opens no socket.
//
// The service wiring follows cmd/server's run, without what the desktop
// does not have yet: the BMC proxy (T8.D2), metrics, audit export and TLS.
package desktopapp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/api"
	bmcdiscovery "github.com/lumarack/lumarack/internal/bmc/discovery"
	bmcredfish "github.com/lumarack/lumarack/internal/bmc/redfish"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/discovery"
	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/desktop"
	"github.com/lumarack/lumarack/internal/store"
)

const (
	// LogFileName is the desktop's log in the data directory.
	LogFileName = "desktop.log"
	// maxLogBytes is the size past which the log is moved to .1 at launch.
	maxLogBytes = 5 << 20
	// WebViewDirName holds the WebView2 user data folder.
	WebViewDirName = "webview"

	redfishInterval      = 5 * time.Minute
	sessionPurgeInterval = 15 * time.Minute
	collectorStopTimeout = time.Minute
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
}

// App is the assembled desktop app.
type App struct {
	handler  http.Handler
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
	a.desktop = desktop.New(desktop.Config{Vault: desktop.VaultService(vlt), Auth: users, Audit: auditLog,
		Keychain: opts.Keychain, DataDir: opts.DataDir, Logger: logger})
	if err := a.desktop.Unlock(ctx); err != nil {
		// The passphrase still unseals; the UI shows the unseal screen.
		logger.Warn("unlocking from the keychain", "err", err)
	}
	purged := make(chan struct{})
	go func() {
		defer close(purged)
		purgeSessions(bg, users, logger)
	}()

	authz := rbac.New(db.DB, auditLog)
	inv := inventory.New(db.DB, auditLog, authz, inventory.WithPinReaders(sshx.EndpointPinsTx, tlslegacy.EndpointPinsTx))
	creds := credential.New(db.DB, auditLog, vlt, authz)
	ssh := sshx.New(sshx.Config{DB: db.DB, Audit: auditLog, Authz: authz, Inventory: inv, Credentials: creds, Vault: vlt})
	pins := tlslegacy.NewPinService(tlslegacy.PinConfig{DB: db.DB, Audit: auditLog, Authz: authz, Inventory: inv,
		Credentials: creds, Vault: vlt})

	interval := opts.RedfishInterval
	if interval == 0 {
		interval = redfishInterval
	}
	collector, stopCollector, err := startCollector(bg, max(interval, 0), pins, inv, creds, vlt, auditLog, logger)
	if err != nil {
		stopBG()
		return nil, err
	}
	redfish := rf.NewService(collector, authz)
	disc, err := startDiscovery(ctx, db, auditLog, authz, inv, logger)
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

	orgs := org.New(db.DB, auditLog, authz)
	srv := api.NewServer(api.Config{
		Logger:       logger,
		UI:           opts.UI,
		Auth:         users,
		Vault:        api.VaultService(vlt),
		RBAC:         authz,
		Org:          orgs,
		Inventory:    inv,
		Credentials:  creds,
		HostKeys:     ssh,
		TLSPins:      pins,
		Redfish:      redfish,
		Discovery:    disc,
		ImportExport: ie.New(ie.Config{Org: orgs, Inventory: inv, Audit: auditLog, Authz: authz}),
		Backups: ie.NewBackups(ie.BackupConfig{Store: snapshots{db}, Audit: auditLog, Authz: authz,
			Vault: vlt, AppVersion: opts.Version}),
		Terminals:   ssh,
		Files:       ssh,
		Users:       users,
		Members:     authz,
		Audit:       auditLog,
		UsernameKey: userKey,
		Desktop:     a.desktop,
	})
	a.handler = srv.Handler()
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

// startCollector starts the Redfish collector, which polls only while the
// vault is unsealed. With an interval of 0 it is returned unstarted.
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
		return c, func() {}, nil
	}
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
			logger.Error("Redfish collector did not stop in time", "timeout", collectorStopTimeout.String())
		}
	}, nil
}

func startDiscovery(ctx context.Context, db *store.DB, log *audit.Log, authz *rbac.Service, inv *inventory.Service,
	logger *slog.Logger) (*discovery.Service, error) {
	d := discovery.New(discovery.Config{DB: db.DB, Audit: log, Authz: authz, Inventory: inv,
		Prober: bmcdiscovery.New(bmcdiscovery.Config{Dialer: &net.Dialer{}}), Own: ownPrefixes, Logger: logger})
	if _, err := d.MarkInterrupted(ctx); err != nil {
		_ = d.Close(ctx)
		return nil, err
	}
	return d, nil
}

// ownPrefixes returns this machine's interface prefixes, which a scan
// skips (T5.3 Decision 3).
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

// snapshots adapts the store to the backup service.
type snapshots struct{ *store.DB }

func (s snapshots) BackupNamed(ctx context.Context, name string) (ie.BackupFile, error) {
	i, err := s.DB.BackupNamed(ctx, name)
	if errors.Is(err, store.ErrBackupExists) {
		err = fmt.Errorf("%w: %w", ie.ErrBackupExists, err)
	}
	return ie.BackupFile{Name: i.Name, Size: i.Size, SHA256: i.SHA256}, err
}

func (s snapshots) BackupFiles() ([]ie.BackupFile, error) {
	files, err := s.DB.BackupFiles()
	out := make([]ie.BackupFile, 0, len(files))
	for _, f := range files {
		out = append(out, ie.BackupFile{Name: f.Name, Size: f.Size})
	}
	return out, err
}

func (s snapshots) SealedBackupNamed(ctx context.Context, name string, seal func(context.Context, io.Writer, io.Reader) error) (ie.BackupFile, error) {
	i, err := s.DB.SealedBackupNamed(ctx, name, seal)
	if errors.Is(err, store.ErrBackupExists) {
		err = fmt.Errorf("%w: %w", ie.ErrBackupExists, err)
	}
	return ie.BackupFile{Name: i.Name, Size: i.Size, SHA256: i.SHA256}, err
}

func (s snapshots) OpenBackupFile(name string) (io.ReadCloser, ie.BackupFile, error) {
	f, i, err := s.DB.OpenBackupFile(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			err = fmt.Errorf("%w: %w", ie.ErrBackupNotFound, err)
		}
		return nil, ie.BackupFile{}, err
	}
	return f, ie.BackupFile{Name: i.Name, Size: i.Size}, nil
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
// AdditionalBrowserArgs (T8.D1 Decision 8, T59). Every network request
// goes to a proxy whose name never resolves: the host resolver answers
// "not found" for every name, so nothing is looked up in DNS, and no local
// user can stand in for the proxy by listening on a loopback port.
// <-loopback> removes Chromium's implicit proxy bypass for localhost. So no
// remote or local content loads, and neither a navigation nor a popup can
// leave the app. The app's own http://wails.localhost/ requests are
// answered in process before the network and never reach the resolver or
// the proxy. Wails also turns SmartScreen off, which would send every URL
// to Microsoft. Wails joins the switches with spaces, hence the quotes.
var BrowserArgs = []string{
	"--proxy-server=http://proxy.invalid:9",
	"--proxy-bypass-list=<-loopback>",
	`--host-resolver-rules="MAP * ~NOTFOUND"`,
}
