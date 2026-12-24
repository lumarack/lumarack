// Package compose holds the service wiring that the web server
// (cmd/server) and the desktop app (internal/desktopapp) share: the Redfish
// collector, discovery, the session purge, the backup store and the BMC
// proxy with its session pool (T8.D2 Decision 7). Each shell keeps its own
// start and shutdown order; these helpers only build and start the parts.
package compose

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"time"

	bmcdiscovery "github.com/lumarack/lumarack/internal/bmc/discovery"
	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/drivers/idrac8"
	"github.com/lumarack/lumarack/internal/bmc/drivers/idrac9"
	"github.com/lumarack/lumarack/internal/bmc/drivers/ilo"
	"github.com/lumarack/lumarack/internal/bmc/drivers/supermicro"
	"github.com/lumarack/lumarack/internal/bmc/proxy"
	bmcredfish "github.com/lumarack/lumarack/internal/bmc/redfish"
	bmcsession "github.com/lumarack/lumarack/internal/bmc/session"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/discovery"
	"github.com/lumarack/lumarack/internal/core/fleet"
	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/recording"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

const (
	// CollectorStopTimeout bounds the wait for the collector at shutdown.
	CollectorStopTimeout = time.Minute
	// SessionPurgeInterval is how often expired sessions are deleted.
	SessionPurgeInterval = 15 * time.Minute
)

// StartCollector starts the Redfish collector (T5.1) and returns it, for
// the API to read its cache, with the function that stops it and waits for
// its polls. It polls only while the vault is unsealed, so a later unseal
// needs no wiring. With an interval of 0 it is returned unstarted, its
// cache empty.
func StartCollector(ctx context.Context, interval time.Duration, pins *tlslegacy.PinService, inv *inventory.Service,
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
		case <-time.After(CollectorStopTimeout):
			// Polls end within 45 s and audit writes within 5 s; past
			// that, shutdown goes on rather than hang.
			logger.Error("Redfish collector did not stop in time", "timeout", CollectorStopTimeout.String())
		}
	}, nil
}

// StartDiscovery builds the discovery service (T5.3b) over the real
// prober, marks runs a previous process left running as interrupted, and
// starts the scheduler (T9.8), which Close stops. ready gates scheduled
// runs; nil means always (the server), the desktop passes "unlocked".
func StartDiscovery(ctx context.Context, db *sql.DB, log *audit.Log, authz *rbac.Service, inv *inventory.Service,
	ready func(context.Context) bool, logger *slog.Logger) (*discovery.Service, error) {
	d := discovery.New(discovery.Config{DB: db, Audit: log, Authz: authz, Inventory: inv,
		Prober: bmcdiscovery.New(bmcdiscovery.Config{Dialer: &net.Dialer{}}), Own: OwnPrefixes, Ready: ready,
		Logger: logger})
	n, err := d.MarkInterrupted(ctx)
	if err != nil {
		_ = d.Close(ctx)
		return nil, err
	}
	if n > 0 {
		logger.Info("discovery runs interrupted by the last shutdown", "runs", n)
	}
	d.StartSchedules()
	return d, nil
}

// OwnPrefixes returns this machine's interface addresses with their prefix
// lengths, so a scan skips them and the broadcast addresses of their
// subnets (T5.3 Decision 3).
func OwnPrefixes() ([]netip.Prefix, error) {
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

// PurgeSessions deletes expired sessions every SessionPurgeInterval until
// ctx is cancelled, and with them the group rights nothing keeps current.
func PurgeSessions(ctx context.Context, users *auth.Service, authz *rbac.Service, logger *slog.Logger) {
	ticker := time.NewTicker(SessionPurgeInterval)
	defer ticker.Stop()
	for {
		if err := users.PurgeExpired(ctx); err != nil && ctx.Err() == nil {
			logger.Warn("purging expired sessions", "err", err)
		}
		if err := authz.DropStaleGroups(ctx); err != nil && ctx.Err() == nil {
			logger.Warn("dropping old group rights", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// BMCProxyConfig configures BMCProxy.
type BMCProxyConfig struct {
	// Domain, Port and Scheme are proxy.Config's.
	Domain, Port, Scheme string
	Pins                 *tlslegacy.PinService
	Inventory            *inventory.Service
	Credentials          *credential.Service
	Audit                *audit.Log
	Logger               *slog.Logger
	// ClientIP returns a request's client address for audit events; nil
	// uses the remote address.
	ClientIP func(*http.Request) string
}

// BMCProxy builds the BMC proxy (T4.2) over the session pool (T4.3),
// which shares driver logins. The drivers were written from published
// sources and tried with no real card, so each endpoint has a switch, off by
// default (T173); the others are served directly through the pin service.
func BMCProxy(cfg BMCProxyConfig) *proxy.Service {
	return proxy.New(proxy.Config{Domain: cfg.Domain, Port: cfg.Port, Scheme: cfg.Scheme, Pins: cfg.Pins,
		Upstreams: bmcsession.New(bmcsession.Config{Pins: cfg.Pins, Settings: cfg.Inventory, Credentials: cfg.Credentials,
			Audit: cfg.Audit, Drivers: BMCDrivers(), Direct: proxy.Direct(cfg.Pins), Logger: cfg.Logger}),
		Audit: cfg.Audit, Logger: cfg.Logger, ClientIP: cfg.ClientIP})
}

// BMCDrivers are the families that can log in, in the order they look at a
// card.
func BMCDrivers() drivers.Registry {
	return drivers.Registry{"idrac": {idrac9.New(), idrac8.New()}, "ilo": {ilo.New()}, "supermicro": {supermicro.New()}}
}

// Snapshots adapts *store.DB to the backup service.
type Snapshots struct{ *store.DB }

// BackupNamed takes a plain database backup.
func (s Snapshots) BackupNamed(ctx context.Context, name string) (ie.BackupFile, error) {
	i, err := s.DB.BackupNamed(ctx, name)
	if errors.Is(err, store.ErrBackupExists) {
		err = fmt.Errorf("%w: %w", ie.ErrBackupExists, err)
	}
	return ie.BackupFile{Name: i.Name, Size: i.Size, SHA256: i.SHA256}, err
}

// BackupFiles lists the backups.
func (s Snapshots) BackupFiles() ([]ie.BackupFile, error) {
	files, err := s.DB.BackupFiles()
	out := make([]ie.BackupFile, 0, len(files))
	for _, f := range files {
		out = append(out, ie.BackupFile{Name: f.Name, Size: f.Size})
	}
	return out, err
}

// SealedBackupNamed takes an encrypted backup.
func (s Snapshots) SealedBackupNamed(ctx context.Context, name string, seal func(context.Context, io.Writer, io.Reader) error) (ie.BackupFile, error) {
	i, err := s.DB.SealedBackupNamed(ctx, name, seal)
	if errors.Is(err, store.ErrBackupExists) {
		err = fmt.Errorf("%w: %w", ie.ErrBackupExists, err)
	}
	return ie.BackupFile{Name: i.Name, Size: i.Size, SHA256: i.SHA256}, err
}

// OpenBackupFile opens a backup for download.
func (s Snapshots) OpenBackupFile(name string) (io.ReadCloser, ie.BackupFile, error) {
	f, i, err := s.DB.OpenBackupFile(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			err = fmt.Errorf("%w: %w", ie.ErrBackupNotFound, err)
		}
		return nil, ie.BackupFile{}, err
	}
	return f, ie.BackupFile{Name: i.Name, Size: i.Size}, nil
}

// RecordingsDirName is the recordings directory inside the data directory
// (T8.D3).
const RecordingsDirName = "recordings"

// RecordingsDir is the absolute path of the recordings in dataDir.
func RecordingsDir(dataDir string) string {
	dir := filepath.Join(dataDir, RecordingsDirName)
	if abs, err := filepath.Abs(dir); err == nil {
		return abs
	}
	return dir
}

// StartRecordings builds the terminal recording service (T8.D3) on
// <dataDir>/recordings, closes the recordings a previous process left
// running, and purges expired recordings every recording.PurgeInterval
// until the returned stop function runs. Call stop after the terminals
// have ended, before the database closes.
func StartRecordings(ctx context.Context, dataDir string, db *sql.DB, log *audit.Log, authz *rbac.Service,
	inv *inventory.Service, vlt *vault.Service, logger *slog.Logger) (*recording.Service, func(), error) {
	rec, err := recording.New(recording.Config{DB: db, Audit: log, Authz: authz, Inventory: inv, Vault: vlt,
		Dir: filepath.Join(dataDir, RecordingsDirName), Logger: logger})
	if err != nil {
		return nil, nil, err
	}
	n, err := rec.Recover(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("closing interrupted recordings: %w", err)
	}
	if n > 0 {
		logger.Info("terminal recordings interrupted by the last shutdown", "recordings", n)
	}
	pctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(recording.PurgeInterval)
		defer ticker.Stop()
		for {
			if n, err := rec.Purge(pctx); err != nil && pctx.Err() == nil {
				logger.Warn("purging expired recordings", "err", err)
			} else if n > 0 {
				logger.Info("purged expired recordings", "recordings", n)
			}
			select {
			case <-pctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return rec, func() {
		cancel()
		<-done
		rec.Wait()
	}, nil
}

// RunsDirName is the directory of Run Command output inside the data
// directory (T9.3b).
const RunsDirName = "runs"

// StartRuns builds the Run Command service (T9.3b) on <dataDir>/runs, with
// runbook runs (T10.2b) when runbooks is not nil,
// marks the runs a previous process left running as interrupted, and
// purges expired runs every fleet.PurgeInterval. The returned stop function
// ends running runs as interrupted, waits for them up to
// fleet.CloseTimeout and stops the purge; call it before the database
// closes.
func StartRuns(ctx context.Context, dataDir string, db *sql.DB, log *audit.Log, authz *rbac.Service,
	inv *inventory.Service, vlt *vault.Service, ssh *sshx.Service, runbooks fleet.Runbooks, folders fleet.Folders,
	logger *slog.Logger) (*fleet.Service, func(), error) {
	runs, err := fleet.New(fleet.Config{DB: db, Audit: log, Authz: authz, Inventory: inv, Vault: vlt, SSH: ssh,
		Runbooks: runbooks, Folders: folders,
		Dir: filepath.Join(dataDir, RunsDirName), Logger: logger, FreeSpace: recording.DiskFree})
	if err != nil {
		return nil, nil, err
	}
	n, err := runs.Recover(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("closing interrupted runs: %w", err)
	}
	if n > 0 {
		logger.Info("command runs interrupted by the last shutdown", "runs", n)
	}
	pctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(fleet.PurgeInterval)
		defer ticker.Stop()
		for {
			if n, err := runs.Purge(pctx); err != nil && pctx.Err() == nil {
				logger.Warn("purging expired runs", "err", err)
			} else if n > 0 {
				logger.Info("purged expired runs", "runs", n)
			}
			select {
			case <-pctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return runs, func() {
		cctx, ccancel := context.WithTimeout(context.WithoutCancel(ctx), fleet.CloseTimeout)
		defer ccancel()
		if err := runs.Close(cctx); err != nil {
			logger.Error("stopping command runs", "err", err)
		}
		cancel()
		<-done
	}, nil
}
