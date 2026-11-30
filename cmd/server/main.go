// Command lumarack runs the Lumarack web server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/web"
)

type config struct {
	listen    string
	dataDir   string
	logFormat string
}

func parseConfig(args []string, output io.Writer) (config, error) {
	var cfg config
	fs := flag.NewFlagSet("lumarack", flag.ContinueOnError)
	fs.SetOutput(output)
	fs.StringVar(&cfg.listen, "listen", "127.0.0.1:8443", "address to listen on")
	fs.StringVar(&cfg.dataDir, "data-dir", "./data", "directory for the database and other state")
	fs.StringVar(&cfg.logFormat, "log-format", "text", "log format: text or json")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if fs.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if cfg.logFormat != "text" && cfg.logFormat != "json" {
		return config{}, fmt.Errorf("invalid --log-format %q: want text or json", cfg.logFormat)
	}
	return cfg, nil
}

func newLogger(format string, w io.Writer) *slog.Logger {
	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, nil))
	}
	return slog.New(slog.NewTextHandler(w, nil))
}

func main() {
	cfg, err := parseConfig(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	logger := newLogger(cfg.logFormat, os.Stderr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg, logger); err != nil {
		logger.Error("server failed", "err", err)
		stop()
		os.Exit(1)
	}
}

// dbFileName is the database file inside --data-dir.
const dbFileName = "lumarack.db"

func run(ctx context.Context, cfg config, logger *slog.Logger) error {
	logger.Info("starting lumarack", "listen", cfg.listen, "data_dir", cfg.dataDir)

	db, err := openStore(ctx, cfg.dataDir)
	if err != nil {
		return err
	}
	defer func() {
		if err := db.Close(); err != nil {
			logger.Error("closing database", "err", err)
		}
	}()

	warnWidePermissions(cfg.dataDir, logger)

	vlt := vault.New(db.DB)
	users := auth.New(db.DB, vlt.SetupWithPassphrase)
	if err := prepareSetup(ctx, users, cfg.dataDir, logger); err != nil {
		return err
	}
	go purgeSessions(ctx, users, logger)

	return api.NewServer(cfg.listen, logger, web.UI()).Run(ctx)
}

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
// read by other local users. They hold the wrapped vault key, password
// hashes and the setup token. On Windows the directory's ACL applies
// instead and must be restricted by the operator.
func warnWidePermissions(dataDir string, logger *slog.Logger) {
	if runtime.GOOS == "windows" {
		return
	}
	for _, path := range []string{dataDir, filepath.Join(dataDir, dbFileName)} {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			logger.Warn("data is accessible to other users; restrict it to the server's user (chmod go-rwx)",
				"path", path, "mode", fmt.Sprintf("%04o", perm))
		}
	}
}

// setupTokenFile is the first-run setup token inside --data-dir.
const setupTokenFile = "setup-token"

// prepareSetup writes a fresh setup token while no user exists. Only the
// file's path is logged, never the token.
func prepareSetup(ctx context.Context, users *auth.Service, dataDir string, logger *slog.Logger) error {
	has, err := users.HasUsers(ctx)
	if err != nil {
		return err
	}
	path := filepath.Join(dataDir, setupTokenFile)
	if has {
		// A leftover file from an interrupted setup is useless; remove it.
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("removing setup token: %w", err)
		}
		return nil
	}
	if err := users.WriteSetupToken(ctx, path); err != nil {
		return err
	}
	logger.Info("first-run setup required: open the web UI and enter the token from the file", "token_file", path)
	return nil
}

// openStore creates the data directory if needed, opens the database and
// migrates it to the current schema.
func openStore(ctx context.Context, dataDir string) (*store.DB, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("creating data directory: %w", err)
	}
	db, err := store.Open(ctx, filepath.Join(dataDir, dbFileName))
	if err != nil {
		return nil, err
	}
	if err := db.Migrate(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrating database: %w", err)
	}
	return db, nil
}
