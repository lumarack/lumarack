// Command lumarack runs the Lumarack web server.
package main

import (
	"context"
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
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/web"
)

type config struct {
	listen       string
	dataDir      string
	logFormat    string
	allowedHosts []string
}

func parseConfig(args []string, output io.Writer) (config, error) {
	var cfg config
	fs := flag.NewFlagSet("lumarack", flag.ContinueOnError)
	fs.SetOutput(output)
	fs.StringVar(&cfg.listen, "listen", "127.0.0.1:8443", "address to listen on")
	fs.StringVar(&cfg.dataDir, "data-dir", "./data", "directory for the database and other state")
	fs.StringVar(&cfg.logFormat, "log-format", "text", "log format: text or json")
	hosts := fs.String("allowed-hosts", "",
		"comma-separated host:port names the server answers for (default for a loopback --listen: 127.0.0.1:<port>,localhost:<port>)")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if fs.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if cfg.logFormat != "text" && cfg.logFormat != "json" {
		return config{}, fmt.Errorf("invalid --log-format %q: want text or json", cfg.logFormat)
	}
	allowed, err := allowedHosts(cfg.listen, *hosts)
	if err != nil {
		return config{}, err
	}
	cfg.allowedHosts = allowed
	return cfg, nil
}

// allowedHosts returns the Host values the server answers for. An explicit
// list wins; otherwise a loopback listen address gets the loopback names for
// its port, and any other listen address is refused, so a server reachable
// from the network never answers for arbitrary host names.
func allowedHosts(listen, flagValue string) ([]string, error) {
	if strings.TrimSpace(flagValue) != "" {
		var hosts []string
		for _, h := range strings.Split(flagValue, ",") {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" {
				continue
			}
			if strings.ContainsAny(h, "/@ ") {
				return nil, fmt.Errorf("invalid --allowed-hosts entry %q: want host or host:port", h)
			}
			hosts = append(hosts, h)
		}
		return hosts, nil
	}

	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, fmt.Errorf("invalid --listen %q: %w", listen, err)
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("--allowed-hosts is required when --listen is not a loopback address (%s)", listen)
	}
	hosts := []string{net.JoinHostPort("localhost", port)}
	if host != "localhost" {
		hosts = append(hosts, net.JoinHostPort(host, port))
	} else {
		hosts = append(hosts, net.JoinHostPort("127.0.0.1", port))
	}
	return hosts, nil
}

func newLogger(format string, w io.Writer) *slog.Logger {
	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, nil))
	}
	return slog.New(slog.NewTextHandler(w, nil))
}

func main() {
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
		// No signal handling: Ctrl+C at a prompt ends the command at once.
		os.Exit(adminCommand(context.Background(), os.Args[2:],
			adminIO{console: ttyConsole{in: os.Stdin, prompt: os.Stderr}, stdout: os.Stdout, stderr: os.Stderr,
				stdoutTTY: term.IsTerminal(int(os.Stdout.Fd()))})) // #nosec G115 -- a file descriptor fits in int
	}
	cfg, err := parseConfig(os.Args[1:], os.Stderr)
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

	auditLog := audit.New(db.DB)
	userKey, err := auditLog.UsernameKey(ctx)
	if err != nil {
		return err
	}
	vlt := vault.New(db.DB)
	users := auth.New(db.DB, vlt.SetupWithPassphrase, auditLog)
	if err := prepareSetup(ctx, users, cfg, logger, console); err != nil {
		return err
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

	logger.Info("answering for hosts", "allowed_hosts", strings.Join(cfg.allowedHosts, ","))
	return api.NewServer(api.Config{
		Addr:         cfg.listen,
		AllowedHosts: cfg.allowedHosts,
		Logger:       logger,
		UI:           web.UI(),
		Auth:         users,
		Vault:        api.VaultService(vlt),
		RBAC:         rbac.New(db.DB, auditLog),
		Audit:        auditLog,
		UsernameKey:  userKey,
	}).Run(ctx)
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

// widePermissions returns the data directory and database if group or
// others have any access to them. Missing paths are skipped. Always empty on
// Windows, where the ACL applies.
func widePermissions(dataDir string) []widePath {
	if runtime.GOOS == "windows" {
		return nil
	}
	var wide []widePath
	for _, path := range []string{dataDir, filepath.Join(dataDir, dbFileName)} {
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

// errSetupNeedsLoopback is returned when setup is incomplete and the server
// would listen on a non-loopback address (G8, T39).
var errSetupNeedsLoopback = errors.New("first-run setup is not complete, so the server only listens on a loopback address: " +
	"run once with --listen 127.0.0.1:<port> to complete setup, or use `lumarack admin setup`")

// prepareSetup removes a leftover token file and, while setup is incomplete,
// refuses a non-loopback listen address and prints a fresh setup token to
// console. The token never goes to the structured log.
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
	if !loopbackListen(ctx, cfg.listen) {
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
