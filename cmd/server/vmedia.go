package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/vmedia"
)

// setVMedia validates the virtual media settings (T9.9a, Decision 1 and
// 4). The listener is off unless virtual_media.listen is set; it then
// needs image directories, a public host and either a certificate or the
// operator's explicit allow_http.
func (c *config) setVMedia(dirs, allowHTTP string) error {
	allow, err := strconv.ParseBool(allowHTTP)
	if err != nil {
		return fmt.Errorf("invalid virtual_media.allow_http %q: want true or false", allowHTTP)
	}
	c.vmAllowHTTP = allow
	if c.vmListen == "" {
		if dirs != "" || c.vmPublicHost != "" || c.vmCertFile != "" || c.vmKeyFile != "" || allow {
			return errors.New("virtual_media settings need virtual_media.listen")
		}
		return nil
	}
	_, port, err := net.SplitHostPort(c.vmListen)
	if err != nil {
		return fmt.Errorf("invalid virtual_media.listen %q: %w", c.vmListen, err)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid virtual_media.listen %q: want a port from 1 to 65535", c.vmListen)
	}
	if c.vmListen == c.listen || c.vmListen == c.metricsListen {
		return errors.New("virtual_media.listen must differ from listen and metrics.listen: it has its own listener")
	}
	for d := range strings.SplitSeq(dirs, ",") {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if !filepath.IsAbs(d) {
			return fmt.Errorf("virtual_media.dirs: %q is not an absolute path", d)
		}
		d = filepath.Clean(d)
		if slices.Contains(c.vmDirs, d) {
			return fmt.Errorf("virtual_media.dirs: %q is listed twice", d)
		}
		c.vmDirs = append(c.vmDirs, d)
	}
	if len(c.vmDirs) == 0 || len(c.vmDirs) > vmedia.MaxDirs {
		return fmt.Errorf("virtual_media.listen needs virtual_media.dirs: 1 to %d image directories", vmedia.MaxDirs)
	}
	if c.vmPublicHost == "" {
		return errors.New("virtual_media.listen needs virtual_media.public_host, the name or address BMCs reach it at")
	}
	host, err := inventory.CleanAddress(c.vmPublicHost)
	if err != nil {
		return fmt.Errorf("invalid virtual_media.public_host %q: want a DNS name or a routable IP address", c.vmPublicHost)
	}
	c.vmPublicHost = host
	if (c.vmCertFile == "") != (c.vmKeyFile == "") {
		return errors.New("virtual_media.tls_cert_file and virtual_media.tls_key_file must be set together")
	}
	switch {
	case c.vmCertFile == "" && !allow:
		return errors.New("virtual_media.listen needs virtual_media.tls_cert_file and tls_key_file for HTTPS; " +
			"plain HTTP needs virtual_media.allow_http: true, which lets anyone on the management network " +
			"replace the image a BMC boots")
	case c.vmCertFile != "" && allow:
		return errors.New("virtual_media.allow_http cannot be set with a certificate: the listener serves HTTPS")
	}
	return nil
}

// vmScheme is the listener's scheme.
func (c config) vmScheme() string {
	if c.vmCertFile != "" {
		return "https"
	}
	return "http"
}

// vmDetails adds the virtual media settings to the server.ops_config
// event: addresses, paths and the certificate's SHA-256, never the key.
func (c config) vmDetails(details map[string]any) error {
	details["virtual_media"] = c.vmListen != ""
	if c.vmListen == "" {
		return nil
	}
	details["virtual_media_listen"] = c.vmListen
	details["virtual_media_dirs"] = strings.Join(c.vmDirs, ",")
	details["virtual_media_public_host"] = c.vmPublicHost
	details["virtual_media_scheme"] = c.vmScheme()
	if c.vmCertFile != "" {
		pem, err := readFile(c.vmCertFile, maxPEMBytes, false)
		if err != nil {
			return fmt.Errorf("virtual_media.tls_cert_file: %w", err)
		}
		sum := sha256.Sum256(pem)
		details["virtual_media_cert_sha256"] = hex.EncodeToString(sum[:])
	}
	return nil
}

// checkImageDirs checks each image directory like the T9 files: a
// directory that other users cannot write to (Unix), owned by the server's
// user or root. The checks use the open descriptor.
func checkImageDirs(dirs []string) error {
	for _, d := range dirs {
		if err := checkImageDir(d); err != nil {
			return fmt.Errorf("virtual_media.dirs: %w", err)
		}
	}
	return nil
}

func checkImageDir(dir string) error {
	f, err := os.Open(dir) // #nosec G304 -- an operator-configured directory
	if err != nil {
		return fmt.Errorf("opening %s: %w", dir, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("reading %s: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if perm := info.Mode().Perm(); runtime.GOOS != "windows" && perm&0o022 != 0 {
		return fmt.Errorf("%s is writable by other users (mode %04o); restrict it with: chmod go-w %s", dir, perm, dir)
	}
	return refuseForeignOwner(dir, info)
}

// loadVMCertificate reads the listener's certificate and private key; the
// key file must be private (T39).
func loadVMCertificate(certFile, keyFile string) (*tls.Certificate, error) {
	certPEM, err := readFile(certFile, maxPEMBytes, false)
	if err != nil {
		return nil, fmt.Errorf("virtual_media.tls_cert_file: %w", err)
	}
	keyPEM, err := readFile(keyFile, maxPEMBytes, true)
	if err != nil {
		return nil, fmt.Errorf("virtual_media.tls_key_file: %w", err)
	}
	defer clear(keyPEM)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		// X509KeyPair errors describe the PEM structure, never key bytes.
		return nil, fmt.Errorf("loading virtual media certificate %s and key %s: %w", certFile, keyFile, err)
	}
	return &cert, nil
}

// vmShutdownTimeout bounds how long reads in flight may finish at
// shutdown before their connections are closed.
const vmShutdownTimeout = 5 * time.Second

// startVMedia starts the virtual media service and its listener, and
// returns the service (nil when off) and the function that stops both.
// The listener uses no secret and starts whether or not the vault is
// sealed (G9).
func startVMedia(ctx context.Context, cfg config, db *sql.DB, log *audit.Log, inv *inventory.Service, logger *slog.Logger,
) (*vmedia.Service, func(), error) {
	if cfg.vmListen == "" {
		return nil, func() {}, nil
	}
	if err := checkImageDirs(cfg.vmDirs); err != nil {
		return nil, nil, err
	}
	var cert *tls.Certificate
	if cfg.vmCertFile != "" {
		var err error
		if cert, err = loadVMCertificate(cfg.vmCertFile, cfg.vmKeyFile); err != nil {
			return nil, nil, err
		}
	}
	_, portText, _ := net.SplitHostPort(cfg.vmListen) // checked by setVMedia
	port, _ := strconv.Atoi(portText)
	svc, err := vmedia.New(ctx, vmedia.Config{DB: db, Audit: log, Endpoints: inv, Gone: inventory.ErrNotFound,
		Dirs: cfg.vmDirs, Scheme: cfg.vmScheme(), PublicHost: cfg.vmPublicHost, Port: port, Logger: logger})
	if err != nil {
		return nil, nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", cfg.vmListen)
	if err != nil {
		svc.Close()
		return nil, nil, fmt.Errorf("virtual media: listening on %s: %w", cfg.vmListen, err)
	}
	ln = vmedia.LimitListener(ln, vmedia.MaxConns)
	srv := vmedia.NewServer(svc.Handler(), cert, logger)
	runCtx, stopRun := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		svc.Run(runCtx)
	}()
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		var err error
		if cert != nil {
			err = srv.ServeTLS(ln, "", "")
		} else {
			err = srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("virtual media listener failed", "err", err)
		}
	}()
	logger.Info("virtual media on", "listen", ln.Addr().String(), "scheme", cfg.vmScheme(),
		"public_host", cfg.vmPublicHost, "dirs", strings.Join(cfg.vmDirs, ","))
	if cert == nil {
		logger.Warn("virtual media is served over plain HTTP (virtual_media.allow_http): anyone on the management " +
			"network can replace the image a BMC boots; set virtual_media.tls_cert_file and tls_key_file for HTTPS")
	}
	return svc, func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vmShutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			_ = srv.Close() // reads still in flight
		}
		<-serveDone
		stopRun()
		<-runDone
		svc.Close()
	}, nil
}
