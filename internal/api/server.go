// Package api contains the HTTP server, its handlers, JSON schemas and
// WebSocket endpoints. Handlers call only the service interfaces exposed by
// the core packages.
package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

const (
	// ShutdownTimeout bounds how long a graceful shutdown waits for
	// in-flight requests before the server is closed.
	ShutdownTimeout = 10 * time.Second

	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 120 * time.Second
	// apiTimeout bounds one API request, including waiting for a password
	// hashing slot.
	apiTimeout = 30 * time.Second
)

// Config configures the server.
type Config struct {
	// Addr is the listen address.
	Addr string
	// TLSCertificate, when set, makes the server serve HTTPS only, with
	// TLS 1.2 or later and Go's default cipher suites, and send HSTS.
	TLSCertificate *tls.Certificate
	// TrustedProxies are the addresses of reverse proxies whose
	// X-Forwarded-For and X-Forwarded-Proto are believed. With any set,
	// the server accepts only https origins, and without TLSCertificate it
	// answers only requests from these addresses and loopback.
	TrustedProxies []netip.Prefix
	// AllowedHosts are the host or host:port values the server answers
	// for, in the Host header and in the Origin of state-changing
	// requests. A host without a port means the default port of the
	// accepted scheme.
	AllowedHosts []string
	Logger       *slog.Logger
	// UI is the root of the frontend build.
	UI   fs.FS
	Auth Auth
	// Vault is unsealed through the API; nil means no vault (tests).
	Vault Vault
	// RBAC decides every permission; nil denies every non-public route.
	RBAC Authorizer
	// Org manages workspaces and folders; nil answers 500 on its routes
	// (tests).
	Org Org
	// Inventory manages hosts and endpoints; nil answers 500 on its
	// routes (tests).
	Inventory Inventory
	// Credentials manages credential profiles; nil answers 500 on its
	// routes (tests).
	Credentials Credentials
	// HostKeys manages SSH host keys; nil answers 500 on its routes
	// (tests).
	HostKeys HostKeys
	// TLSPins manages the certificate pins of BMC and HTTPS endpoints;
	// nil answers 500 on its routes (tests).
	TLSPins TLSPins
	// Redfish reads the Redfish collector's cache; nil answers 500 on its
	// routes (tests).
	Redfish Redfish
	// Discovery runs CIDR scans and the one-click add; nil answers 500
	// on its routes (tests).
	Discovery Discovery
	// ImportExport imports and exports inventory; nil answers 500 on its
	// routes (tests).
	ImportExport ImportExport
	// Backups creates and lists plain database backups; nil answers 500
	// on its routes (tests).
	Backups Backups
	// Terminals opens SSH terminals; nil answers 500 on its route (tests).
	Terminals Terminals
	// Files opens SFTP connections; nil answers 500 on its routes (tests).
	Files FilesOpener
	// BMC is the BMC proxy, which serves its own hosts; nil means it is
	// off and the ticket route answers 503.
	BMC BMCProxy
	// BMCCertificate, when set with TLSCertificate, is served for the BMC
	// proxy hosts, chosen by SNI.
	BMCCertificate *tls.Certificate
	// Users manages accounts and instance admin rights; nil answers 500
	// on its routes (tests).
	Users Users
	// Members manages workspace memberships; nil answers 500 on its
	// routes (tests).
	Members Members
	// Audit receives auth events and authorization denials; nil writes
	// them to Logger only, which is for tests.
	Audit AuditLog
	// UsernameKey keys the hash of submitted usernames in auth events and
	// throttling; nil uses a random per-process key.
	UsernameKey []byte
	// AuthEvents receives every login and setup attempt; nil writes them
	// to Audit.
	AuthEvents AuthEvents
	// Now is the clock for rate limiting; nil means time.Now.
	Now func() time.Time
	// RequestTimeout bounds one API request, including reading its body
	// and waiting for a password hashing slot; zero means 30 seconds.
	RequestTimeout time.Duration

	// terminalCheckInterval and terminalPingInterval shorten the
	// terminals' rechecks and pings in tests.
	terminalCheckInterval, terminalPingInterval time.Duration
	// filesCheckInterval, filesIdle and transferStall shorten the SFTP
	// connections' checks, idle time and stall limit in tests.
	filesCheckInterval, filesIdle, transferStall time.Duration
}

// Server is the Lumarack HTTP server.
type Server struct {
	cfg     Config
	origins origins
	logger  *slog.Logger
	srv     *http.Server
	// apiRoutes lists every API route and its access declaration.
	apiRoutes []route
	// terminals are the open browser terminals, ended on shutdown.
	terminals *terminalRegistry
	// files are the held SFTP connections, closed on shutdown.
	files *filesRegistry
}

// NewServer returns a server for cfg.
func NewServer(cfg Config) *Server {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Audit == nil {
		cfg.Audit = logOnlyAudit{logger: cfg.Logger}
	}
	if cfg.AuthEvents == nil {
		cfg.AuthEvents = auditAuthEvents{audit: cfg.Audit, logger: cfg.Logger}
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = apiTimeout
	}
	if cfg.Vault == nil {
		cfg.Vault = noVault{}
	}
	if cfg.RBAC == nil {
		cfg.RBAC = denyAll{}
	}
	s := &Server{cfg: cfg, origins: newOrigins(originScheme(cfg), cfg.AllowedHosts), logger: cfg.Logger,
		terminals: newTerminalRegistry(), files: newFilesRegistry()}
	s.srv = &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(cfg.Logger.Handler(), slog.LevelWarn),
		TLSConfig:         serverTLSConfig(cfg.TLSCertificate, cfg.BMCCertificate, cfg.BMC),
	}
	return s
}

// originScheme is the one scheme the server accepts in an Origin: https
// with TLS or a trusted proxy, http only on a loopback listen address
// without either, and none otherwise (T1.7b).
func originScheme(cfg Config) string {
	if cfg.TLSCertificate != nil || len(cfg.TrustedProxies) > 0 {
		return "https"
	}
	host, _, err := net.SplitHostPort(cfg.Addr)
	if err != nil {
		return ""
	}
	if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
		return "http"
	}
	return ""
}

// serverTLSConfig is the application's own HTTPS configuration: modern
// defaults only. Legacy protocols and ciphers live in internal/bmc/tlslegacy
// and never apply here (architecture rule 5). Nil without a certificate.
// With a BMC certificate, names under the BMC domain get it by SNI; every
// other name gets cert.
func serverTLSConfig(cert, bmcCert *tls.Certificate, bmc BMCProxy) *tls.Config {
	if cert == nil {
		return nil
	}
	c := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*cert},
	}
	if bmcCert != nil && bmc != nil {
		c.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if bmc.Covers(hello.ServerName) {
				return bmcCert, nil
			}
			return nil, nil // Certificates
		}
	}
	return c
}

// Handler returns the server's HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.srv.Handler
}

func (s *Server) routes() http.Handler {
	rt := newRouter(s.cfg.Auth, s.cfg.RBAC, s.cfg.Audit, s.logger, s.cfg.Now)
	rt.origins = s.origins
	ah := newAuthHandlers(s.cfg.Auth, s.logger, s.cfg.AuthEvents, s.cfg.UsernameKey, s.cfg.Now)
	ah.onLogout = func(ref string) {
		s.terminals.closeSession(ref)
		s.files.closeSession(ref)
		if s.cfg.BMC != nil {
			s.cfg.BMC.EndAppSession(context.Background(), ref)
		}
	}
	ah.register(rt)
	newVaultHandlers(s.cfg.Vault, s.cfg.Audit, s.logger, ah.inFlight, s.cfg.Now).register(rt)
	newAdminHandlers(s.cfg.Auth, s.logger).register(rt)
	oh := newOrgHandlers(s.cfg.Org, s.logger)
	oh.names = s.cfg.Credentials
	oh.register(rt)
	ih := newInventoryHandlers(s.cfg.Inventory, s.logger)
	ih.names = s.cfg.Credentials
	ih.register(rt)
	newCredentialHandlers(s.cfg.Credentials, s.logger).register(rt)
	newHostKeyHandlers(s.cfg.HostKeys, s.cfg.RBAC, s.cfg.Members, s.logger, s.cfg.Now).register(rt)
	newTLSPinHandlers(s.cfg.TLSPins, s.cfg.RBAC, s.cfg.Members, s.logger, s.cfg.Now).register(rt)
	newUserHandlers(s.cfg.Users, s.cfg.Members, s.logger).register(rt)
	newRedfishHandlers(s.cfg.Redfish, s.logger).register(rt)
	(&discoveryHandlers{d: s.cfg.Discovery, logger: s.logger}).register(rt)
	(&importExportHandlers{s: s.cfg.ImportExport, logger: s.logger}).register(rt)
	(&backupHandlers{s: s.cfg.Backups, logger: s.logger}).register(rt)
	th := newTerminalHandlers(s.cfg.Terminals, s.terminals, s.logger, s.cfg.Now)
	if s.cfg.terminalCheckInterval > 0 {
		th.checkIn = s.cfg.terminalCheckInterval
	}
	if s.cfg.terminalPingInterval > 0 {
		th.pingIn = s.cfg.terminalPingInterval
	}
	th.register(rt)
	fh := newSFTPHandlers(s.cfg.Files, s.files, s.logger, s.cfg.Now)
	if s.cfg.filesCheckInterval > 0 {
		fh.checkIn = s.cfg.filesCheckInterval
	}
	if s.cfg.filesIdle > 0 {
		fh.idle = s.cfg.filesIdle
	}
	if s.cfg.transferStall > 0 {
		fh.stall = s.cfg.transferStall
	}
	fh.register(rt)
	newBMCTicketHandlers(s.cfg.BMC, s.cfg.Auth, s.cfg.Inventory, s.cfg.Members, s.logger, s.cfg.Now).register(rt)
	rt.notFound()
	s.apiRoutes = rt.routes

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleHealthz)
	mux.Handle("/api/", apiGuard(s.cfg.RequestTimeout, time.Now,
		http.TimeoutHandler(rt, s.cfg.RequestTimeout, `{"error":"The request took too long."}`)))
	// WebSocket routes cannot run inside TimeoutHandler, which does not
	// hand over the connection; router.websocket bounds the upgrade and
	// each handler its connection.
	for _, p := range rt.wsRoutes {
		mux.Handle(p, rt)
	}
	// Streaming downloads and uploads cannot run inside TimeoutHandler,
	// which buffers the whole response; router.stream sets their
	// deadlines.
	for _, p := range rt.streamRoutes {
		mux.Handle(p, rt)
	}
	mux.Handle("/", staticHandler(s.cfg.UI))
	app := securityHeaders(hsts(originGuard(s.origins, fetchSiteGuard(mux))))
	var bmc http.Handler
	if s.cfg.BMC != nil {
		// The proxy sets its own security headers (T4.2).
		bmc = hsts(s.cfg.BMC)
	}
	h := forwardedClient(s.cfg.TrustedProxies, hostDispatch(s.origins, s.cfg.BMC, app, bmc))
	if s.cfg.TLSCertificate == nil && len(s.cfg.TrustedProxies) > 0 {
		// Plain HTTP behind a proxy: only the proxy (and loopback) is served.
		h = proxyOnly(s.cfg.TrustedProxies, h)
	}
	return h
}

// denyAll is the Authorizer used when none is configured.
type denyAll struct{}

func (denyAll) Authorize(context.Context, string, rbac.Permission, string) error {
	return rbac.ErrForbidden
}

func handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

// Run listens on the configured address and serves until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.cfg.Addr)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", s.cfg.Addr, err)
	}
	return s.Serve(ctx, ln)
}

// Serve serves on ln until ctx is cancelled, then shuts down gracefully
// within ShutdownTimeout. It returns nil after a clean shutdown.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	// Decide once, before serving: net/http sets up HTTP/2 on the server
	// (and its TLS config) inside Serve, so reading those fields afterwards
	// would race.
	useTLS := s.cfg.TLSCertificate != nil
	errCh := make(chan error, 1)
	go func() {
		if useTLS {
			errCh <- s.srv.ServeTLS(ln, "", "")
			return
		}
		errCh <- s.srv.Serve(ln)
	}()
	s.logger.Info("server started", "addr", ln.Addr().String(), "tls", useTLS)
	bmcCtx, stopBMC := context.WithCancel(ctx)
	defer stopBMC()
	if s.cfg.BMC != nil {
		go s.cfg.BMC.Run(bmcCtx)
	}

	select {
	case err := <-errCh:
		return fmt.Errorf("serving: %w", err)
	case <-ctx.Done():
	}

	s.logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ShutdownTimeout)
	defer cancel()
	// Shutdown does not wait for hijacked connections: end the terminals
	// and wait for their end events.
	s.terminals.closeAll()
	defer s.terminals.wait(shutdownCtx)
	s.files.closeAll()
	defer s.files.wait(shutdownCtx)
	if s.cfg.BMC != nil {
		stopBMC()
		s.cfg.BMC.Close(shutdownCtx)
		defer s.cfg.BMC.Wait(shutdownCtx)
	}
	if err := s.srv.Shutdown(shutdownCtx); err != nil {
		_ = s.srv.Close()
		return fmt.Errorf("shutting down: %w", err)
	}
	if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serving: %w", err)
	}
	s.logger.Info("server stopped")
	return nil
}
