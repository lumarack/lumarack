// Package api contains the HTTP server, its handlers, JSON schemas and
// WebSocket endpoints. Handlers call only the service interfaces exposed by
// the core packages.
package api

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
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
	// AllowedHosts are the host:port values the server answers for, in
	// the Host header and in the Origin of state-changing requests.
	AllowedHosts []string
	Logger       *slog.Logger
	// UI is the root of the frontend build.
	UI   fs.FS
	Auth Auth
	// AuthEvents receives every login and setup attempt; nil writes them
	// to Logger.
	AuthEvents AuthEvents
	// Now is the clock for rate limiting; nil means time.Now.
	Now func() time.Time
	// RequestTimeout bounds one API request, including reading its body
	// and waiting for a password hashing slot; zero means 30 seconds.
	RequestTimeout time.Duration
}

// Server is the Lumarack HTTP server.
type Server struct {
	cfg     Config
	allowed map[string]bool
	logger  *slog.Logger
	srv     *http.Server
}

// NewServer returns a server for cfg.
func NewServer(cfg Config) *Server {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.AuthEvents == nil {
		cfg.AuthEvents = slogAuthEvents{logger: cfg.Logger}
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = apiTimeout
	}
	allowed := map[string]bool{}
	for _, h := range cfg.AllowedHosts {
		allowed[strings.ToLower(strings.TrimSpace(h))] = true
	}
	s := &Server{cfg: cfg, allowed: allowed, logger: cfg.Logger}
	s.srv = &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(cfg.Logger.Handler(), slog.LevelWarn),
	}
	return s
}

// Handler returns the server's HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.srv.Handler
}

func (s *Server) routes() http.Handler {
	apiMux := http.NewServeMux()
	newAuthHandlers(s.cfg.Auth, s.logger, s.cfg.AuthEvents, s.cfg.Now).register(apiMux)
	// Unknown API paths answer 404 instead of falling back to the UI.
	apiMux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "No such API endpoint.")
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleHealthz)
	mux.Handle("/api/", apiGuard(s.cfg.RequestTimeout, time.Now,
		http.TimeoutHandler(apiMux, s.cfg.RequestTimeout, `{"error":"The request took too long."}`)))
	mux.Handle("/", staticHandler(s.cfg.UI))
	return securityHeaders(hostGuard(s.allowed, originGuard(s.allowed, mux)))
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
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.srv.Serve(ln)
	}()
	s.logger.Info("server started", "addr", ln.Addr().String())

	select {
	case err := <-errCh:
		return fmt.Errorf("serving: %w", err)
	case <-ctx.Done():
	}

	s.logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ShutdownTimeout)
	defer cancel()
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
